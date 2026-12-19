"""Offene Punkte 29.11.2026, Bereich "hierarchisch" (REVIEW_2026-11-28.md 9.3: Merge ueber cyclonedx-cli --hierarchical).

Nachgestellt:
  * H1  verify_sbom_compliance.py und enrich_sbom.py sahen components[].components[] nicht: eine verschachtelte
        Komponente ohne Version/Lizenz/Hash wurde nie geprueft, "N of M components checked" zaehlte nur Ebene 0,
        und jede Kante zu einer verschachtelten Komponente galt als "dangling" (der cyclonedx-cli-Weg war immer rot,
        aus dem falschen Grund).
  * H2  Teilwurzel-Markierung auf verschachtelten Komponenten (cyclonedx-cli kopiert Kit-Marken auf jede Ebene):
        darf nie befreien; eine verschachtelte Komponente mit der bom-ref einer gebundenen Teilwurzel darf die
        Befreiung nicht erben.
  * H3  merge_sboms.py / ingest_upstream_sboms.py: verschachtelte Komponenten behielten Kit-Marken, ihre bom-refs
        wurden nicht eindeutig gemacht und Kanten zu ihnen fielen weg.
  * H4  enrich_sbom.py schrieb LicenseRef-* als license.id: das echte "cyclonedx validate" lehnt das ab (Schema 1.6).
  * H5  0 Komponenten zusammen mit anderen Maengeln: die 0 fehlte in der Maengelliste (rc 1); jetzt genannt, rc 2.

Fixtures unter tests/fixtures/cyclonedx_cli_0_27_2/ stammen vom echten cyclonedx-cli 0.27.2 (PROVENANCE.json).
Tests mit Werkzeug laufen nur, wenn es da ist (SBOMKIT_TEST_CYCLONEDX_CLI oder PATH); alle anderen laufen immer.
"""

from __future__ import annotations

import copy
import json
import os
import re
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

import sbom_common  # noqa: E402

FIXTURES = KIT_ROOT / "tests" / "fixtures" / "cyclonedx_cli_0_27_2"
DEMO_REPO = KIT_ROOT / "examples" / "demo-polyglot-repo"
DEMO_MANIFEST = DEMO_REPO / ".sbom" / "manifest.json"
PART_ROOT = sbom_common.PART_ROOT_PROPERTY
PART_ROOT_REFS = sbom_common.PART_ROOT_REFS_PROPERTY
SHA512_A = "ab" * 64
SHA512_B = "cd" * 64


def _find_cyclonedx_cli() -> str | None:
    env = os.environ.get("SBOMKIT_TEST_CYCLONEDX_CLI", "").strip()
    if env:
        return env if Path(env).is_file() else None
    return shutil.which("cyclonedx-cli") or shutil.which("cyclonedx")


CDX_CLI = _find_cyclonedx_cli()
needs_cli = pytest.mark.skipif(CDX_CLI is None, reason=(
    "LIVE cyclonedx-cli test NOT run: SBOMKIT_TEST_CYCLONEDX_CLI="
    f"{os.environ.get('SBOMKIT_TEST_CYCLONEDX_CLI', '')!r} is not a file"
    if os.environ.get("SBOMKIT_TEST_CYCLONEDX_CLI", "").strip()
    else "LIVE cyclonedx-cli test NOT run: SBOMKIT_TEST_CYCLONEDX_CLI not set and cyclonedx-cli not on PATH"))


# ----------------------------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------------------------


def _run(script: str, *args: Any, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / script), *map(str, args)],
                          capture_output=True, text=True, timeout=300, cwd=str(cwd) if cwd else None)


def _write(path: Path, payload: Any) -> Path:
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _manifest(**product: Any) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "product": {"name": "NestApp", "version": "2.0.0", "supplier": "Example Corp", **product},
        "exclude_paths": [],
        "excluded_dependencies": [{"name": "googletest", "aliases": ["gtest"], "purl": "pkg:github/google/googletest"}],
        "policy": {"fail_on_severities": ["critical", "high"]},
        "waivers": {"security_vex": [], "licenses": [], "operational_risks": []},
    }


def _comp(name: str, *, ref: str | None = None, hashed: bool = False, **extra: Any) -> dict[str, Any]:
    purl = f"pkg:pypi/{name}@1.0.0"
    comp: dict[str, Any] = {
        "type": "library",
        "bom-ref": ref or purl,
        "name": name,
        "version": "1.0.0",
        "purl": purl,
        "supplier": {"name": "Example Upstream"},
        "licenses": [{"license": {"id": "MIT"}}],
        "properties": [
            {"name": "bsi:component:filename", "value": f"{name}.py"},
            {"name": "bsi:component:executable", "value": "non-executable"},
            {"name": "bsi:component:archive", "value": "no archive"},
            {"name": "bsi:component:structured", "value": "structured"},
        ],
    }
    if hashed:
        comp["hashes"] = [{"alg": "SHA-512", "content": SHA512_A}]
    comp.update(extra)
    return comp


def _sbom(components: list[Any], deps: list[dict[str, Any]] | None = None, **meta: Any) -> dict[str, Any]:
    root_ref = "pkg:generic/nestapp@2.0.0"
    top_refs = [c["bom-ref"] for c in components if isinstance(c, dict) and c.get("bom-ref")]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b80",
        "version": 1,
        "metadata": {
            "timestamp": "2026-11-29T10:00:00Z",
            "authors": [{"name": "Example Corp Product Security"}],
            "tools": {"components": [{"type": "application", "name": "sbom-kit"}]},
            "lifecycles": [{"phase": "build"}],
            "component": {"type": "application", "bom-ref": root_ref, "name": "NestApp", "version": "2.0.0"},
            **meta,
        },
        "components": components,
        "dependencies": deps if deps is not None else [{"ref": root_ref, "dependsOn": top_refs}],
    }


def _part_roots_file(tmp_path: Path, sbom: dict[str, Any]) -> Path:
    """G2-gate-03 (Nachbesserung): the companion file merge_sboms.py --part-roots-out would write for ``sbom``; the
    exemption needs it (a binding inside the document alone exempts nothing)."""
    import merge_sboms  # noqa: PLC0415

    return _write(tmp_path / "part_roots.json", merge_sboms.part_roots_record(sbom))


def _verify(tmp_path: Path, sbom: Any, *extra: str, manifest: Any = None, name: str = "v.cdx.json") -> subprocess.CompletedProcess:
    path = _write(tmp_path / name, sbom)
    man = _write(tmp_path / "manifest.json", _manifest() if manifest is None else manifest)
    return _run("verify_sbom_compliance.py", "--sbom", path, "--manifest", man, *extra)


def _verify_path(sbom_path: Path, manifest_path: Path, *extra: str) -> subprocess.CompletedProcess:
    return _run("verify_sbom_compliance.py", "--sbom", sbom_path, "--manifest", manifest_path, *extra)


def _walk(comps: Any) -> list[dict[str, Any]]:
    """Every component on every level (independent of sbom_common, so the test does not trust the code under test)."""
    out: list[dict[str, Any]] = []
    stack = list(reversed(comps if isinstance(comps, list) else []))
    while stack:
        c = stack.pop()
        if isinstance(c, dict):
            out.append(c)
            stack.extend(reversed(c.get("components") if isinstance(c.get("components"), list) else []))
    return out


def _enrich_demo_fixture(tmp_path: Path, fixture: str = "hierarchical_demo.cdx.json") -> Path:
    out = tmp_path / "product.cdx.json"
    proc = _run("enrich_sbom.py", "--in", FIXTURES / fixture, "--manifest", DEMO_MANIFEST, "--out", out,
                "--scan-root", DEMO_REPO, "--dist-dir", DEMO_REPO / "dist", "--artifact", DEMO_REPO / "dist" / "ExampleApp.exe")
    assert proc.returncode == 0, proc.stderr
    return out


# ----------------------------------------------------------------------------------------------
# Fixtures vom echten Werkzeug: Herkunft und Bindung an die Aufrufer
# ----------------------------------------------------------------------------------------------


def _provenance() -> dict[str, Any]:
    return _load(FIXTURES / "PROVENANCE.json")


def test_fixture_provenance_names_tool_command_and_files() -> None:
    prov = _provenance()
    assert prov["tool"]["version_output"].startswith("0.27.2+")
    assert re.fullmatch(r"[0-9a-f]{64}", prov["tool"]["asset_sha256"])
    assert len(prov["outputs"]) == 3
    for out_name, cmd in prov["outputs"].items():
        assert (FIXTURES / out_name).is_file(), out_name
        assert cmd[0] == "merge" and "--hierarchical" in cmd and cmd[cmd.index("--output-file") + 1] == out_name
        for inp in cmd[cmd.index("--input-files") + 1: cmd.index("--output-file")]:
            assert (FIXTURES / inp).is_file(), inp
        data = _load(FIXTURES / out_name)
        assert data["bomFormat"] == "CycloneDX" and data["specVersion"] == "1.6"
        # really the tool's output: nested part components, namespaced refs, the tool's empty declarations block
        assert any(isinstance(c.get("components"), list) and c["components"] for c in data["components"])
        assert "declarations" in data and "definitions" in data


PS_MERGE_CALL = "Invoke-NativeStep -Exe $cyclonedxResolved -Arguments ($cdxMergeArgs.ToArray())"


def _merge_args(text: str, start: str, end: str) -> list[str]:
    seg = text[text.index(start): text.index(end, text.index(start))]
    return re.findall(r"(--[a-z-]+|\bmerge\b|\bv1_6\b|\bjson\b)", seg)


def test_pipelines_call_the_tool_like_the_fixture_command() -> None:
    """Bind the fixture to its callers: both pipelines pass exactly the merge flags the fixture was written with."""
    fixture_flags = {a for a in _provenance()["outputs"]["hierarchical_demo.cdx.json"] if a.startswith("--") or a in {"merge", "json", "v1_6"}}
    ps1 = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8")
    sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    # the merge runs through Invoke-NativeStep (its exit code decides CYCLONEDX_CLI_MERGE_FALLBACK); the segment ends
    # at that call, so a flag added after the call does not count
    ps_flags = set(_merge_args(ps1, "$cdxMergeArgs.Add('merge')", PS_MERGE_CALL))
    sh_flags = set(_merge_args(sh, '"$CYCLONEDX_RESOLVED" merge', "else"))
    for flags in (ps_flags, sh_flags):
        assert fixture_flags <= flags, sorted(fixture_flags - flags)


@needs_cli
@pytest.mark.parametrize("out_name", ["hierarchical_demo.cdx.json", "hierarchical_demo_group.cdx.json", "hierarchical_nested.cdx.json"])
def test_live_tool_reproduces_the_checked_in_fixture(tmp_path: Path, out_name: str) -> None:
    work = tmp_path / "fx"
    shutil.copytree(FIXTURES, work)
    (work / out_name).unlink()
    proc = subprocess.run([CDX_CLI, *_provenance()["outputs"][out_name]], cwd=str(work), capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    fresh, kept = _load(work / out_name), _load(FIXTURES / out_name)
    fresh.pop("serialNumber"), kept.pop("serialNumber")
    assert fresh == kept


# ----------------------------------------------------------------------------------------------
# H1: die Kette merge (Fixture) -> enrich -> verify auf allen Ebenen
# ----------------------------------------------------------------------------------------------


def test_h1_enrich_fills_nested_components_of_the_hierarchical_merge(tmp_path: Path) -> None:
    product = _load(_enrich_demo_fixture(tmp_path))
    nested = {c["name"]: c for top in product["components"] for c in _walk(top.get("components"))}
    assert set(nested) == {"DemoPolyglotAppCore", "example-dual-licensed-lib"}, sorted(nested)
    core = nested["DemoPolyglotAppCore"]
    assert core["supplier"]["name"] == "Example Corp", core
    assert core["licenses"], core
    assert any(h.get("alg") == "SHA-512" for h in core.get("hashes", [])), "dist/ExampleApp.exe is hashed on the nested component"
    props = {p["name"] for p in core["properties"]}
    assert {"bsi:component:executable", "bsi:component:archive", "bsi:component:structured"} <= props
    # every nested component has its own entry in dependencies[] and hangs under its parent
    dep_map = {d["ref"]: d.get("dependsOn", []) for d in product["dependencies"]}
    for top in product["components"]:
        for child in top.get("components", []):
            assert child["bom-ref"] in dep_map
            assert child["bom-ref"] in dep_map[top["bom-ref"]]


def test_h1_verify_counts_all_levels_and_sees_the_nested_refs(tmp_path: Path) -> None:
    product = _enrich_demo_fixture(tmp_path)
    proc = _verify_path(product, DEMO_MANIFEST)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "dangling" not in proc.stdout + proc.stderr
    total = len(_walk(_load(product)["components"]))
    assert total == 5
    assert f"components={total};" in proc.stdout and "nested_components=2" in proc.stdout, proc.stdout
    assert "COMPONENT_LEVELS: 5 components checked on all levels (3 top-level, 2 nested; deepest level 1)" in proc.stdout


def test_h1_hierarchical_part_roots_get_no_exemption(tmp_path: Path) -> None:
    """Decision: the cyclonedx-cli path writes no binding list, so its part roots need a hash like any component."""
    product = _enrich_demo_fixture(tmp_path)
    proc = _verify_path(product, DEMO_MANIFEST, "--require-hashes", "--require-root-sha512")
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "components[0](DemoPolyglotApp-cpp): missing required hashes" in proc.stderr
    assert "components[1](demo-polyglot-ui): missing required hashes" in proc.stderr
    assert "hash requirement: 5 of 5 components checked; 0 part root(s) exempt" in proc.stderr


def test_h1_nested_component_without_version_licenses_supplier_is_named(tmp_path: Path) -> None:
    """The raw tool output (not enriched): the nested deeplib lacks version, supplier, licenses and BSI properties."""
    proc = _verify_path(FIXTURES / "hierarchical_nested.cdx.json", _write(tmp_path / "m.json", _manifest()))
    assert proc.returncode == 1
    label = "components[0].components[0].components[0](deeplib)"
    for needle in ("missing version", "missing supplier", "missing licenses", "missing property bsi:component:filename"):
        assert f"{label}: {needle}" in proc.stderr, (needle, proc.stderr)


def test_h1_nested_hash_requirement_is_counted_and_applied(tmp_path: Path) -> None:
    sbom = _sbom([_comp("top", hashed=True, components=[_comp("inner"), _comp("inner2", hashed=True)])])
    proc = _verify(tmp_path, sbom, "--require-hashes")
    assert proc.returncode == 1
    assert "components[0].components[0](inner): missing required hashes" in proc.stderr
    assert "hash requirement: 3 of 3 components checked; 0 part root(s) exempt" in proc.stderr


def test_h1_nested_excluded_dependency_does_not_slip_through(tmp_path: Path) -> None:
    sbom = _sbom([_comp("top", components=[_comp("gtest")])])
    proc = _verify(tmp_path, sbom)
    assert proc.returncode == 1 and "components[0].components[0](gtest): excluded dependency leaked into SBOM by name" in proc.stderr


def test_h1_metadata_component_components_are_checked(tmp_path: Path) -> None:
    sub = _comp("subsys", ref="sub-1")
    sub.pop("supplier")
    sbom = _sbom([_comp("top")])
    sbom["metadata"]["component"]["components"] = [sub]
    proc = _verify(tmp_path, sbom)
    assert proc.returncode == 1 and "metadata.component.components[0](subsys): missing supplier" in proc.stderr, proc.stderr


@pytest.mark.parametrize("bad,needle", [
    pytest.param(None, "components[0].components must be a JSON array, got null", id="null"),
    pytest.param({"name": "x"}, "components[0].components must be a JSON array, got object", id="object"),
    pytest.param([42], "components[0].components[0]: must be an object", id="non-object-item"),
])
def test_h1_nested_container_of_wrong_shape_is_a_finding(tmp_path: Path, bad: Any, needle: str) -> None:
    proc = _verify(tmp_path, _sbom([_comp("top", components=bad)]))
    assert proc.returncode == 1 and needle in proc.stderr, proc.stderr


@pytest.mark.parametrize("bad", [None, {"x": 1}, [42]])
def test_h1_enrich_rejects_a_nested_container_of_wrong_shape(tmp_path: Path, bad: Any) -> None:
    src = _write(tmp_path / "in.json", _sbom([_comp("top", components=bad)]))
    proc = _run("enrich_sbom.py", "--in", src, "--manifest", _write(tmp_path / "m.json", _manifest()), "--out", tmp_path / "o.json")
    assert proc.returncode == 2 and "components[0].components" in proc.stderr, proc.stderr
    assert not (tmp_path / "o.json").exists()


def test_h1_dependencies_and_bom_ref_uniqueness_over_all_levels(tmp_path: Path) -> None:
    root_ref = "pkg:generic/nestapp@2.0.0"
    inner = _comp("inner", ref="inner-ref")
    dup = _comp("dup", ref="pkg:pypi/top@1.0.0")  # same bom-ref as its top-level parent
    sbom = _sbom([_comp("top", components=[inner, dup])],
                 deps=[{"ref": root_ref, "dependsOn": ["pkg:pypi/top@1.0.0"]},
                       {"ref": "pkg:pypi/top@1.0.0", "dependsOn": ["inner-ref", "nowhere"]},
                       {"ref": "inner-ref", "dependsOn": []}])
    proc = _verify(tmp_path, sbom)
    assert proc.returncode == 1
    assert "components[0].components[1](dup): duplicate bom-ref (pkg:pypi/top@1.0.0)" in proc.stderr
    assert "dangling dependsOn ref (inner-ref)" not in proc.stderr, "a nested ref is a valid dependency target"
    assert "dangling dependsOn ref (nowhere)" in proc.stderr


def test_h1_deep_nesting_is_walked_without_recursion(tmp_path: Path) -> None:
    leaf: dict[str, Any] = _comp("lvl-300", ref="r300", hashed=True)
    for i in range(299, 0, -1):
        leaf = _comp(f"lvl-{i}", ref=f"r{i}", hashed=True, components=[leaf])
    proc = _verify(tmp_path, _sbom([leaf]), "--require-hashes")
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert "COMPONENT_LEVELS: 300 components checked on all levels (1 top-level, 299 nested; deepest level 299)" in proc.stdout


# ----------------------------------------------------------------------------------------------
# H2: Teilwurzel-Regel im hierarchischen Ergebnis so streng wie im flachen
# ----------------------------------------------------------------------------------------------


def test_h2_tool_copied_marks_on_every_level_never_exempt(tmp_path: Path) -> None:
    """Forged marks + forged list + forged merge_sboms.py tool entry in a part, through the real tool output."""
    product = tmp_path / "p.cdx.json"
    proc = _run("enrich_sbom.py", "--in", FIXTURES / "hierarchical_nested.cdx.json", "--manifest",
                _write(tmp_path / "m.json", _manifest()), "--out", product, "--version", "2.0.0")
    assert proc.returncode == 0, proc.stderr
    assert PART_ROOT_REFS not in {p["name"] for p in _load(product)["metadata"].get("properties", [])}
    v = _verify_path(product, tmp_path / "m.json", "--require-hashes")
    assert v.returncode == 1
    assert "components[0](nestvendor): carries sbomkit:merge:part_root=true but its bom-ref is not listed" in v.stderr
    for label in ("components[0].components[0](innerlib)", "components[0].components[0].components[0](deeplib)"):
        assert f"{label}: carries {PART_ROOT}=true on a nested component" in v.stderr, (label, v.stderr)
    assert "0 part root(s) exempt" in v.stderr and "exempt: " not in v.stderr


def test_h2_nested_mark_is_never_bound_even_if_listed_and_under_the_root(tmp_path: Path) -> None:
    root_ref = "pkg:generic/nestapp@2.0.0"
    inner = _comp("inner", ref="inner-ref", properties=[*_comp("x")["properties"], {"name": PART_ROOT, "value": "true"}])
    sbom = _sbom([_comp("top", hashed=True, components=[inner])],
                 deps=[{"ref": root_ref, "dependsOn": ["pkg:pypi/top@1.0.0", "inner-ref"]}],
                 properties=[{"name": PART_ROOT_REFS, "value": json.dumps(["inner-ref"])}])
    proc = _verify(tmp_path, sbom, "--require-hashes")
    assert proc.returncode == 1
    assert "components[0].components[0](inner): carries" in proc.stderr and "nested component" in proc.stderr
    assert "components[0].components[0](inner): missing required hashes" in proc.stderr
    bound, problems = sbom_common.bound_part_root_refs(sbom)
    assert bound == set() and len(problems) == 1


def test_h2_nested_twin_of_a_bound_part_root_does_not_inherit_the_exemption(tmp_path: Path) -> None:
    root_ref = "pkg:generic/nestapp@2.0.0"
    part_root = _comp("sub", properties=[*_comp("x")["properties"], {"name": PART_ROOT, "value": "true"}])
    twin = _comp("twin", ref=part_root["bom-ref"])  # no mark, no hash, same bom-ref as the bound part root
    sbom = _sbom([_comp("alpha", hashed=True, components=[twin]), part_root],
                 properties=[{"name": PART_ROOT_REFS, "value": json.dumps([part_root["bom-ref"]])}])
    assert sbom["dependencies"][0]["ref"] == root_ref
    proc = _verify(tmp_path, sbom, "--require-hashes", "--part-roots", str(_part_roots_file(tmp_path, sbom)))
    assert proc.returncode == 1
    assert "components[0].components[0](twin): duplicate bom-ref" in proc.stderr
    assert "components[0].components[0](twin): missing required hashes" in proc.stderr
    assert "hash requirement: 2 of 3 components checked; 1 part root(s) exempt: sub" in proc.stderr


def test_h2_marked_nested_twin_of_a_bound_part_root_is_not_exempt(tmp_path: Path) -> None:
    """Even with the mark copied onto it, a nested entry with the bound ref never shares the exemption."""
    mark = [*_comp("x")["properties"], {"name": PART_ROOT, "value": "true"}]
    part_root = _comp("sub", properties=list(mark))
    twin = _comp("twin", ref=part_root["bom-ref"], properties=list(mark))
    sbom = _sbom([_comp("alpha", hashed=True, components=[twin]), part_root],
                 properties=[{"name": PART_ROOT_REFS, "value": json.dumps([part_root["bom-ref"]])}])
    proc = _verify(tmp_path, sbom, "--require-hashes", "--part-roots", str(_part_roots_file(tmp_path, sbom)))
    assert proc.returncode == 1
    assert "components[0].components[0](twin): missing required hashes" in proc.stderr
    assert "1 part root(s) exempt: sub" in proc.stderr and "twin" not in proc.stderr.split("exempt:")[-1]


def test_h2_unmarked_top_level_duplicate_of_a_bound_part_root_is_not_exempt(tmp_path: Path) -> None:
    mark = [*_comp("x")["properties"], {"name": PART_ROOT, "value": "true"}]
    part_root = _comp("sub", properties=list(mark))
    dup = _comp("dup", ref=part_root["bom-ref"])
    sbom = _sbom([part_root, dup, _comp("alpha", hashed=True)],
                 properties=[{"name": PART_ROOT_REFS, "value": json.dumps([part_root["bom-ref"]])}])
    proc = _verify(tmp_path, sbom, "--require-hashes", "--part-roots", str(_part_roots_file(tmp_path, sbom)))
    assert proc.returncode == 1
    assert "components[1](dup): duplicate bom-ref" in proc.stderr
    assert "components[1](dup): missing required hashes" in proc.stderr
    assert "hash requirement: 2 of 3 components checked; 1 part root(s) exempt: sub" in proc.stderr


def test_h1_enrich_hangs_a_nested_component_under_its_parent_not_the_root(tmp_path: Path) -> None:
    root_ref = "pkg:generic/nestapp@2.0.0"
    sbom = _sbom([_comp("top", components=[_comp("inner", ref="inner-ref")])], deps=[{"ref": root_ref, "dependsOn": []}])
    out = tmp_path / "o.json"
    proc = _run("enrich_sbom.py", "--in", _write(tmp_path / "in.json", sbom), "--manifest",
                _write(tmp_path / "m.json", _manifest()), "--out", out, "--version", "2.0.0")
    assert proc.returncode == 0, proc.stderr
    dep_map = {d["ref"]: d["dependsOn"] for d in _load(out)["dependencies"]}
    assert dep_map["pkg:pypi/top@1.0.0"] == ["inner-ref"]
    assert "inner-ref" not in dep_map[root_ref] and dep_map["inner-ref"] == []


def test_h2_flat_bound_mark_still_exempts(tmp_path: Path) -> None:
    """Guard against a false red: the flat merge's own binding keeps working with nested children present."""
    part_root = _comp("sub", properties=[*_comp("x")["properties"], {"name": PART_ROOT, "value": "true"}],
                      components=[_comp("child", hashed=True)])
    sbom = _sbom([_comp("alpha", hashed=True), part_root],
                 properties=[{"name": PART_ROOT_REFS, "value": json.dumps([part_root["bom-ref"]])}])
    proc = _verify(tmp_path, sbom, "--require-hashes", "--part-roots", str(_part_roots_file(tmp_path, sbom)))
    assert proc.returncode == 0, proc.stderr
    assert "hash requirement: 2 of 3 components checked; 1 part root(s) exempt: sub" in proc.stdout


# ----------------------------------------------------------------------------------------------
# H3: merge_sboms.py und ingest_upstream_sboms.py mit verschachtelten Eingaben
# ----------------------------------------------------------------------------------------------


def _part(root_name: str, comps: list[dict[str, Any]], deps: list[dict[str, Any]]) -> dict[str, Any]:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "bom-ref": f"{root_name}-root", "name": root_name,
                                       "version": "1.0", "purl": f"pkg:generic/{root_name}@1.0"}},
            "components": comps, "dependencies": deps}


def test_h3_flat_merge_keeps_nested_refs_unique_edges_and_strips_nested_marks(tmp_path: Path) -> None:
    mark = [{"name": PART_ROOT, "value": "true"}, {"name": "sbomkit:placeholder:version", "value": "true"}]
    a = _part("parta", [_comp("outer", ref="outer", components=[_comp("nested", ref="n1", properties=list(mark))])],
              [{"ref": "parta-root", "dependsOn": ["outer"]}, {"ref": "outer", "dependsOn": ["n1"]}])
    b = _part("partb", [_comp("other", ref="n1")], [{"ref": "partb-root", "dependsOn": ["n1"]}])
    out = tmp_path / "merged.json"
    proc = _run("merge_sboms.py", "--inputs", _write(tmp_path / "a.json", a), _write(tmp_path / "b.json", b),
                "--out", out, "--product-name", "NestApp", "--product-version", "2.0.0")
    assert proc.returncode == 0, proc.stderr
    merged = _load(out)
    every = _walk(merged["components"])
    refs = [c["bom-ref"] for c in every]
    assert len(refs) == len(set(refs)), refs
    nested = next(c for c in every if c["name"] == "nested")
    assert not [p for p in nested.get("properties", []) if sbom_common.is_kit_mark(p.get("name"))], nested
    outer = next(c for c in merged["components"] if c["name"] == "outer")
    dep_map = {d["ref"]: d["dependsOn"] for d in merged["dependencies"]}
    assert nested["bom-ref"] in dep_map[outer["bom-ref"]], "the edge to the nested component survives the merge"
    props = {p["name"]: p["value"] for p in merged["metadata"]["properties"]}
    assert "sbomkit:merge:dropped_unresolved_refs" not in props, props


def test_h3_part_root_listed_nested_in_another_part_keeps_the_hash_requirement(tmp_path: Path) -> None:
    a = _part("parta", [_comp("x", ref="x")], [{"ref": "parta-root", "dependsOn": ["x"]}])
    nested_twin = {**_comp("partb-file", ref="pb"), "name": "parta", "version": "1.0", "purl": "pkg:generic/parta@1.0"}
    b = _part("partb", [_comp("y", ref="y", components=[nested_twin])], [{"ref": "partb-root", "dependsOn": ["y"]}])
    out = tmp_path / "merged.json"
    proc = _run("merge_sboms.py", "--inputs", _write(tmp_path / "a.json", a), _write(tmp_path / "b.json", b),
                "--out", out, "--product-name", "NestApp", "--product-version", "2.0.0")
    assert proc.returncode == 0, proc.stderr
    merged = _load(out)
    marked = [c["name"] for c in merged["components"] if sbom_common.property_values(c, PART_ROOT)]
    assert marked == ["partb"], marked


def test_h3_folded_part_root_keeps_its_sub_components(tmp_path: Path) -> None:
    """A part root without own evidence folds into the product root; its metadata.component.components stay."""
    a = _part("parta", [_comp("x", ref="x")], [{"ref": "parta-root", "dependsOn": ["x", "sub-a"]}])
    a["metadata"]["component"].pop("purl")
    a["metadata"]["component"]["components"] = [_comp("sub-of-root", ref="sub-a")]
    out = tmp_path / "merged.json"
    proc = _run("merge_sboms.py", "--inputs", _write(tmp_path / "a.json", a), "--out", out,
                "--product-name", "NestApp", "--product-version", "2.0.0")
    assert proc.returncode == 0, proc.stderr
    merged = _load(out)
    assert "MERGE_COLLAPSED_PART_ROOTS" in proc.stdout
    assert [c["name"] for c in merged["components"]] == ["x", "sub-of-root"]
    root_ref = merged["metadata"]["component"]["bom-ref"]
    assert "sub-a" in {d["ref"]: d["dependsOn"] for d in merged["dependencies"]}[root_ref]


def test_h1_enrich_drops_nested_file_evidence_records_and_counts_them(tmp_path: Path) -> None:
    record = {"type": "file", "bom-ref": "lockfile-rec", "name": "frontend/package-lock.json"}
    sbom = _sbom([_comp("top", components=[record, _comp("kept")])],
                 deps=[{"ref": "pkg:generic/nestapp@2.0.0", "dependsOn": ["pkg:pypi/top@1.0.0"]},
                       {"ref": "pkg:pypi/top@1.0.0", "dependsOn": ["lockfile-rec"]}])
    out = tmp_path / "o.json"
    proc = _run("enrich_sbom.py", "--in", _write(tmp_path / "in.json", sbom), "--manifest",
                _write(tmp_path / "m.json", _manifest()), "--out", out, "--version", "2.0.0")
    assert proc.returncode == 0, proc.stderr
    product = _load(out)
    assert [c["name"] for c in product["components"][0]["components"]] == ["kept"]
    props = {p["name"]: p["value"] for p in product["metadata"]["properties"]}
    assert props["sbom:enrich:dropped_file_evidence_records"] == "1"
    assert "lockfile-rec" not in json.dumps(product["dependencies"])


def test_h1_enrich_does_not_add_a_vendored_component_that_is_listed_nested(tmp_path: Path) -> None:
    vend = {"name": "paho-mqtt", "version": "1.6.1", "purl": "pkg:pypi/paho-mqtt@1.6.1", "license": "EPL-2.0",
            "supplier": "Eclipse Foundation", "path": "vendor/paho/__init__.py"}
    nested_paho = {**_comp("paho-mqtt", ref="paho-nested"), "version": "1.6.1", "purl": "pkg:pypi/paho-mqtt@1.6.1"}
    sbom = _sbom([_comp("top", components=[nested_paho])])
    man = {**_manifest(), "vendored_components": [vend]}
    out = tmp_path / "o.json"
    proc = _run("enrich_sbom.py", "--in", _write(tmp_path / "in.json", sbom), "--manifest", _write(tmp_path / "m.json", man),
                "--out", out, "--version", "2.0.0")
    assert proc.returncode == 0, proc.stderr
    names = [c["name"] for c in _walk(_load(out)["components"])]
    assert names.count("paho-mqtt") == 1, names


def test_h3_ingest_keeps_nested_structure_of_a_hierarchical_base(tmp_path: Path) -> None:
    base = _load(FIXTURES / "hierarchical_nested.cdx.json")
    staging = tmp_path / "staging"
    staging.mkdir()
    (staging / "extra-1.0.zip").write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    out = tmp_path / "ingested.json"
    proc = _run("ingest_upstream_sboms.py", "--staging-dir", staging, "--base-sbom", _write(tmp_path / "base.json", base),
                "--out", out, "--product-version", "2.0.0")
    assert proc.returncode == 0, proc.stderr
    merged = _load(out)
    every = _walk(merged["components"])
    for c in every:
        assert not [p for p in c.get("properties", []) if sbom_common.is_kit_mark(p.get("name"))], c["name"]
    assert any(p["name"] == "vendor:keep" for c in every for p in c.get("properties", []))
    dep_map = {d["ref"]: d["dependsOn"] for d in merged["dependencies"]}
    assert "nestvendor@1.0:deep" in dep_map.get("nestvendor@1.0:inner", []), "edges between nested components survive"


# ----------------------------------------------------------------------------------------------
# H4: Schema-Gueltigkeit (vom echten "cyclonedx validate" gefunden)
# ----------------------------------------------------------------------------------------------


def _license_ids(bom: dict[str, Any]) -> list[str]:
    every = _walk(bom.get("components")) + [bom["metadata"]["component"]]
    return [str(lic["license"]["id"]) for c in every for lic in c.get("licenses", [])
            if isinstance(lic, dict) and isinstance(lic.get("license"), dict) and "id" in lic["license"]]


def test_h4_enrich_writes_licenseref_as_expression_not_as_spdx_id(tmp_path: Path) -> None:
    product = _load(_enrich_demo_fixture(tmp_path))
    assert not [i for i in _license_ids(product) if i.startswith("LicenseRef-")], _license_ids(product)
    core = next(c for c in _walk(product["components"]) if c["name"] == "DemoPolyglotAppCore")
    assert core["licenses"] == [{"expression": "LicenseRef-ExampleCorp-Commercial"}]


def test_h4_ingest_converts_a_supplier_licenseref_id(tmp_path: Path) -> None:
    import ingest_upstream_sboms

    assert ingest_upstream_sboms._normalize_licenses([{"license": {"id": "LicenseRef-Vendor-EULA"}}]) == [
        {"expression": "LicenseRef-Vendor-EULA"}]
    assert ingest_upstream_sboms._normalize_licenses([{"license": {"id": "MIT"}}]) == [{"license": {"id": "MIT"}}]


@needs_cli
@pytest.mark.parametrize("fixture", ["hierarchical_demo.cdx.json", "hierarchical_demo_group.cdx.json"])
def test_h4_chain_output_passes_the_real_schema_validation(tmp_path: Path, fixture: str) -> None:
    product = _enrich_demo_fixture(tmp_path, fixture)
    proc = subprocess.run([CDX_CLI, "validate", "--input-file", str(product), "--input-format", "json", "--fail-on-errors"],
                          capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stdout[-3000:]


@needs_cli
def test_h4_full_live_chain_merge_enrich_validate_verify(tmp_path: Path) -> None:
    merged = tmp_path / "merged.cdx.json"
    parts = [DEMO_REPO / "sample_inputs" / "subsystem_cpp.cdx.json", DEMO_REPO / "sample_inputs" / "subsystem_ui.cdx.json"]
    proc = subprocess.run([CDX_CLI, "merge", "--input-files", *map(str, parts), "--output-file", str(merged),
                           "--output-format", "json", "--output-version", "v1_6", "--hierarchical",
                           "--name", "DemoPolyglotApp", "--version", "1.2.3"], capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    product = tmp_path / "product.cdx.json"
    enr = _run("enrich_sbom.py", "--in", merged, "--manifest", DEMO_MANIFEST, "--out", product, "--scan-root", DEMO_REPO,
               "--dist-dir", DEMO_REPO / "dist", "--artifact", DEMO_REPO / "dist" / "ExampleApp.exe")
    assert enr.returncode == 0, enr.stderr
    val = subprocess.run([CDX_CLI, "validate", "--input-file", str(product), "--input-format", "json", "--fail-on-errors"],
                         capture_output=True, text=True, timeout=300)
    assert val.returncode == 0, val.stdout[-3000:]
    ver = _verify_path(product, DEMO_MANIFEST, "--require-root-sha512")
    assert ver.returncode == 0, ver.stdout + ver.stderr
    assert "COMPONENT_LEVELS: 5 components checked on all levels (3 top-level, 2 nested; deepest level 1)" in ver.stdout


# ----------------------------------------------------------------------------------------------
# H5: 0 Komponenten werden immer genannt
# ----------------------------------------------------------------------------------------------


def test_h5_zero_components_with_other_defects_is_named_and_exit_2(tmp_path: Path) -> None:
    sbom = _sbom([])
    sbom["serialNumber"] = "not-a-urn"
    proc = _verify(tmp_path, sbom)
    assert proc.returncode == 2, (proc.returncode, proc.stderr)
    assert "serialNumber must be a valid" in proc.stderr, "the other findings are still listed"
    assert "  - components: 0 components on any level (no component rule was checked)" in proc.stderr
    assert "FATAL_NOTHING_VERIFIED: SBOM_HAS_ZERO_COMPONENTS" in proc.stderr
    assert "SBOM_COMPLIANCE_PASS" not in proc.stdout


def test_h5_zero_components_alone_stays_exit_2_and_is_listed(tmp_path: Path) -> None:
    proc = _verify(tmp_path, _sbom([]))
    assert proc.returncode == 2
    assert "FATAL_NOTHING_VERIFIED: SBOM_HAS_ZERO_COMPONENTS" in proc.stderr
    assert "components: 0 components on any level" in proc.stderr


def test_h5_only_nested_components_are_not_zero(tmp_path: Path) -> None:
    sbom = _sbom([])
    sbom["metadata"]["component"]["components"] = [_comp("only-sub", ref="s1")]
    proc = _verify(tmp_path, sbom)
    assert proc.returncode == 0, proc.stderr
    assert "components=1;" in proc.stdout and "SBOM_HAS_ZERO_COMPONENTS" not in proc.stderr
