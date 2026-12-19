"""Review 2026-11-28, CR-M03 / CR-M04: wrong content in the merged/enriched product SBOM.

CR-M03: the product root (metadata.component) was a copy of the first part's root (purl, license, hash, type of
`agent-core` under the name of the product) and the roots of parts 2..n vanished.
CR-M04: enrich_sbom.py overwrote values the SBOM already carried and wrote `EnterpriseProduct`, `0.0.0`,
`unknown provenance` as facts; an unresolvable `version_source` silently became `0.0.0`.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import enrich_sbom  # noqa: E402
import ingest_upstream_sboms  # noqa: E402
import merge_sboms  # noqa: E402

SHA512_A = "ab" * 64


# ----------------------------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------------------------


def _part(root: dict | None, comps: list[dict], deps: list[dict]) -> dict:
    bom: dict = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": comps, "dependencies": deps}
    if root is not None:
        bom["metadata"] = {"component": root}
    return bom


def _agent_core_part() -> dict:
    return _part(
        {"bom-ref": "agent-core-root", "type": "library", "name": "agent-core", "version": "2.1.0",
         "purl": "pkg:generic/agent-core@2.1.0", "licenses": [{"license": {"id": "MIT"}}],
         "hashes": [{"alg": "SHA-512", "content": SHA512_A}]},
        [{"bom-ref": "pkg:conan/zlib@1.3.1", "type": "library", "name": "zlib", "version": "1.3.1",
          "purl": "pkg:conan/zlib@1.3.1"}],
        [{"ref": "agent-core-root", "dependsOn": ["pkg:conan/zlib@1.3.1"]}],
    )


def _ui_part() -> dict:
    return _part(
        {"bom-ref": "ui-root", "type": "application", "name": "ui-shell", "version": "1.0.0", "purl": "pkg:npm/ui-shell@1.0.0"},
        [{"bom-ref": "pkg:npm/react@18.3.1", "type": "library", "name": "react", "version": "18.3.1",
          "purl": "pkg:npm/react@18.3.1"}],
        [{"ref": "ui-root", "dependsOn": ["pkg:npm/react@18.3.1"]}],
    )


def _svc_part() -> dict:
    return _part(
        {"bom-ref": "svc-root", "type": "application", "name": "svc", "version": "3.0.0", "purl": "pkg:pypi/svc@3.0.0"},
        [{"bom-ref": "pkg:pypi/flask@3.0.0", "type": "library", "name": "flask", "version": "3.0.0",
          "purl": "pkg:pypi/flask@3.0.0"}],
        [{"ref": "svc-root", "dependsOn": ["pkg:pypi/flask@3.0.0"]}],
    )


def _write(tmp_path: Path, name: str, bom: dict) -> Path:
    p = tmp_path / name
    p.write_text(json.dumps(bom), encoding="utf-8")
    return p


def _merge_cli(tmp_path: Path, parts: list[dict], *extra: str) -> tuple[int, dict | None]:
    paths = [str(_write(tmp_path, f"part{i}.cdx.json", b)) for i, b in enumerate(parts)]
    out = tmp_path / "merged.cdx.json"
    rc = merge_sboms.main(["--inputs", *paths, "--out", str(out), *extra])
    return rc, (json.loads(out.read_text(encoding="utf-8")) if out.is_file() else None)


def _deps(bom: dict) -> dict[str, list[str]]:
    return {d["ref"]: list(d.get("dependsOn", [])) for d in bom["dependencies"]}


def _by_ref(bom: dict) -> dict[str, dict]:
    return {c["bom-ref"]: c for c in bom["components"]}


# ----------------------------------------------------------------------------------------------
# CR-M03 merge_sboms.py
# ----------------------------------------------------------------------------------------------


def test_m03_product_root_inherits_nothing_and_both_part_roots_stay(tmp_path: Path) -> None:
    rc, merged = _merge_cli(tmp_path, [_agent_core_part(), _ui_part()],
                            "--product-name", "RealApp", "--product-version", "5.0")
    assert rc == 0 and merged is not None
    root = merged["metadata"]["component"]
    assert root["name"] == "RealApp" and root["version"] == "5.0" and root["type"] == "application"
    for inherited in ("purl", "licenses", "hashes", "cpe", "supplier"):
        assert inherited not in root, f"product root inherited {inherited!r} from a part: {root}"
    assert root["bom-ref"] not in {"agent-core-root", "ui-root"}

    comps = _by_ref(merged)
    core = comps.get("agent-core-root")
    assert core is not None, f"root of part 1 vanished: {sorted(comps)}"
    assert core["purl"] == "pkg:generic/agent-core@2.1.0" and core["type"] == "library"
    assert core["licenses"] == [{"license": {"id": "MIT"}}]
    assert core["hashes"] == [{"alg": "SHA-512", "content": SHA512_A}]
    ui = comps.get("ui-root")
    assert ui is not None and ui["purl"] == "pkg:npm/ui-shell@1.0.0", f"root of part 2 vanished: {sorted(comps)}"

    deps = _deps(merged)
    assert set(deps[root["bom-ref"]]) == {"agent-core-root", "ui-root"}
    assert deps["agent-core-root"] == ["pkg:conan/zlib@1.3.1"]
    assert deps["ui-root"] == ["pkg:npm/react@18.3.1"]


def test_m03_three_parts_keep_three_roots_under_the_product(tmp_path: Path) -> None:
    rc, merged = _merge_cli(tmp_path, [_agent_core_part(), _ui_part(), _svc_part()],
                            "--product-name", "RealApp", "--product-version", "5.0")
    assert rc == 0 and merged is not None
    root_ref = merged["metadata"]["component"]["bom-ref"]
    deps = _deps(merged)
    assert set(deps[root_ref]) == {"agent-core-root", "ui-root", "svc-root"}
    assert deps["svc-root"] == ["pkg:pypi/flask@3.0.0"]
    assert len(merged["components"]) == 6


def test_m03_colliding_bom_refs_between_parts_overwrite_nothing(tmp_path: Path) -> None:
    a = _part({"bom-ref": "root", "type": "application", "name": "alpha", "version": "1.0", "purl": "pkg:generic/alpha@1.0"},
              [{"bom-ref": "lib", "type": "library", "name": "liba", "version": "1", "purl": "pkg:npm/liba@1"},
               {"bom-ref": "only-in-a", "type": "library", "name": "onlya", "version": "1", "purl": "pkg:npm/onlya@1"}],
              [{"ref": "root", "dependsOn": ["lib", "only-in-a"]}])
    b = _part({"bom-ref": "root", "type": "application", "name": "beta", "version": "2.0", "purl": "pkg:generic/beta@2.0"},
              [{"bom-ref": "lib", "type": "library", "name": "libb", "version": "2", "purl": "pkg:npm/libb@2"}],
              # 'only-in-a' is not defined in this part: it must never be wired to part A's component
              [{"ref": "root", "dependsOn": ["lib", "only-in-a"]}])
    rc, merged = _merge_cli(tmp_path, [a, b], "--product-name", "RealApp", "--product-version", "5.0")
    assert rc == 0 and merged is not None

    comps = merged["components"]
    refs = [c["bom-ref"] for c in comps]
    assert len(refs) == len(set(refs)), refs
    by_name = {c["name"]: c for c in comps}
    assert {"alpha", "beta", "liba", "libb", "onlya"} <= set(by_name), sorted(by_name)
    assert by_name["alpha"]["purl"] == "pkg:generic/alpha@1.0" and by_name["beta"]["purl"] == "pkg:generic/beta@2.0"

    deps = _deps(merged)
    name_of = {c["bom-ref"]: c["name"] for c in comps}
    alpha_children = {name_of[r] for r in deps[by_name["alpha"]["bom-ref"]]}
    beta_children = {name_of[r] for r in deps[by_name["beta"]["bom-ref"]]}
    assert alpha_children == {"liba", "onlya"}
    assert beta_children == {"libb"}, f"part B was wired into part A: {beta_children}"
    root_ref = merged["metadata"]["component"]["bom-ref"]
    assert {name_of[r] for r in deps[root_ref]} == {"alpha", "beta"}
    props = {p["name"]: p["value"] for p in merged["metadata"].get("properties", [])}
    assert props.get("sbomkit:merge:dropped_unresolved_refs") == "1"


def test_m03_part_without_metadata_component(tmp_path: Path) -> None:
    rootless = _part(None,
                     [{"bom-ref": "pkg:pypi/flask@3.0.0", "type": "library", "name": "flask", "version": "3.0.0",
                       "purl": "pkg:pypi/flask@3.0.0"},
                      {"bom-ref": "pkg:pypi/jinja2@3.1.4", "type": "library", "name": "jinja2", "version": "3.1.4",
                       "purl": "pkg:pypi/jinja2@3.1.4"}],
                     [{"ref": "pkg:pypi/flask@3.0.0", "dependsOn": ["pkg:pypi/jinja2@3.1.4"]}])
    rc, merged = _merge_cli(tmp_path, [rootless, _ui_part()], "--product-name", "RealApp", "--product-version", "5.0")
    assert rc == 0 and merged is not None
    root = merged["metadata"]["component"]
    assert root["name"] == "RealApp" and "purl" not in root
    deps = _deps(merged)
    assert deps["pkg:pypi/flask@3.0.0"] == ["pkg:pypi/jinja2@3.1.4"]
    assert deps[root["bom-ref"]] == ["ui-root"]
    assert {"flask", "jinja2", "ui-shell", "react"} == {c["name"] for c in merged["components"]}


def test_m03_product_shaped_and_placeholder_part_roots_fold_into_the_product_counted(tmp_path: Path) -> None:
    """Kit auxiliary parts (ingest, vendored headers, LFS scan) name their root after the product; Syft dir roots
    and conan without consumer ref carry no version. Neither may become an invented component."""
    vendored = _part({"bom-ref": "pkg:generic/RealApp@0.0.0", "type": "application", "name": "RealApp", "version": "0.0.0",
                      "supplier": {"name": "unknown provenance"}},
                     [{"bom-ref": "pkg:generic/zlib@1.3.1", "type": "library", "name": "zlib", "version": "1.3.1",
                       "purl": "pkg:generic/zlib@1.3.1"}],
                     [{"ref": "pkg:generic/RealApp@0.0.0", "dependsOn": ["pkg:generic/zlib@1.3.1"]}])
    syft_dir = _part({"bom-ref": "dir-root", "type": "file", "name": "/src"},
                     [{"bom-ref": "pkg:pypi/flask@3.0.0", "type": "library", "name": "flask", "version": "3.0.0",
                       "purl": "pkg:pypi/flask@3.0.0"}],
                     [{"ref": "dir-root", "dependsOn": ["pkg:pypi/flask@3.0.0"]}])
    nameless = _part({"bom-ref": "x", "type": "application"}, [], [])
    rc, merged = _merge_cli(tmp_path, [vendored, syft_dir, nameless, _ui_part()],
                            "--product-name", "RealApp", "--product-version", "5.0")
    assert rc == 0 and merged is not None
    names = sorted(c["name"] for c in merged["components"])
    assert names == ["flask", "react", "ui-shell", "zlib"], names
    root = merged["metadata"]["component"]
    assert root["version"] == "5.0" and "supplier" not in root
    assert set(_deps(merged)[root["bom-ref"]]) == {"ui-root", "pkg:generic/zlib@1.3.1", "pkg:pypi/flask@3.0.0"}
    props = {p["name"]: p["value"] for p in merged["metadata"]["properties"]}
    assert props["sbomkit:merge:part_roots"] == "1"
    assert props["sbomkit:merge:product_shaped_part_roots"] == "1"
    assert props["sbomkit:merge:placeholder_part_roots"] == "1"
    assert props["sbomkit:merge:unnamed_part_roots"] == "1"


def test_m03_single_part_root_is_not_the_product_root(tmp_path: Path) -> None:
    rc, merged = _merge_cli(tmp_path, [_agent_core_part()], "--product-name", "RealApp", "--product-version", "5.0")
    assert rc == 0 and merged is not None
    root = merged["metadata"]["component"]
    assert "purl" not in root and "hashes" not in root and root["type"] == "application"
    assert "agent-core-root" in _by_ref(merged)


def test_m03_without_product_name_or_version_nothing_is_invented(tmp_path: Path, capsys) -> None:
    rc, merged = _merge_cli(tmp_path, [_agent_core_part(), _ui_part()], "--product-version", "5.0")
    err = capsys.readouterr().err
    assert rc == 2 and merged is None
    assert "FATAL_NOTHING_VERIFIED" in err and "--product-name" in err
    rc, merged = _merge_cli(tmp_path, [_agent_core_part(), _ui_part()], "--product-name", "RealApp")
    err = capsys.readouterr().err
    assert rc == 2 and merged is None
    assert "FATAL_NOTHING_VERIFIED" in err and "--product-version" in err


def test_m03_cli_out_line_and_output_flag_contract(tmp_path: Path, capsys) -> None:
    rc, merged = _merge_cli(tmp_path, [_agent_core_part(), _ui_part()], "--product-name", "RealApp", "--product-version", "5.0")
    out = capsys.readouterr().out
    assert rc == 0 and merged is not None
    assert "MERGED_SBOM:" in out and "(4 components from 2 inputs; part_roots=2)" in out
    with pytest.raises(SystemExit) as exc:
        merge_sboms.main(["--inputs", str(tmp_path / "part0.cdx.json"), "--output", str(tmp_path / "x.json")])
    assert exc.value.code == 2


def test_m03_ingest_base_sbom_root_stays_the_product_root(tmp_path: Path) -> None:
    """ingest_upstream_sboms merges the finished product SBOM: its root IS the product, not a subsystem."""
    base = _part({"type": "application", "bom-ref": "root-app", "name": "MyApp", "version": "1.0.0",
                  "hashes": [{"alg": "SHA-512", "content": SHA512_A}]},
                 [{"type": "library", "bom-ref": "base-lib", "name": "base-lib", "version": "0.1.0"}],
                 [{"ref": "root-app", "dependsOn": ["base-lib"]}])
    merged = merge_sboms.merge_cyclonedx_boms([base, _part({"bom-ref": "root-app", "name": "MyApp", "version": "1.0.0"}, [], [])],
                                              product_name="MyApp", product_version="1.0.0", roots_are_product=True)
    assert [c["name"] for c in merged["components"]] == ["base-lib"]
    root = merged["metadata"]["component"]
    assert _deps(merged)[root["bom-ref"]] == ["base-lib"]
    assert root["hashes"] == [{"alg": "SHA-512", "content": SHA512_A}]

    # the seam: ingest_upstream_sboms.py merging a finished product SBOM whose root carries the artifact hash
    import zipfile

    staging = tmp_path / "staging"
    staging.mkdir()
    with zipfile.ZipFile(staging / "foo-1.2.0.zip", "w") as zf:
        zf.writestr("foo.dll", b"bin")
    base_path = _write(tmp_path, "base.cdx.json", base)
    product, _ = ingest_upstream_sboms.ingest_packages(staging_dirs=[staging], base_sbom_path=base_path)
    names = [c["name"] for c in product["components"]]
    assert "MyApp" not in names, f"the product root was duplicated as a component: {names}"
    assert product["metadata"]["component"]["name"] == "MyApp"
    assert product["metadata"]["component"]["hashes"] == [{"alg": "SHA-512", "content": SHA512_A}]
    assert "base-lib" in _deps(product)[product["metadata"]["component"]["bom-ref"]]


# ----------------------------------------------------------------------------------------------
# CR-M04 enrich_sbom.py
# ----------------------------------------------------------------------------------------------


def _manifest(**product: str) -> dict:
    return {"schema_version": "1.0", "product": dict(product), "exclude_paths": [], "excluded_dependencies": [],
            "waivers": {"security_vex": [], "licenses": [], "operational_risks": []}}


def _sbom(root: dict | None = None, **meta: object) -> dict:
    metadata: dict = dict(meta)
    if root is not None:
        metadata["component"] = root
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": metadata,
            "components": [{"type": "library", "bom-ref": "pkg:npm/a@1", "name": "a", "version": "1", "purl": "pkg:npm/a@1"}],
            "dependencies": []}


def _enrich_cli(tmp_path: Path, bom: dict, manifest: dict, *extra: str) -> tuple[int, dict | None]:
    inp = _write(tmp_path, "merged.cdx.json", bom)
    man = _write(tmp_path, "manifest.json", manifest)
    out = tmp_path / "product.cdx.json"
    if out.exists():
        out.unlink()
    rc = enrich_sbom.main(["--in", str(inp), "--manifest", str(man), "--out", str(out), "--scan-root", str(tmp_path), *extra])
    return rc, (json.loads(out.read_text(encoding="utf-8")) if out.is_file() else None)


@pytest.mark.parametrize(("phase", "written"), [
    # review of round 4, P2-5: a value in the kit's words is written as its CycloneDX 1.6 phase ("after build" is no
    # valid value); the value already in the SBOM is still kept - as written, in cisa:generationContext
    ("after build", "post-build"),
    ("operations", "operations"),   # a valid phase stays exactly as it is
])
def test_m04_values_already_in_the_sbom_are_kept_when_the_manifest_is_silent(tmp_path: Path, phase: str,
                                                                            written: str) -> None:
    bom = _sbom({"bom-ref": "app", "type": "application", "name": "RealApp", "version": "5.0", "group": "com.real",
                 "supplier": {"name": "Real Supplier GmbH"}},
                supplier={"name": "Real Supplier GmbH"}, authors=[{"name": "Real PSIRT"}],
                lifecycles=[{"phase": phase}])
    rc, out = _enrich_cli(tmp_path, bom, _manifest())
    assert rc == 0 and out is not None
    root, meta = out["metadata"]["component"], out["metadata"]
    assert (root["name"], root["version"], root["group"]) == ("RealApp", "5.0", "com.real")
    assert root["supplier"] == {"name": "Real Supplier GmbH"}
    assert meta["supplier"] == {"name": "Real Supplier GmbH"}
    assert meta["authors"] == [{"name": "Real PSIRT"}]
    assert meta["lifecycles"] == [{"phase": written}]
    context = [p.get("value") for p in meta.get("properties") or [] if p.get("name") == "cisa:generationContext"]
    assert context == [phase], meta.get("properties")
    text = json.dumps(meta)
    assert "EnterpriseProduct" not in text and "0.0.0" not in text and "unknown provenance" not in text


def test_m04_explicit_manifest_values_win(tmp_path: Path) -> None:
    (tmp_path / "VERSION").write_text("7.1.0\n", encoding="utf-8")
    bom = _sbom({"bom-ref": "app", "type": "application", "name": "RealApp", "version": "5.0"},
                supplier={"name": "Old Supplier"})
    rc, out = _enrich_cli(tmp_path, bom, _manifest(name="ManifestApp", version_source="VERSION", supplier="Manifest Corp",
                                                   author="Manifest PSIRT", lifecycle_phase="build"))
    assert rc == 0 and out is not None
    root, meta = out["metadata"]["component"], out["metadata"]
    assert (root["name"], root["version"]) == ("ManifestApp", "7.1.0")
    assert meta["supplier"] == {"name": "Manifest Corp"} and meta["manufacturer"] == {"name": "Manifest Corp"}
    assert meta["authors"] == [{"name": "Manifest PSIRT"}]
    assert meta["lifecycles"] == [{"phase": "build"}]


@pytest.mark.parametrize(
    ("root", "manifest", "needle"),
    [
        ({"bom-ref": "app", "version": "5.0"}, {}, "product.name"),
        ({"bom-ref": "app", "name": "RealApp"}, {}, "product.version_source"),
        (None, {}, "product.name"),
        # the orchestrators pass these kit placeholders to merge_sboms.py; they are not values the SBOM proves
        ({"bom-ref": "app", "name": "EnterpriseProduct", "version": "5.0"}, {}, "product.name"),
        ({"bom-ref": "app", "name": "RealApp", "version": "0.0.0"}, {}, "product.version_source"),
    ],
)
def test_m04_missing_required_value_exits_2_instead_of_placeholder(tmp_path: Path, capsys, root, manifest, needle) -> None:
    rc, out = _enrich_cli(tmp_path, _sbom(root), _manifest(**manifest))
    err = capsys.readouterr().err
    assert rc == 2, err
    assert out is None, "no SBOM may be written when a required value is not determinable"
    assert "FATAL_NOTHING_VERIFIED" in err and needle in err and "metadata.component" in err


def test_m04_unresolvable_version_source_is_an_error_not_000(tmp_path: Path, capsys) -> None:
    bom = _sbom({"bom-ref": "app", "name": "RealApp", "version": "5.0"})
    rc, out = _enrich_cli(tmp_path, bom, _manifest(name="RealApp", version_source="build/missing_version.txt"))
    err = capsys.readouterr().err
    assert rc == 2 and out is None
    assert "FATAL_NOTHING_VERIFIED" in err and "build/missing_version.txt" in err
    # a version file without a version is just as unresolvable
    (tmp_path / "VERSION").write_text("\n\n", encoding="utf-8")
    rc, out = _enrich_cli(tmp_path, bom, _manifest(name="RealApp", version_source="VERSION"))
    assert rc == 2 and out is None
    # library API: never a silent 0.0.0
    with pytest.raises(enrich_sbom.EnrichValueError):
        enrich_sbom._resolve_version({"product": {"version_source": "nope.txt"}}, None, scan_root=tmp_path)
    assert enrich_sbom._resolve_version({"product": {}}, None, scan_root=tmp_path) is None


def test_m04_unresolvable_version_file_option_is_an_error(tmp_path: Path, capsys) -> None:
    bom = _sbom({"bom-ref": "app", "name": "RealApp", "version": "5.0"})
    rc, out = _enrich_cli(tmp_path, bom, _manifest(name="RealApp"), "--version-file", str(tmp_path / "nope.txt"))
    err = capsys.readouterr().err
    assert rc == 2 and out is None and "--version-file" in err


def test_m04_unknown_provenance_is_not_claimed_on_document_level(tmp_path: Path) -> None:
    bom = _sbom({"bom-ref": "app", "name": "RealApp", "version": "5.0"}, supplier={"name": "unknown provenance"})
    rc, out = _enrich_cli(tmp_path, bom, _manifest())
    assert rc == 0 and out is not None
    meta = out["metadata"]
    for field in ("supplier", "manufacturer", "authors"):
        assert field not in meta, f"metadata.{field} claims a provenance nobody stated: {meta.get(field)}"
    assert "supplier" not in meta["component"]
    assert "lifecycles" not in meta, "lifecycle phase was invented"
    # component level keeps the documented marker (Instruction 2.2 #10, required by verify_sbom_compliance.py)
    assert out["components"][0]["supplier"] == {"name": "unknown provenance"}


def test_m03_m04_placeholder_literals_stay_bound_to_their_writers() -> None:
    """Every placeholder literal the kit writes somewhere must be recognised by enrich_sbom.py (one source)."""
    sets = {
        "EnterpriseProduct": enrich_sbom._PLACEHOLDER_NAMES,
        "0.0.0": enrich_sbom._PLACEHOLDER_VERSIONS,
        "unknown provenance": enrich_sbom._PLACEHOLDER_PARTIES,
    }
    writers: dict[str, list[str]] = {lit: [] for lit in sets}
    for path in sorted(SCRIPTS_DIR.iterdir()):
        if path.suffix not in {".py", ".ps1", ".sh"} or path.name == "enrich_sbom.py":
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for lit in sets:
            if f'"{lit}"' in text or f"'{lit}'" in text or f":-{lit}}}" in text:
                writers[lit].append(path.name)
    for lit, found in writers.items():
        assert found, f"no writer of {lit!r} found: the check would pass on nothing"
        assert lit.lower() in sets[lit], f"{lit!r} (written by {found}) is not a placeholder for enrich_sbom.py"
    # CR-P02 (2026-11-29): the orchestrators no longer write a placeholder themselves; they take the product values
    # from product_meta.py, whose only placeholder is enrich_sbom.PLACEHOLDER_VERSION (auto mode, marked)
    for orchestrator in ("Invoke-SbomPipeline.ps1", "run_sbom_pipeline.sh"):
        assert all(orchestrator not in found for found in writers.values()), (orchestrator, writers)
    assert "product_meta.py" not in writers["0.0.0"] and "product_meta.py" not in writers["EnterpriseProduct"]
    assert enrich_sbom.PLACEHOLDER_VERSION in enrich_sbom._PLACEHOLDER_VERSIONS
    # Gegenpruefung G3: the merge no longer decides by version literals at all (own evidence decides), so there is
    # no second literal list to keep in step with enrich_sbom._PLACEHOLDER_VERSIONS
    assert not hasattr(merge_sboms, "_PLACEHOLDER_ROOT_VERSIONS")
    for literal in sorted(enrich_sbom._PLACEHOLDER_VERSIONS | {""}):
        with_purl = {"name": "lib", "version": literal, "purl": f"pkg:npm/lib@{literal or '1'}"}
        assert merge_sboms._part_root_collapse_reason(with_purl, "RealApp") is None, literal
        assert merge_sboms._part_root_collapse_reason({"name": "lib", "version": literal}, "RealApp") == "placeholder"


# ==============================================================================================
# Gegenpruefung 2026-11-29: G1 (merge/ingest), G3, G7 (merge/enrich), G9, G10, "unknown" placeholder version
# ==============================================================================================

PART_ROOT = "sbomkit:merge:part_root"
PART_ROOT_REFS = "sbomkit:merge:marked_part_root_refs"
PLACEHOLDER = "sbomkit:placeholder:version"
COLLAPSED = "sbomkit:merge:collapsed_part_roots"


def _meta_props(bom: dict) -> dict:
    return {p["name"]: p["value"] for p in bom["metadata"].get("properties", [])}


def _prop_names(comp: dict) -> list[str]:
    return [p["name"] for p in comp.get("properties", [])]


# ---- G3: a part root stays only with own evidence --------------------------------------------------


@pytest.mark.parametrize(("evidence", "kept"), [
    pytest.param({"purl": "pkg:generic/sub@1.0.0"}, True, id="purl"),
    pytest.param({"cpe": "cpe:2.3:a:x:sub:1.0.0:*:*:*:*:*:*:*"}, True, id="cpe"),
    pytest.param({"hashes": [{"alg": "SHA-512", "content": SHA512_A}]}, True, id="hash"),
    pytest.param({"licenses": [{"license": {"id": "MIT"}}]}, True, id="license"),
    pytest.param({}, False, id="nothing"),
    pytest.param({"hashes": [], "licenses": [], "purl": " ", "supplier": {"name": "x"}}, False, id="empty-evidence"),
    pytest.param({"hashes": {}, "licenses": {}}, False, id="evidence-of-wrong-type"),
])
def test_g3_part_root_kept_only_with_own_evidence(tmp_path: Path, evidence: dict, kept: bool) -> None:
    root = {"bom-ref": "sub-root", "type": "application", "name": "subsystem", "version": "1.0.0", **evidence}
    part = _part(root, [{"bom-ref": "pkg:npm/a@1", "type": "library", "name": "a", "version": "1", "purl": "pkg:npm/a@1"}],
                 [{"ref": "sub-root", "dependsOn": ["pkg:npm/a@1"]}])
    rc, merged = _merge_cli(tmp_path, [part], "--product-name", "RealApp", "--product-version", "5.0")
    assert rc == 0 and merged is not None
    names = {c["name"] for c in merged["components"]}
    props = _meta_props(merged)
    root_ref = merged["metadata"]["component"]["bom-ref"]
    if kept:
        assert "subsystem" in names and props["sbomkit:merge:part_roots"] == "1"
        assert COLLAPSED not in props
    else:
        assert "subsystem" not in names, "a part root without own evidence became a component"
        assert props["sbomkit:merge:part_roots"] == "0" and props["sbomkit:merge:placeholder_part_roots"] == "1"
        assert json.loads(props[COLLAPSED]) == [{"name": "subsystem", "version": "1.0.0", "reason": "placeholder"}]
        assert _deps(merged)[root_ref] == ["pkg:npm/a@1"], "its edges hang under the product root"


def test_g3_product_shaped_root_is_recognised_case_insensitively(tmp_path: Path, capsys) -> None:
    part = _part({"bom-ref": "r", "type": "application", "name": "realapp", "version": "0.0.0"},
                 [{"bom-ref": "pkg:npm/a@1", "type": "library", "name": "a", "version": "1", "purl": "pkg:npm/a@1"}],
                 [{"ref": "r", "dependsOn": ["pkg:npm/a@1"]}])
    rc, merged = _merge_cli(tmp_path, [part], "--product-name", "RealApp", "--product-version", "5.0")
    assert rc == 0 and merged is not None
    props = _meta_props(merged)
    assert props.get("sbomkit:merge:product_shaped_part_roots") == "1", props
    assert "sbomkit:merge:placeholder_part_roots" not in props
    out = capsys.readouterr().out
    assert "MERGE_COLLAPSED_PART_ROOTS: 1 part root(s)" in out and "realapp@0.0.0 (product_shaped)" in out, out


def test_g3_rpm_collection_root_does_not_survive_merge_enrich_verify(tmp_path: Path) -> None:
    """The seam rpm_list_to_cdx.py -> merge -> enrich -> verify: before, 'rhel-9-rpm-packages 1.0.0' became a
    component with a purl invented by enrich and was exempt from the hash requirement."""
    import subprocess

    def run(script: str, *args: object) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / script), *map(str, args)],
                              capture_output=True, text=True, timeout=300)

    (tmp_path / "VERSION").write_text("5.0.0\n", encoding="utf-8")
    manifest = _write(tmp_path, "manifest.json", {
        "schema_version": "1.0", "product": {"name": "RealApp", "version_source": "VERSION", "supplier": "Example Corp",
                                             "author": "Example PSIRT", "lifecycle_phase": "build"},
        "exclude_paths": [], "excluded_dependencies": [], "policy": {},
        "waivers": {"security_vex": [], "licenses": [], "operational_risks": []}})
    (tmp_path / "packages.csv").write_text(
        "name,version,release,arch,license,vendor,sha512\n" + f"curl,8.9.1,2.el9,x86_64,curl,Enterprise Linux,{'11' * 64}\n",
        encoding="utf-8")
    assert run("rpm_list_to_cdx.py", "--in", tmp_path / "packages.csv", "--out", tmp_path / "rpm.cdx.json",
               "--distro", "rhel-9").returncode == 0
    rpm_root = json.loads((tmp_path / "rpm.cdx.json").read_text(encoding="utf-8"))["metadata"]["component"]
    assert merge_sboms._part_root_collapse_reason(rpm_root, "RealApp") == "placeholder", rpm_root
    merge = run("merge_sboms.py", "--inputs", tmp_path / "rpm.cdx.json", "--out", tmp_path / "merged.json",
                "--product-name", "RealApp", "--product-version", "5.0.0")
    assert merge.returncode == 0, merge.stderr
    assert f"{rpm_root['name']}@{rpm_root['version']} (placeholder)" in merge.stdout, merge.stdout
    assert run("enrich_sbom.py", "--in", tmp_path / "merged.json", "--manifest", manifest, "--out", tmp_path / "product.json",
               "--scan-root", tmp_path).returncode == 0
    product = json.loads((tmp_path / "product.json").read_text(encoding="utf-8"))
    assert [c["name"] for c in product["components"]] == ["curl"], product["components"]
    collapsed = json.loads(_meta_props(product)[COLLAPSED])
    assert collapsed == [{"name": rpm_root["name"], "version": rpm_root["version"], "reason": "placeholder"}]
    verify = run("verify_sbom_compliance.py", "--sbom", tmp_path / "product.json", "--manifest", manifest, "--require-hashes")
    assert verify.returncode == 0, verify.stderr
    assert "hash requirement: 1 of 1 components checked; 0 part root(s) exempt" in verify.stdout


# ---- G1: kit marks never come in from outside -----------------------------------------------------


def _marked_part() -> dict:
    return _part(
        {"bom-ref": "core-root", "type": "application", "name": "agent-core", "version": "2.1.0",
         "purl": "pkg:generic/agent-core@2.1.0",
         "properties": [{"name": PART_ROOT, "value": "true"}, {"name": PLACEHOLDER, "value": "true"},
                        {"name": "team:owner", "value": "core"}]},
        [{"bom-ref": "pkg:conan/zlib@1.3.1", "type": "library", "name": "zlib", "version": "1.3.1", "purl": "pkg:conan/zlib@1.3.1",
          "properties": [{"name": PART_ROOT, "value": "true"}, {"name": "sbomkit:merge:whatever", "value": "1"},
                         {"name": "syft:location:0:path", "value": "lib/zlib.dll"}]},
         {"bom-ref": "pkg:npm/b@1", "type": "library", "name": "b", "version": "1", "purl": "pkg:npm/b@1",
          "properties": [{"name": PLACEHOLDER, "value": "true"}]}],
        [{"ref": "core-root", "dependsOn": ["pkg:conan/zlib@1.3.1", "pkg:npm/b@1"]}],
    )


def test_g1_merge_removes_incoming_kit_marks_and_lists_its_own(tmp_path: Path) -> None:
    rc, merged = _merge_cli(tmp_path, [_marked_part(), _ui_part()], "--product-name", "RealApp", "--product-version", "5.0")
    assert rc == 0 and merged is not None
    by_name = {c["name"]: c for c in merged["components"]}
    assert _prop_names(by_name["zlib"]) == ["syft:location:0:path"], "incoming kit marks survived on a component"
    assert "properties" not in by_name["b"], "a component whose only property was a kit mark keeps an empty list"
    assert _prop_names(by_name["agent-core"]) == ["team:owner", PART_ROOT], by_name["agent-core"]
    assert json.loads(_meta_props(merged)[PART_ROOT_REFS]) == ["core-root", "ui-root"]
    import sbom_common

    bound, problems = sbom_common.bound_part_root_refs(merged)
    assert bound == {"core-root", "ui-root"} and problems == []


def test_g1_roots_are_product_keeps_only_the_marks_the_base_merge_bound(tmp_path: Path) -> None:
    rc, base = _merge_cli(tmp_path, [_agent_core_part(), _ui_part()], "--product-name", "RealApp", "--product-version", "5.0")
    assert rc == 0 and base is not None
    # an extra hand-made mark in the base SBOM that the base merge did not bind
    base["components"].append({"bom-ref": "pkg:npm/forged@1", "type": "library", "name": "forged", "version": "1",
                               "purl": "pkg:npm/forged@1", "properties": [{"name": PART_ROOT, "value": "true"}]})
    upstream = _part({"bom-ref": "u", "name": "RealApp", "version": "5.0"},
                     [{"bom-ref": "u-sub", "type": "library", "name": "u-sub", "version": "1", "purl": "pkg:npm/u-sub@1",
                       "properties": [{"name": PART_ROOT, "value": "true"}]}], [{"ref": "u", "dependsOn": ["u-sub"]}])
    merged = merge_sboms.merge_cyclonedx_boms([base, upstream], product_name="RealApp", product_version="5.0",
                                              roots_are_product=True)
    marked = sorted(c["name"] for c in merged["components"] if PART_ROOT in _prop_names(c))
    # G2-gate-03 (Nachbesserung): no mark of the base SBOM survives either; the exemption rests on the companion
    # file of the merge (merge_sboms.py --part-roots-out), never on document data
    assert marked == [], marked


def test_g1_bound_marks_survive_merge_enrich_ingest_verify(tmp_path: Path) -> None:
    """The documented chain keeps the exemption honest: merge records its part roots in the companion file, enrich
    rewrites refs (the file still matches by purl), ingest drops every kit mark (G2-gate-03: no exemption after it)."""
    import subprocess
    import zipfile

    def run(script: str, *args: object) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / script), *map(str, args)],
                              capture_output=True, text=True, timeout=300)

    leak = "path+file:///C:/Users/someone/ws/crates/sub#sub@1.0.0"
    part = _part({"bom-ref": leak, "type": "application", "name": "sub", "version": "1.0.0", "purl": "pkg:cargo/sub@1.0.0",
                  "licenses": [{"license": {"id": "MIT"}}]},
                 [{"bom-ref": "pkg:cargo/serde@1.0.0", "type": "library", "name": "serde", "version": "1.0.0",
                   "purl": "pkg:cargo/serde@1.0.0", "licenses": [{"license": {"id": "MIT"}}],
                   "hashes": [{"alg": "SHA-512", "content": SHA512_A}]}],
                 [{"ref": leak, "dependsOn": ["pkg:cargo/serde@1.0.0"]}])
    manifest = _write(tmp_path, "manifest.json", {
        "schema_version": "1.0", "product": {"name": "RealApp", "supplier": "Example Corp", "author": "Example PSIRT",
                                             "lifecycle_phase": "build"},
        "exclude_paths": [], "excluded_dependencies": [], "policy": {},
        "waivers": {"security_vex": [], "licenses": [], "operational_risks": []}})
    assert run("merge_sboms.py", "--inputs", _write(tmp_path, "part.json", part), "--out", tmp_path / "m.json",
               "--product-name", "RealApp", "--product-version", "5.0",
               "--part-roots-out", tmp_path / "part_roots.json").returncode == 0
    enr = run("enrich_sbom.py", "--in", tmp_path / "m.json", "--manifest", manifest, "--out", tmp_path / "p.json",
              "--version", "5.0", "--artifact", _write(tmp_path, "app.bin", {}))
    assert enr.returncode == 0, enr.stderr
    product = json.loads((tmp_path / "p.json").read_text(encoding="utf-8"))
    sub = next(c for c in product["components"] if c["name"] == "sub")
    assert not sub["bom-ref"].startswith("path+file:") and json.loads(_meta_props(product)[PART_ROOT_REFS]) == [sub["bom-ref"]]
    verify = run("verify_sbom_compliance.py", "--sbom", tmp_path / "p.json", "--manifest", manifest, "--require-hashes",
                 "--part-roots", tmp_path / "part_roots.json")
    assert verify.returncode == 0 and "1 part root(s) exempt: sub" in verify.stdout, verify.stderr
    staging = tmp_path / "staging"
    staging.mkdir()
    with zipfile.ZipFile(staging / "foo-1.2.0.zip", "w") as zf:
        zf.writestr("foo.dll", b"bin")
    ing = run("ingest_upstream_sboms.py", "--staging-dir", staging, "--base-sbom", tmp_path / "p.json", "--out", tmp_path / "i.json")
    assert ing.returncode == 0, ing.stderr
    verify = run("verify_sbom_compliance.py", "--sbom", tmp_path / "i.json", "--manifest", manifest, "--require-hashes")
    assert verify.returncode == 1 and "exempt: sub" not in verify.stdout + verify.stderr, (verify.stdout, verify.stderr)
    # the companion file of the first merge does not apply to ingest's new document (other serialNumber)
    verify = run("verify_sbom_compliance.py", "--sbom", tmp_path / "i.json", "--manifest", manifest, "--require-hashes",
                 "--part-roots", tmp_path / "part_roots.json")
    assert verify.returncode == 2 and "PART_ROOTS_UNUSABLE" in verify.stderr, (verify.stdout, verify.stderr)


# ---- G7: merge/enrich inputs that cannot be read are exit 2, one line, no traceback -----------------


def _cli(tmp_path: Path, script: str, *args: object):
    import subprocess

    return subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / script), *map(str, args)],
                          capture_output=True, text=True, timeout=300)


@pytest.mark.parametrize(("raw", "needle"), [
    pytest.param(None, "input SBOM not found", id="missing"),
    pytest.param(b"[]", "expected a JSON object", id="array"),
    pytest.param(b"{", "not valid JSON", id="broken"),
    pytest.param(b"\xff\xfe{}", "not UTF-8", id="not-utf8"),
    pytest.param(json.dumps({"components": None}).encode(), "'components' must be a JSON array, got null", id="components-null"),
    pytest.param(json.dumps({"components": [], "dependencies": None}).encode(), "'dependencies' must be a JSON array, got null",
                 id="dependencies-null"),
])
def test_g7_merge_unreadable_input_is_exit_2(tmp_path: Path, raw: bytes | None, needle: str) -> None:
    src = tmp_path / "part.json"
    if raw is not None:
        src.write_bytes(raw)
    out = tmp_path / "m.json"
    proc = _cli(tmp_path, "merge_sboms.py", "--inputs", src, "--out", out, "--product-name", "P", "--product-version", "1")
    assert proc.returncode == 2 and "FATAL_NOTHING_VERIFIED: merge_sboms.py" in proc.stderr and needle in proc.stderr, proc.stderr
    assert "Traceback" not in proc.stderr and not out.exists()


def test_g7_merge_without_inputs_or_input_dir_is_exit_2_and_bom_is_read(tmp_path: Path) -> None:
    for args in ([], ["--input-dir", tmp_path / "no-such-dir"]):
        proc = _cli(tmp_path, "merge_sboms.py", *args, "--out", tmp_path / "m.json", "--product-name", "P", "--product-version", "1")
        assert proc.returncode == 2 and "FATAL_NOTHING_VERIFIED" in proc.stderr and "Traceback" not in proc.stderr, proc.stderr
    with_bom = tmp_path / "bom.json"
    with_bom.write_bytes(b"\xef\xbb\xbf" + json.dumps(_ui_part()).encode("utf-8"))
    proc = _cli(tmp_path, "merge_sboms.py", "--inputs", with_bom, "--out", tmp_path / "m.json", "--product-name", "P",
                "--product-version", "1")
    assert proc.returncode == 0, proc.stderr


@pytest.mark.parametrize(("bom", "manifest", "needle"), [
    pytest.param(None, {"product": {"name": "A"}}, "input SBOM not found", id="input-missing"),
    pytest.param([], {"product": {"name": "A"}}, "expected a JSON object", id="input-array"),
    pytest.param({"bomFormat": "CycloneDX", "components": None}, {"product": {"name": "A"}}, "'components' must be an array, got null",
                 id="components-null"),
    pytest.param({"metadata": {"properties": None}, "components": []}, {"product": {"name": "A"}},
                 "'metadata.properties' must be an array, got null", id="metadata-properties-null"),
    pytest.param({"components": [{"name": "a", "properties": None}]}, {"product": {"name": "A"}},
                 "'components[0].properties' must be an array, got null", id="component-properties-null"),
    pytest.param({"components": []}, None, "manifest not found", id="manifest-missing"),
    pytest.param({"components": []}, {"product": {"name": "A"}, "waivers": {"licenses": [{"purl_prefix": "pkg:npm/a"}]}},
                 "not usable (KeyError", id="waiver-without-expires_at"),
])
def test_g7_enrich_unreadable_input_is_exit_2(tmp_path: Path, bom, manifest, needle: str) -> None:
    inp = tmp_path / "merged.json"
    if bom is not None:
        inp.write_text(json.dumps(bom), encoding="utf-8")
    man = tmp_path / "manifest.json"
    if manifest is not None:
        man.write_text(json.dumps(manifest), encoding="utf-8")
    out = tmp_path / "product.json"
    proc = _cli(tmp_path, "enrich_sbom.py", "--in", inp, "--manifest", man, "--out", out, "--version", "1.0")
    assert proc.returncode == 2 and "FATAL_NOTHING_VERIFIED: enrich_sbom.py" in proc.stderr and needle in proc.stderr, proc.stderr
    assert "Traceback" not in proc.stderr and not out.exists()


# ---- G9: ingest without any product version writes the marked placeholder -------------------------


def test_g9_ingest_without_version_marks_and_warns_and_verify_counts_it(tmp_path: Path) -> None:
    import zipfile

    staging = tmp_path / "staging"
    staging.mkdir()
    with zipfile.ZipFile(staging / "foo-1.2.0.zip", "w") as zf:
        zf.writestr("foo.dll", b"bin")
    out = tmp_path / "ingested.json"
    proc = _cli(tmp_path, "ingest_upstream_sboms.py", "--staging-dir", staging, "--out", out)
    assert proc.returncode == 0, proc.stderr
    root = json.loads(out.read_text(encoding="utf-8"))["metadata"]["component"]
    assert root["version"] == "0.0.0" and {"name": PLACEHOLDER, "value": "true"} in root.get("properties", []), root
    assert "WARNING: PLACEHOLDER_VERSION" in proc.stderr, proc.stderr
    man = _write(tmp_path, "m.json", {"policy": {}})
    verify = _cli(tmp_path, "verify_sbom_compliance.py", "--sbom", out, "--manifest", man)
    assert verify.returncode == 1 and "is a PLACEHOLDER" in verify.stderr, verify.stderr
    verify = _cli(tmp_path, "verify_sbom_compliance.py", "--sbom", out, "--manifest", man, "--allow-placeholders")
    # G2-gate-09 (Nachbesserung): without any product name the name is a marked placeholder as well -> 2
    assert verify.returncode == 0 and "WARNING: PLACEHOLDER" in verify.stderr and "placeholders=2" in verify.stdout
    # a given version (and name) is no placeholder
    proc = _cli(tmp_path, "ingest_upstream_sboms.py", "--staging-dir", staging, "--out", out, "--product-version", "3.1",
                "--product-name", "FooApp")
    root = json.loads(out.read_text(encoding="utf-8"))["metadata"]["component"]
    assert proc.returncode == 0 and root["version"] == "3.1" and PLACEHOLDER not in _prop_names(root)
    assert "PLACEHOLDER" not in proc.stderr


# ---- G10 / "unknown": kit placeholders are no values, wherever they come from -----------------------


def test_g10_manifest_placeholder_name_is_no_value(tmp_path: Path, capsys) -> None:
    rc, out = _enrich_cli(tmp_path, _sbom({"bom-ref": "app", "name": "EnterpriseProduct", "version": "5.0"}),
                          _manifest(name="EnterpriseProduct"))
    err = capsys.readouterr().err
    assert rc == 2 and out is None and "a kit placeholder name does not count" in err, err
    # the real name the input SBOM carries is kept instead of the manifest placeholder
    rc, out = _enrich_cli(tmp_path, _sbom({"bom-ref": "app", "name": "RealApp", "version": "5.0"}), _manifest(name="enterpriseproduct"))
    assert rc == 0 and out is not None and out["metadata"]["component"]["name"] == "RealApp"


def test_unknown_input_version_is_a_placeholder_not_a_value(tmp_path: Path, capsys) -> None:
    rc, out = _enrich_cli(tmp_path, _sbom({"bom-ref": "app", "name": "RealApp", "version": "unknown"}), _manifest())
    assert rc == 2 and out is None and "product version" in capsys.readouterr().err
    rc, out = _enrich_cli(tmp_path, _sbom({"bom-ref": "app", "name": "RealApp", "version": "UNKNOWN"}), _manifest(),
                          "--allow-placeholder-version")
    root = out["metadata"]["component"] if out else {}
    assert rc == 0 and root.get("version") == enrich_sbom.PLACEHOLDER_VERSION
    assert {"name": PLACEHOLDER, "value": "true"} in root.get("properties", [])
