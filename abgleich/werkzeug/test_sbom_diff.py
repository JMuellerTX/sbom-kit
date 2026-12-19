import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sbom_diff as sd  # noqa: E402


def _cdx(comps, deps=None, **meta):
    md = {"timestamp": "2026-11-28T00:00:00Z",
          "tools": {"components": [{"name": "syft", "version": "1.45.1"}]},
          "component": {"bom-ref": "root", "name": "P", "version": "1"}}
    md.update(meta)
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": md,
            "components": comps, "dependencies": deps or []}


def _c(name, ver, ptype="pypi", **kw):
    d = {"type": "library", "name": name, "version": ver, "bom-ref": f"{name}@{ver}",
         "purl": f"pkg:{ptype}/{name}@{ver}"}
    d.update(kw)
    return d


def _w(tmp_path, name, doc, bom=False):
    p = tmp_path / name
    raw = json.dumps(doc).encode()
    p.write_bytes((b"\xef\xbb\xbf" if bom else b"") + raw)
    return p


def test_equal_sets(tmp_path):
    a = _w(tmp_path, "a.json", _cdx([_c("requests", "2.0")]))
    b = _w(tmp_path, "b.json", _cdx([_c("Requests", "2.0")]))
    r = sd.compare(a, b)
    assert r["verdict"] == "EQUAL_COMPONENTS" and r["common"] == 1


def test_empty_is_never_equal(tmp_path):
    a = _w(tmp_path, "a.json", _cdx([]))
    b = _w(tmp_path, "b.json", _cdx([]))
    r = sd.compare(a, b)
    assert r["verdict"] == "EMPTY_SBOM" and r["empty"] == ["kit", "project"]
    assert r["kit"]["cisa_2026"]["component_name"]["ok"] is False


def test_only_and_version_drift(tmp_path):
    a = _w(tmp_path, "a.json", _cdx([_c("x", "1"), _c("y", "1")]))
    b = _w(tmp_path, "b.json", _cdx([_c("x", "2"), _c("z", "1")]))
    r = sd.compare(a, b)
    assert r["verdict"] == "DIFFERENT"
    assert r["version_drift"] == [{"component": "pkg:pypi/x", "kit": ["1"], "project": ["2"]}]
    assert "pkg:pypi/y@1" in r["only_kit"] and "pkg:pypi/z@1" in r["only_project"]


def test_identity_qualifiers_count_location_qualifiers_not_and_nested(tmp_path):
    """CR-T11 (umgedreht): ?arch=x64 ist Identität (wie merge_sboms._identity_purl), kein Rauschen.
    Nur reine Herkunfts-Qualifier (download_url, vcs_url, ...) fallen weg; verschachtelte zählen mit."""
    nested = _c("parent", "1", components=[_c("child", "3", ptype="npm")])
    a = _w(tmp_path, "a.json", _cdx([nested, _c("other", "2")]))
    b = _w(tmp_path, "b.json", _cdx([
        {**_c("parent", "1"), "purl": "pkg:pypi/parent@1?arch=x64"}, _c("child", "3", ptype="npm"),
        {**_c("other", "2"), "purl": "pkg:pypi/other@2?download_url=file://example.invalid/o.whl"}]))
    r = sd.compare(a, b)
    assert r["common"] == 2  # child + other
    assert r["only_kit"] == ["pkg:pypi/parent@1"] and r["only_project"] == ["pkg:pypi/parent@1?arch=x64"]
    assert r["verdict"] == "DIFFERENT"


def test_bom_bytes_and_duplicate_refs(tmp_path):
    comps = [_c("x", "1"), {**_c("y", "1"), "bom-ref": "x@1"}]
    a = _w(tmp_path, "a.json", _cdx(comps, deps=[{"ref": "x@1", "dependsOn": ["ghost"]}]), bom=True)
    b = _w(tmp_path, "b.json", _cdx([_c("x", "1")]))
    r = sd.compare(a, b)
    assert r["kit"]["utf8_bom"] is True and r["project"]["utf8_bom"] is False
    assert r["kit"]["bom_ref"]["duplicates"] == ["x@1"]
    assert r["kit"]["bom_ref"]["dangling_dependency_refs"] == ["ghost"]


def test_hash_and_license_diff(tmp_path):
    ha = [{"alg": "SHA-256", "content": "aa"}]
    hb = [{"alg": "SHA-256", "content": "bb"}]
    a = _w(tmp_path, "a.json", _cdx([_c("x", "1", hashes=ha, licenses=[{"license": {"id": "MIT"}}])]))
    b = _w(tmp_path, "b.json", _cdx([_c("x", "1", hashes=hb, licenses=[{"expression": "Apache-2.0"}])]))
    r = sd.compare(a, b)
    assert len(r["hash_mismatch"]) == 1 and len(r["license_diff"]) == 1


def test_cisa_counts_n_of_m(tmp_path):
    comps = [_c("x", "1", hashes=[{"alg": "SHA-256", "content": "a"}], supplier={"name": "s"}), _c("y", "")]
    doc = _cdx(comps, deps=[{"ref": "x@1"}], lifecycles=[{"phase": "build"}], authors=[{"name": "a"}])
    a = _w(tmp_path, "a.json", doc)
    r = sd.compare(a, a, kit_sig=True)
    c = r["kit"]["cisa_2026"]
    assert c["component_hash"] == {"n": 1, "m": 2, "ok": False}
    assert c["component_version"]["n"] == 1
    assert c["component_dependency"]["n"] == 1
    assert c["sbom_author_signature"]["ok"] and not r["project"]["cisa_2026"]["sbom_author_signature"]["ok"]
    assert c["sbom_generation_context"]["ok"] and c["sbom_tool_version"]["ok"]


def test_placeholders_are_not_values(tmp_path):
    c = _c("x", "1", supplier={"name": "unknown provenance"}, licenses=[{"license": {"name": "NOASSERTION"}}])
    a = _w(tmp_path, "a.json", _cdx([c]))
    k = sd.compare(a, a)["kit"]["cisa_2026"]
    assert k["component_producer"]["n"] == 0 and k["component_license"]["n"] == 0


def test_spdx_read(tmp_path):
    doc = {"spdxVersion": "SPDX-2.3", "creationInfo": {"created": "t", "creators": ["Tool: syft-1.45.1"]},
           "packages": [{"name": "x", "versionInfo": "1", "SPDXID": "SPDXRef-x", "licenseConcluded": "MIT",
                         "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/x@1"}]}]}
    a = _w(tmp_path, "a.json", doc)
    b = _w(tmp_path, "b.json", _cdx([_c("x", "1")]))
    r = sd.compare(a, b)
    assert r["kit"]["metadata"]["format"] == "SPDX" and r["kit"]["metadata"]["spec_version"] == "2.3"
    assert r["common"] == 1
    assert r["kit"]["metadata"]["tools"] == [{"name": "syft", "version": "1.45.1"}]


def test_cli_and_markdown(tmp_path):
    a = _w(tmp_path, "a.json", _cdx([_c("x", "1")]))
    out = tmp_path / "r.json"
    md = tmp_path / "r.md"
    assert sd.main(["--kit", str(a), "--project", str(a), "--out-json", str(out), "--out-md", str(md)]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["verdict"] == "EQUAL_COMPONENTS"
    assert "1 von 1" in md.read_text(encoding="utf-8")
    bad = tmp_path / "bad.json"
    bad.write_text("[]")
    assert sd.main(["--kit", str(bad), "--project", str(a)]) == 2


# ---------------------------------------------------------------- CR-T11: purl-Identität wie der Merge
KIT = Path(__file__).resolve().parents[2]

# (purl a, purl b, gleiche Identität?) - eine Tabelle für beide Funktionen
PURL_PAARE = [
    ("pkg:generic/lib@1?arch=x86", "pkg:generic/lib@1?arch=arm64", False),
    ("pkg:generic/lib@1?arch=x86", "pkg:generic/lib@1", False),
    ("pkg:maven/g/a@1?type=jar", "pkg:maven/g/a@1?type=pom", False),
    ("pkg:maven/g/a@1?classifier=sources", "pkg:maven/g/a@1", False),
    ("pkg:deb/debian/curl@7.88?arch=amd64&distro=bookworm", "pkg:deb/debian/curl@7.88?arch=amd64&distro=bullseye",
     False),
    ("pkg:golang/g.org/genproto@1#googleapis/api", "pkg:golang/g.org/genproto@1#googleapis/rpc", False),
    ("pkg:golang/g.org/genproto@1#googleapis/api", "pkg:golang/g.org/genproto@1", False),
    ("pkg:npm/x@1", "pkg:npm/x@2", False),
    ("pkg:generic/lib@1?arch=x86&download_url=file://a", "pkg:generic/lib@1?arch=x86", True),
    ("pkg:generic/lib@1?os=linux&arch=x86", "pkg:generic/lib@1?arch=x86&os=linux", True),
    ("pkg:cargo/x@1?download_url=file://..", "pkg:cargo/x@1", True),
    ("pkg:cargo/serde@1.0.0?vcs_url=git%2Bhttps://example.invalid/fork", "pkg:cargo/serde@1.0.0", True),
    ("pkg:npm/x@1?repository_url=https://registry.example.invalid", "pkg:npm/x@1", True),
    ("pkg:maven/g/a@1?package-id=abc123", "pkg:maven/g/a@1", True),
    ("pkg:generic/lib@1?Download_URL=file://a", "pkg:generic/lib@1", True),
    ("pkg:generic/lib@1?ARCH=x86", "pkg:generic/lib@1?arch=x86", True),
    ("pkg:cargo/x@1.0.0+build", "pkg:cargo/x@1.0.0%2Bbuild", True),
    ("pkg:generic/lib@1?", "pkg:generic/lib@1", True),
    ("pkg:golang/g.org/genproto@1#googleapis%2Fapi", "pkg:golang/g.org/genproto@1#googleapis/api", True),
]


def _merge_modul():
    import importlib.util
    scripts = KIT / "scripts"
    if str(scripts) not in sys.path:
        sys.path.insert(0, str(scripts))  # merge_sboms importiert sbom_common
    spec = importlib.util.spec_from_file_location("merge_sboms_fuer_diff", scripts / "merge_sboms.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_purl_identity_table_binds_diff_to_merge():
    """Dieselbe Tabelle gegen beide Funktionen: laufen die Regeln auseinander, wird dieser Test rot."""
    ms = _merge_modul()

    def merge_key(p):
        return ms._component_key({"purl": p})[0]

    for a, b, gleich in PURL_PAARE:
        assert (sd.normalize_purl(a) == sd.normalize_purl(b)) is gleich, (a, b, sd.normalize_purl(a),
                                                                           sd.normalize_purl(b))
        assert (merge_key(a) == merge_key(b)) is gleich, (a, b, merge_key(a), merge_key(b))
    assert sd.LOCATION_ONLY_QUALIFIERS == ms._LOCATION_ONLY_QUALIFIERS


def test_qualifier_variants_are_different_components(tmp_path):
    a = _w(tmp_path, "a.json", _cdx([{**_c("lib", "1", ptype="generic"), "purl": "pkg:generic/lib@1?arch=x86"}]))
    b = _w(tmp_path, "b.json", _cdx([{**_c("lib", "1", ptype="generic"), "purl": "pkg:generic/lib@1?arch=arm64"}]))
    r = sd.compare(a, b)
    assert r["common"] == 0 and r["verdict"] == "DIFFERENT"


def test_version_drift_keeps_identity_qualifiers(tmp_path):
    a = _w(tmp_path, "a.json", _cdx([{**_c("lib", "1", ptype="generic"), "purl": "pkg:generic/lib@1?arch=x86"},
                                     {**_c("g", "1", ptype="golang"), "purl": "pkg:golang/g.org/x@v1#sub/dir"}]))
    b = _w(tmp_path, "b.json", _cdx([{**_c("lib", "2", ptype="generic"), "purl": "pkg:generic/lib@2?arch=x86"},
                                     {**_c("g", "2", ptype="golang"), "purl": "pkg:golang/g.org/x@v2#sub/dir"}]))
    r = sd.compare(a, b)
    assert r["version_drift"] == [
        {"component": "pkg:generic/lib?arch=x86", "kit": ["1"], "project": ["2"]},
        {"component": "pkg:golang/g.org/x#sub/dir", "kit": ["1"], "project": ["2"]}], r["version_drift"]


# ---------------------------------------------------------------- CR-T12: Hash-Vergleich
def _hash_pair(tmp_path, ha, hb, spdx_b=False):
    a = _w(tmp_path, "a.json", _cdx([_c("x", "1", hashes=ha)]))
    if spdx_b:
        doc = {"spdxVersion": "SPDX-2.3", "creationInfo": {"created": "t", "creators": ["Tool: x-1"]},
               "packages": [{"name": "x", "versionInfo": "1", "SPDXID": "SPDXRef-x", "checksums": hb,
                             "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/x@1"}]}]}
        b = _w(tmp_path, "b.json", doc)
    else:
        b = _w(tmp_path, "b.json", _cdx([_c("x", "1", hashes=hb)]))
    return sd.compare(a, b)


H1, H2 = "a" * 40, "b" * 40
S1, S2 = "c" * 128, "d" * 128


def test_hash_one_common_algorithm_differs_is_mismatch(tmp_path):
    """CR-T12: gleicher SHA-1, verschiedener SHA-512 war 'kein Widerspruch'."""
    r = _hash_pair(tmp_path, [{"alg": "SHA-1", "content": H1}, {"alg": "SHA-512", "content": S1}],
                   [{"alg": "SHA-1", "content": H1}, {"alg": "SHA-512", "content": S2}])
    assert len(r["hash_mismatch"]) == 1 and r["hash_mismatch"][0]["algorithms"] == ["SHA512"], r["hash_mismatch"]
    assert r["hash_comparison"] == {"compared": 1, "mismatch": 1, "not_comparable": 0, "m": 1}


def test_hash_spelling_variants_are_equal(tmp_path):
    """CR-T12: ABCD/abcd und SHA-256/SHA256 sind dieselbe Prüfsumme."""
    up = "ABCDEF" + "0" * 58
    r = _hash_pair(tmp_path, [{"alg": "SHA-256", "content": up}],
                   [{"alg": "SHA256", "content": up.lower()}])
    assert r["hash_mismatch"] == [] and r["hash_comparison"]["compared"] == 1, r
    r = _hash_pair(tmp_path, [{"alg": "SHA-256", "content": " " + up + " "}],
                   [{"algorithm": "SHA256", "checksumValue": up.lower()}], spdx_b=True)
    assert r["hash_mismatch"] == [] and r["hash_comparison"]["compared"] == 1, r


def test_hash_without_common_algorithm_is_not_comparable(tmp_path):
    r = _hash_pair(tmp_path, [{"alg": "SHA-1", "content": H1}], [{"alg": "SHA-512", "content": S1}])
    assert r["hash_mismatch"] == []
    assert [x["component"] for x in r["hash_not_comparable"]] == ["pkg:pypi/x@1"]
    assert r["hash_not_comparable"][0]["kit_algorithms"] == ["SHA1"]
    assert r["hash_comparison"] == {"compared": 0, "mismatch": 0, "not_comparable": 1, "m": 1}
    md = sd.to_markdown(r)
    assert "nicht vergleichbar" in md and "0 von 1" in md


def test_hash_empty_value_is_no_hash(tmp_path):
    r = _hash_pair(tmp_path, [{"alg": "SHA-256", "content": " "}, {"alg": "SHA-1", "content": H1}],
                   [{"alg": "SHA-256", "content": "ab" * 32}, {"alg": "SHA-1", "content": H1}])
    assert r["hash_mismatch"] == [] and r["hash_comparison"]["compared"] == 1, r


def test_hash_all_equal_is_compared_not_mismatch(tmp_path):
    r = _hash_pair(tmp_path, [{"alg": "SHA-1", "content": H1}, {"alg": "SHA-512", "content": S1}],
                   [{"alg": "SHA-512", "content": S1}])
    assert r["hash_mismatch"] == [] and r["hash_comparison"]["compared"] == 1
    assert r["hash_not_comparable"] == []


# ---------------------------------------------------------------- CR-T13 / CR-T19 (s21 Paket 6b)
def _np(name, ver, purl, **kw):
    d = {"type": "library", "name": name, "version": ver, "bom-ref": f"{name}@{ver}", "purl": purl}
    d.update(kw)
    return d


def test_s21_t13_version_counts_when_the_purl_has_none(tmp_path):
    a = _w(tmp_path, "a.json", _cdx([_np("lodash", "4.17.20", "pkg:npm/lodash")]))
    b = _w(tmp_path, "b.json", _cdx([_np("lodash", "4.17.21", "pkg:npm/lodash")]))
    r = sd.compare(a, b)
    assert r["verdict"] == "DIFFERENT" and r["common"] == 0
    assert r["version_drift"] == [{"component": "pkg:npm/lodash", "kit": ["4.17.20"], "project": ["4.17.21"]}]
    # Gegenprobe: gleiche Version einmal im purl, einmal nur im Feld = dieselbe Komponente
    c = _w(tmp_path, "c.json", _cdx([_np("lodash", "4.17.21", "pkg:npm/lodash@4.17.21")]))
    r = sd.compare(c, b)
    assert r["verdict"] == "EQUAL_COMPONENTS" and r["common"] == 1 and r["only_kit"] == r["only_project"] == []


def test_s21_t13_duplicates_are_named_and_their_hashes_compared(tmp_path):
    h_a, h_b = [{"alg": "SHA-256", "content": "aa"}], [{"alg": "SHA-256", "content": "bb"}]
    a = _w(tmp_path, "a.json", _cdx([_c("x", "1", hashes=h_a), _c("x", "1", hashes=h_b), _c("y", "1"), _c("y", "1")]))
    b = _w(tmp_path, "b.json", _cdx([_c("x", "1", hashes=h_a), _c("y", "1")]))
    r = sd.compare(a, b)
    assert r["kit"]["duplicates"] == [{"component": "pkg:pypi/x@1", "count": 2, "conflicting": True},
                                      {"component": "pkg:pypi/y@1", "count": 2, "conflicting": False}]
    assert r["project"]["duplicates"] == []
    assert [m["component"] for m in r["hash_mismatch"]] == ["pkg:pypi/x@1"], "second hash of the duplicate hidden"
    md = sd.to_markdown(r)
    assert "| Doppelte Komponenten kit (Hashes vereinigt): Schlüssel, davon widersprüchlich | 2, 1 | |" in md
    assert "- `pkg:pypi/x@1` 2x (widersprüchlich)" in md and "- `pkg:pypi/y@1` 2x" in md


def test_s21_t19_spdx_note_reaches_the_markdown(tmp_path):
    doc = {"spdxVersion": "SPDX-2.3", "creationInfo": {"created": "t", "creators": ["Tool: syft-1.45.1"]},
           "packages": [{"name": "x", "versionInfo": "1", "SPDXID": "SPDXRef-x"}]}
    a = _w(tmp_path, "a.json", doc)
    md = sd.to_markdown(sd.compare(a, a))
    assert "| component_dependency | 0 von 1 (not evaluated for non-CycloneDX) | 0 von 1 (not evaluated" in md


def test_s21_t19_metadata_that_is_no_object_is_named_not_a_traceback(tmp_path):
    good = _w(tmp_path, "g.json", _cdx([_c("x", "1")]))
    for i, bad_md in enumerate(([{"timestamp": "t"}], "text", [])):
        doc = _cdx([_c("x", "1")])
        doc["metadata"] = bad_md
        bad = _w(tmp_path, f"b{i}.json", doc)
        out_md = tmp_path / f"r{i}.md"
        assert sd.main(["--kit", str(bad), "--project", str(good), "--out-md", str(out_md)]) == 0
        r = sd.compare(bad, good)
        assert r["kit"]["metadata"]["metadata_invalid"] == type(bad_md).__name__
        assert r["kit"]["cisa_2026"]["sbom_timestamp"]["ok"] is False and r["common"] == 1
        assert f"| metadata kit: kein JSON-Objekt ({type(bad_md).__name__}), als leer gewertet" in out_md.read_text(
            encoding="utf-8")
    doc = _cdx([_c("x", "1")])
    doc["metadata"]["component"] = ["not", "an", "object"]
    assert sd.main(["--kit", str(_w(tmp_path, "c.json", doc)), "--project", str(good),
                    "--out-md", str(tmp_path / "c.md")]) == 0
    assert sd.compare(good, good)["kit"]["metadata"]["metadata_invalid"] == ""


def test_s21_t19_unexpected_shape_is_exit_2_never_a_traceback(tmp_path, monkeypatch, capsys):
    a = _w(tmp_path, "a.json", _cdx([_c("x", "1")]))
    monkeypatch.setattr(sd, "cisa_2026", lambda *a, **k: (_ for _ in ()).throw(TypeError("boom")))
    assert sd.main(["--kit", str(a), "--project", str(a)]) == 2
    assert "ERROR: comparison aborted (TypeError: boom)" in capsys.readouterr().err


def test_s21_t19_placeholder_authors_do_not_count(tmp_path):
    for authors, ok in (([{"name": "NOASSERTION"}], False), ([{"name": "unknown"}], False),
                        ([{"name": "Release Engineering"}], True), ([{"email": "re@example.invalid"}], True)):
        a = _w(tmp_path, "a.json", _cdx([_c("x", "1")], authors=authors))
        assert sd.compare(a, a)["kit"]["cisa_2026"]["sbom_author"]["ok"] is ok, authors
    a = _w(tmp_path, "s.json", _cdx([_c("x", "1")], supplier={"name": "NOASSERTION"}))
    assert sd.compare(a, a)["kit"]["cisa_2026"]["sbom_author"]["ok"] is False
    for creators, ok in ((["Tool: syft-1", "Organization: NOASSERTION"], False), (["Tool: syft-1"], False),
                         (["Tool: syft-1", "Person: Jane Doe"], True), (["Organization: ACME"], True)):
        doc = {"spdxVersion": "SPDX-2.3", "creationInfo": {"created": "t", "creators": creators},
               "packages": [{"name": "x", "versionInfo": "1", "SPDXID": "SPDXRef-x"}]}
        s = _w(tmp_path, "spdx.json", doc)
        assert sd.compare(s, s)["kit"]["cisa_2026"]["sbom_author"]["ok"] is ok, creators
