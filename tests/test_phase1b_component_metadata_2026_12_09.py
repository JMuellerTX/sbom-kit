"""Phase 1b (decision 09.12.2026, night): manufacturer/supplier per component.

``vendor`` of old tool formats keeps becoming ``manufacturer`` (tool entries); in addition the manifest key
``component_metadata`` may set manufacturer and supplier per component - globally, per subsystem, per path or per
component pattern. The origin is recorded (``sbomkit:<field>:source`` = tool / configuration ...), a placeholder is
never a value, a missing manufacturer stays empty and is counted.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import component_metadata as cm  # noqa: E402
import enrich_sbom  # noqa: E402
import sbom_common  # noqa: E402
import validate_manifest  # noqa: E402


def _manifest(rules: list) -> dict:
    sys.path.insert(0, str(KIT_ROOT / "tests"))
    import test_reviewfix_integration as ri  # noqa: PLC0415  (the kit tests' valid manifest)

    man = ri._manifest(name="App", group="com.example", version_source="build/version.txt")
    man["subsystems"] = [{"name": "agent", "path": "agent"}]
    man["component_metadata"] = rules
    return man


def _comp(name: str, location: str, **extra) -> dict:
    return {"type": "library", "name": name, "version": "1.0", "purl": f"pkg:generic/{name}@1.0",
            "bom-ref": f"{name}-ref", "evidence": {"occurrences": [{"location": location}]}, **extra}


RULES = [
    {"manufacturer": {"name": "Example Corp"}, "reason": "all components built by the product team"},
    {"match": {"subsystem": "agent"}, "supplier": {"name": "Agent Team"}, "reason": "agent subproject"},
    {"match": {"name": "openssl*", "path": "third_party/**"},
     "supplier": {"name": "OpenSSL Foundation", "url": ["https://openssl.example.invalid"]},
     "override": True, "reason": "vendor statement SBOM-1"},
]


def test_rules_validate_and_placeholders_are_refused() -> None:
    assert validate_manifest.validate_manifest_data(_manifest(RULES)) == []
    bad = [{"supplier": {"name": "unknown"}, "reason": "x"}, {"manufacturer": {"name": "A"}},
           {"match": {"subsystem": "nope"}, "supplier": {"name": "B"}, "reason": "r"},
           {"match": {"color": "red"}, "supplier": {"name": "C"}, "reason": "r"}, {"reason": "nothing set"}]
    errors = validate_manifest.validate_manifest_data(_manifest(bad))
    for frag in ("is a placeholder", "reason must be a non-empty string", "names no subsystem", "unknown key(s): color",
                 "sets neither manufacturer nor supplier"):
        assert any(frag in e for e in errors), (frag, errors)


def test_apply_order_override_and_origin() -> None:
    paths = cm.subsystem_paths(_manifest(RULES))
    agent = _comp("agentlib", "agent/lib/x.dll")
    ssl = _comp("openssl-crypto", "third_party/openssl/lib/libcrypto.so", supplier={"name": "Tool Says"})
    other = _comp("zlib", "vendor/zlib/z.dll", supplier={"name": "zlib authors"})
    for c in (agent, ssl, other):
        cm.apply_rules(c, RULES, paths)
    props = lambda c: {p["name"]: p["value"] for p in c.get("properties") or []}  # noqa: E731
    assert agent["supplier"] == {"name": "Agent Team"} and agent["manufacturer"] == {"name": "Example Corp"}
    assert props(agent)["sbomkit:supplier:source"].startswith("configuration: component_metadata[1] (agent")
    # override wins over the tool's value, and says so
    assert ssl["supplier"]["name"] == "OpenSSL Foundation" and ssl["supplier"]["url"]
    assert props(ssl)["sbomkit:supplier:source"].startswith("configuration: component_metadata[2]")
    # without override the tool's value stays, and says so
    assert other["supplier"] == {"name": "zlib authors"} and props(other)["sbomkit:supplier:source"] == "tool"
    assert props(other)["sbomkit:manufacturer:source"].startswith("configuration: component_metadata[0]")


def test_a_rule_without_override_never_replaces_a_tool_value() -> None:
    """M08 (review 2): the test above did not bind this - no supplier rule matched zlib there. Here a GLOBAL rule (no
    match) without override meets a component with a tool value: the tool value stays, origin 'tool'; with override the
    tool value is replaced and kept as property (P3-6), never lost silently."""
    rules = [{"supplier": {"name": "Configured Supplier"}, "manufacturer": {"name": "Configured Maker"},
              "reason": "global rule"}]
    comp = _comp("zlib", "vendor/zlib/z.dll", supplier={"name": "zlib authors"}, manufacturer={"name": "Jean-loup"})
    cm.apply_rules(comp, rules, {})
    props = {p["name"]: p["value"] for p in comp["properties"]}
    assert comp["supplier"] == {"name": "zlib authors"} and comp["manufacturer"] == {"name": "Jean-loup"}
    assert props["sbomkit:supplier:source"] == "tool" and props["sbomkit:manufacturer:source"] == "tool"
    assert not [k for k in props if k.endswith("overridden_tool_value")]
    over = _comp("zlib", "vendor/zlib/z.dll", supplier={"name": "zlib authors"})
    sources = cm.apply_rules(over, [{**rules[0], "override": True}], {})
    props = {p["name"]: p["value"] for p in over["properties"]}
    assert over["supplier"] == {"name": "Configured Supplier"}
    assert props["sbomkit:supplier:overridden_tool_value"] == "zlib authors"
    assert sources["supplier:overridden"] == "zlib authors"


def test_a_tool_placeholder_is_missing_not_a_value(tmp_path: Path) -> None:
    """Review 2, P3-6: UNKNOWN/NOASSERTION from a tool is no value: a rule without override fills it, the count of
    missing manufacturers includes it; the placeholder list covers the usual spellings."""
    for name in ("UNKNOWN", "NOASSERTION", "none", "-", "?", "TODO", " n/a "):
        assert cm.is_placeholder(name), name
        assert validate_manifest.validate_manifest_data(_manifest([{"supplier": {"name": name}, "reason": "r"}])), name
    assert not cm.is_placeholder("Example Corp")
    comp = _comp("lib", "vendor/l.dll", manufacturer={"name": "UNKNOWN"})
    cm.apply_rules(comp, [{"manufacturer": {"name": "Example Corp"}, "reason": "product team"}], {})
    assert comp["manufacturer"] == {"name": "Example Corp"}
    notes: list = []
    out = enrich_sbom.enrich_cyclonedx(_bom(_comp("lib", "vendor/l.dll", manufacturer={"name": "NOASSERTION"})),
                                       _manifest([RULES[1]]), scan_root=tmp_path, notes=notes, version_override="1.0.0")
    meta = {p["name"]: p["value"] for p in out["metadata"].get("properties") or []}
    assert meta[cm.MANUFACTURER_MISSING_PROPERTY] == "1 of 1", meta


def test_enrich_counts_overridden_tool_values(tmp_path: Path) -> None:
    notes: list = []
    rules = [{"match": {"name": "zlib"}, "supplier": {"name": "zlib project"}, "override": True, "reason": "statement"}]
    enrich_sbom.enrich_cyclonedx(_bom(_comp("zlib", "vendor/z.dll", supplier={"name": "zlib authors"})),
                                 _manifest(rules), scan_root=tmp_path, notes=notes, version_override="1.0.0")
    assert any(n.startswith(cm.OVERRIDDEN_LINE + ": 1 tool value(s) replaced") and "zlib authors" in n
               for n in notes), notes


def _bom(*comps) -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "name": "App", "version": "1.0.0", "bom-ref": "root"}},
            "components": [copy.deepcopy(c) for c in comps]}


def test_enrich_applies_rules_and_counts_missing_manufacturers(tmp_path: Path) -> None:
    notes: list = []
    rules = [RULES[1]]  # only a supplier for the agent subsystem; no manufacturer anywhere
    out = enrich_sbom.enrich_cyclonedx(_bom(_comp("agentlib", "agent/a.dll"), _comp("zlib", "vendor/z.dll")),
                                       _manifest(rules), scan_root=tmp_path, notes=notes,
                                       version_override="1.0.0")
    by = {c["name"]: c for c in out["components"]}
    assert by["agentlib"]["supplier"]["name"] == "Agent Team"
    # nothing invented: zlib keeps the kit's documented marker (counted as unknown supplier), no manufacturer
    assert by["zlib"]["supplier"]["name"] == "unknown provenance" and "manufacturer" not in by["zlib"]
    assert not any(c.get("manufacturer") for c in out["components"])
    meta = {p["name"]: p["value"] for p in out["metadata"].get("properties") or []}
    assert meta[cm.MANUFACTURER_MISSING_PROPERTY] == "2 of 2"
    assert any(n.startswith(cm.MANUFACTURER_MISSING_LINE + ": 2 of 2") for n in notes), notes


def test_manifest_schema_knows_every_top_level_key_of_the_checker() -> None:
    """Review 2 follow-up: component_metadata (Phase 1b) and non_code_check were accepted by validate_manifest.py but
    missing in schema/sbom-manifest.schema.json (additionalProperties false): an editor/CI schema check refused a
    manifest the kit accepts. The two lists are bound here."""
    schema = json.loads((KIT_ROOT / "schema" / "sbom-manifest.schema.json").read_text(encoding="utf-8"))
    assert set(schema["properties"]) == set(validate_manifest.TOP_LEVEL_KEYS)
    nc = schema["properties"]["non_code_check"]["properties"]["accept_findings"]["properties"]
    import non_code_check  # noqa: PLC0415

    assert sorted(nc) == sorted(non_code_check.ACCEPTABLE_CLASSES)
    assert sorted(schema["properties"]["component_metadata"]["items"]["properties"]) == sorted(cm.RULE_KEYS)


def test_tool_vendor_is_still_taken_over_as_manufacturer() -> None:
    norm = sbom_common.normalize_tool_component({"name": "cargo-cyclonedx", "vendor": "CycloneDX"})
    assert norm["manufacturer"] == {"name": "CycloneDX"} and "vendor" not in norm


def test_without_the_key_nothing_changes(tmp_path: Path) -> None:
    man = _manifest([])
    del man["component_metadata"]
    out = enrich_sbom.enrich_cyclonedx(_bom(_comp("zlib", "vendor/z.dll", supplier={"name": "zlib authors"})), man,
                                       scan_root=tmp_path, version_override="1.0.0")
    comp = out["components"][0]
    assert comp["supplier"] == {"name": "zlib authors"} and "manufacturer" not in comp
    assert not [p for p in comp.get("properties") or [] if p["name"].endswith(":source")
                and p["name"].startswith("sbomkit:") and "configuration" in p["value"]]
    json.dumps(out)
