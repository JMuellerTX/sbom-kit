"""Manufacturer and supplier per component, set by configuration (decision 09.12.2026, night).

The manifest key ``component_metadata`` is a list of rules; each rule may set ``manufacturer`` and/or ``supplier``
(a CycloneDX organizationalEntity: ``name``, optional ``url`` list) for the components it matches:

    "component_metadata": [
      {"manufacturer": {"name": "Example Corp"}, "reason": "all first-party binaries"},
      {"match": {"subsystem": "agent"}, "supplier": {"name": "Agent Team"}, "reason": "agent subproject"},
      {"match": {"path": "third_party/openssl/**", "name": "openssl*", "purl_prefix": "pkg:conan/openssl"},
       "supplier": {"name": "OpenSSL Software Foundation", "url": ["https://openssl-library.org"]},
       "override": true, "reason": "vendor statement ticket SBOM-1"}
    ]

* ``match`` (optional, all given conditions must hold; none = every component): ``path`` (glob against the
  component's recorded locations: evidence occurrences and ``bsi:component:filename``), ``subsystem`` (the ``path`` of
  the manifest subsystem of that name, as ``<path>/**``), ``name`` (glob, case-insensitive), ``purl_prefix``.
* Rules apply in order; a later matching rule wins for the field it sets.
* A value the generator wrote (a tool's ``supplier``/``manufacturer``, ``vendor`` of an old tool format taken over as
  ``manufacturer``) is kept unless the rule says ``"override": true``.
* The origin of each value is recorded on the component: property ``sbomkit:manufacturer:source`` /
  ``sbomkit:supplier:source`` = ``tool`` or ``configuration: component_metadata[i] (<reason>)``. Nothing is invented:
  without a value the field stays empty (the supplier keeps the kit's documented marker, counted as unknown supplier;
  a missing manufacturer is counted, SBOM_COMPONENT_MANUFACTURER_MISSING).

Phase 2 (contact per subproject, user decision 4) builds on the same rule shape: further fields of the rule, the same
``match``.
"""

from __future__ import annotations

import fnmatch
import re
from typing import Any, Dict, List, Optional, Tuple

import sbomkit_python  # noqa: F401  (the kit's Python version guard first)

RULE_KEYS = {"match", "manufacturer", "supplier", "override", "reason"}
MATCH_KEYS = {"path", "subsystem", "name", "purl_prefix"}
PARTY_KEYS = {"name", "url"}
PARTY_FIELDS = ("manufacturer", "supplier")
SOURCE_PROPERTY = "sbomkit:{field}:source"
# review 2, P3-6: the tool value a rule with "override": true replaced, kept on the component (never lost silently)
OVERRIDDEN_PROPERTY = "sbomkit:{field}:overridden_tool_value"
MANUFACTURER_MISSING_LINE = "SBOM_COMPONENT_MANUFACTURER_MISSING"
MANUFACTURER_MISSING_PROPERTY = "sbomkit:manufacturer_missing"
OVERRIDDEN_LINE = "SBOM_COMPONENT_METADATA_OVERRIDDEN"
# review 2, P3-6: names that say "no value" - a tool writing one of them has written nothing (missing, not present);
# a rule may not set one
PLACEHOLDER_NAMES = frozenset({"unknown", "unknown provenance", "noassertion", "n/a", "na", "tbd", "todo", "none",
                               "-", "--", "?", "null", "nil", "unspecified", "not specified", "undefined", "tba",
                               "various", "see license", "x"})


def is_placeholder(name: Any) -> bool:
    """True for an empty name or one of PLACEHOLDER_NAMES (case-insensitive, surrounding blanks ignored)."""
    return not isinstance(name, str) or not name.strip() or name.strip().casefold() in PLACEHOLDER_NAMES


def has_value(party: Any) -> bool:
    """A manufacturer/supplier entity with a real name (not empty, not a placeholder)."""
    return isinstance(party, dict) and not is_placeholder(party.get("name"))


def validate_rules(value: Any, subsystem_names: Optional[set] = None) -> List[str]:
    """Errors of the manifest key component_metadata (empty list: valid)."""
    errors: List[str] = []
    if not isinstance(value, list):
        return ["component_metadata must be an array"]
    for idx, rule in enumerate(value):
        rp = f"component_metadata[{idx}]"
        if not isinstance(rule, dict):
            errors.append(f"{rp} must be an object")
            continue
        unknown = sorted(set(rule) - RULE_KEYS)
        if unknown:
            errors.append(f"{rp} contains unknown key(s): {', '.join(unknown)}")
        if not any(f in rule for f in PARTY_FIELDS):
            errors.append(f"{rp} sets neither manufacturer nor supplier")
        if not isinstance(rule.get("reason"), str) or not rule["reason"].strip():
            errors.append(f"{rp}.reason must be a non-empty string (why this value is a fact)")
        if "override" in rule and not isinstance(rule["override"], bool):
            errors.append(f"{rp}.override must be a boolean")
        match = rule.get("match", {})
        if not isinstance(match, dict):
            errors.append(f"{rp}.match must be an object")
            match = {}
        unknown = sorted(set(match) - MATCH_KEYS)
        if unknown:
            errors.append(f"{rp}.match contains unknown key(s): {', '.join(unknown)}")
        for key in MATCH_KEYS & set(match):
            if not isinstance(match[key], str) or not match[key].strip():
                errors.append(f"{rp}.match.{key} must be a non-empty string")
        if isinstance(match.get("subsystem"), str) and subsystem_names is not None \
                and match["subsystem"] not in subsystem_names:
            errors.append(f"{rp}.match.subsystem '{match['subsystem']}' names no subsystem of the manifest")
        for field in PARTY_FIELDS:
            if field not in rule:
                continue
            party = rule[field]
            fp = f"{rp}.{field}"
            if not isinstance(party, dict):
                errors.append(f"{fp} must be an object")
                continue
            unknown = sorted(set(party) - PARTY_KEYS)
            if unknown:
                errors.append(f"{fp} contains unknown key(s): {', '.join(unknown)}")
            if not isinstance(party.get("name"), str) or not party["name"].strip():
                errors.append(f"{fp}.name must be a non-empty string")
            elif is_placeholder(party["name"]):
                errors.append(f"{fp}.name '{party['name']}' is a placeholder, not a value (leave the rule out)")
            if "url" in party and (not isinstance(party["url"], list)
                                   or not all(isinstance(u, str) and u.strip() for u in party["url"])):
                errors.append(f"{fp}.url must be a list of non-empty strings")
    return errors


def _locations(comp: Dict[str, Any]) -> List[str]:
    locs: List[str] = []
    ev = comp.get("evidence") if isinstance(comp.get("evidence"), dict) else {}
    for occ in ev.get("occurrences") or []:
        if isinstance(occ, dict) and isinstance(occ.get("location"), str):
            locs.append(occ["location"])
    for prop in comp.get("properties") or []:
        if isinstance(prop, dict) and prop.get("name") == "bsi:component:filename" and isinstance(prop.get("value"), str):
            locs.append(prop["value"])
    # 'path/file:12' (static readers record the line) -> 'path/file'
    return [re.sub(r":\d+$", "", loc.replace("\\", "/")) for loc in locs]


def _matches(comp: Dict[str, Any], match: Dict[str, Any], subsystem_paths: Dict[str, str]) -> bool:
    from sbom_common import matches_any_glob, purl_matches_prefix  # noqa: PLC0415

    if "name" in match and not fnmatch.fnmatchcase(str(comp.get("name") or "").casefold(), match["name"].casefold()):
        return False
    if "purl_prefix" in match and not purl_matches_prefix(str(comp.get("purl") or ""), match["purl_prefix"]):
        return False
    globs = []
    if "path" in match:
        globs.append(match["path"])
    if "subsystem" in match:
        base = subsystem_paths.get(match["subsystem"])
        if base is None:
            return False
        globs.append(base.rstrip("/") + "/**")
    for glob in globs:
        if not any(matches_any_glob(loc, [glob]) for loc in _locations(comp)):
            return False
    return True


def apply_rules(comp: Dict[str, Any], rules: List[Dict[str, Any]], subsystem_paths: Dict[str, str]) -> Dict[str, str]:
    """Set manufacturer/supplier of one component; returns {field: source} of the values it set or kept."""
    sources: Dict[str, str] = {}
    for field in PARTY_FIELDS:
        has_tool_value = has_value(comp.get(field))
        chosen: Optional[Tuple[int, Dict[str, Any]]] = None
        for idx, rule in enumerate(rules):
            if field in rule and _matches(comp, rule.get("match") or {}, subsystem_paths):
                if has_tool_value and not rule.get("override"):
                    continue
                chosen = (idx, rule)
        if chosen is not None:
            idx, rule = chosen
            party = {"name": rule[field]["name"].strip()}
            if rule[field].get("url"):
                party["url"] = [u.strip() for u in rule[field]["url"]]
            overridden = str(comp[field]["name"]).strip() if has_tool_value else ""
            comp[field] = party
            sources[field] = f"configuration: component_metadata[{idx}] ({' '.join(rule['reason'].split())[:200]})"
            if overridden and overridden != party["name"]:
                _set_property(comp, OVERRIDDEN_PROPERTY.format(field=field), overridden)
                sources[f"{field}:overridden"] = overridden
        elif has_tool_value:
            sources[field] = "tool"
        if field in sources:
            _set_property(comp, SOURCE_PROPERTY.format(field=field), sources[field])
    return sources


def _set_property(comp: Dict[str, Any], name: str, value: str) -> None:
    props = comp.setdefault("properties", [])
    props[:] = [p for p in props if not (isinstance(p, dict) and p.get("name") == name)]
    props.append({"name": name, "value": value})


def subsystem_paths(manifest: Dict[str, Any]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for item in manifest.get("subsystems") or []:
        if isinstance(item, dict) and isinstance(item.get("name"), str) and isinstance(item.get("path"), str):
            out[item["name"]] = item["path"].replace("\\", "/").strip("/")
    return out
