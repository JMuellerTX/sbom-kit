#!/usr/bin/env python3
"""Unreal Engine project (*.uproject + *.Build.cs) -> CycloneDX 1.6 part.

Unreal projects have no package manager lockfile, so neither cdxgen nor Syft finds anything and the
product SBOM came out empty. This reader records what the project itself declares:

* the engine (``EngineAssociation``; a launcher build "5.8" is kept as declared - the patch level is
  NOT invented; a source-build GUID or an empty value becomes version ``unknown``),
* enabled engine/marketplace plugins (``Plugins[].Enabled``) and project plugins under ``Plugins/`` without an
  entry (Unreal enables them unless their descriptor says ``"EnabledByDefault": false``),
* engine modules the project links (``*.Build.cs`` Public/Private/DynamicallyLoaded dependency
  module names and ``Modules[].AdditionalDependencies``), excluding the project's own modules.

purl scheme (no official purl type exists): pkg:generic/epicgames/unreal-engine@<v>,
pkg:generic/unreal-plugin/<name>@<v>, pkg:generic/unreal-module/<name>@<v>.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sbom_common import is_junction, utc_now_rfc9557, write_json_no_bom  # noqa: E402
from sbom_generator_common import (  # noqa: E402
    SpdxDataError,
    build_purl,
    expect_bool,
    expect_dict,
    expect_list,
    expect_str,
    expect_str_list,
    license_choice,
    purl_version,
)

TOOL_NAME = "unreal_project_to_cdx"
TOOL_VERSION = "1.0.0"
_SKIP_DIRS = {"intermediate", "binaries", "saved", "deriveddatacache", ".git", "node_modules"}
_VERSION_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?$")
_DEP_BLOCK_RE = re.compile(
    r"(?:Public|Private|DynamicallyLoaded)DependencyModuleNames\s*\.\s*Add(?:Range)?\s*\(([^;]*)\)\s*;",
    re.DOTALL,
)
_NAME_RE = re.compile(r'"([A-Za-z][A-Za-z0-9_]*)"')
_COMMENT_RE = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)


def _is_link_dir(e: Path) -> bool:
    """A symbolic link or a Windows junction (sbom_common.is_junction, also on Python 3.9-3.11): never walked into;
    an entry whose link state cannot be read counts as a link."""
    try:
        return e.is_symlink() or is_junction(e)
    except OSError:
        return True


def _iter_files(root: Path, suffix: str):
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            entries = sorted(d.iterdir())
        except OSError:
            continue
        for e in entries:
            if e.is_dir() and not _is_link_dir(e):
                if e.name.lower() not in _SKIP_DIRS:
                    stack.append(e)
            elif e.name.endswith(suffix):
                yield e


def _iter_build_cs(root: Path):
    return _iter_files(root, ".Build.cs")


def _local_plugins(target_dir: Path) -> dict[str, dict[str, str]]:
    """Plugins shipped inside the project (Plugins/<X>/<X>.uplugin): own or vendored third-party code,
    NOT Epic's. Supplier/version come from the descriptor (CreatedBy / VersionName), else unknown.

    G2-hygiene-13: a descriptor that is no JSON object or has wrongly typed fields is recorded as "error"; it is
    fatal (exit 2) only for a plugin the project enables (an unused stray .uplugin does not stop the run).

    CR-E03 (s21): "project_plugin" is True for a descriptor under <project>/Plugins/ (any depth), the folder Unreal
    loads project plugins from; "enabled_by_default" is the descriptor's EnabledByDefault (None when not given)."""
    found: dict[str, dict[str, Any]] = {}
    for f in _iter_files(target_dir, ".uplugin"):
        try:
            rel_parts = f.relative_to(target_dir).parts
        except ValueError:
            rel_parts = ()
        project_plugin = len(rel_parts) > 1 and rel_parts[0].lower() == "plugins"
        try:
            d = expect_dict(json.loads(f.read_text(encoding="utf-8-sig")), f.name, optional=False)
            by_default = d.get("EnabledByDefault")
            found[f.stem] = {
                "supplier": expect_str(d.get("CreatedBy"), f"{f.name}: CreatedBy") or "unknown",
                "version": expect_str(d.get("VersionName"), f"{f.name}: VersionName", allow_number=True)
                or "unknown",
                "enabled_by_default": None if by_default is None
                else expect_bool(by_default, f"{f.name}: EnabledByDefault"),
                "project_plugin": project_plugin,
            }
        except (OSError, ValueError) as exc:
            found[f.stem] = {"error": f"{f}: {exc}", "project_plugin": project_plugin}
    return found


def read_project(target_dir: Path) -> dict[str, Any]:
    uprojects = sorted(target_dir.glob("*.uproject"))
    if not uprojects:
        raise FileNotFoundError(f"no *.uproject in {target_dir}")
    up = uprojects[0]
    # G2-hygiene-13: every field read is type-checked; a wrong type is exit 2 (ValueError), never a guess (a list
    # as the document was an AttributeError traceback, a string AdditionalDependencies became one module per letter,
    # the string "false" counted as Enabled, a non-object plugin entry was dropped silently).
    where = up.name
    data = expect_dict(json.loads(up.read_text(encoding="utf-8-sig")), where, optional=False)
    assoc = expect_str(data.get("EngineAssociation"), f"{where}: EngineAssociation")
    engine_version = assoc if _VERSION_RE.match(assoc) else "unknown"

    enabled: list[dict[str, str]] = []
    listed: set[str] = set()
    for i, p in enumerate(expect_list(data.get("Plugins"), f"{where}: Plugins")):
        pw = f"{where}: Plugins[{i}]"
        p = expect_dict(p, pw, optional=False)
        name = expect_str(p.get("Name"), f"{pw}.Name", optional=False)
        if not name:
            raise ValueError(f"{pw}.Name is empty")
        listed.add(name)
        marketplace = expect_str(p.get("MarketplaceURL"), f"{pw}.MarketplaceURL")
        if expect_bool(p.get("Enabled"), f"{pw}.Enabled"):
            enabled.append({"Name": name, "MarketplaceURL": marketplace, "enabled_by": "uproject"})
    local = _local_plugins(target_dir)
    # CR-E03 (s21): Unreal enables a plugin under <project>/Plugins/ without a .uproject entry unless its descriptor
    # says "EnabledByDefault": false (an entry in the .uproject decides either way). Before, such a plugin was no
    # component and its module was subtracted as one of the project's own, so its code was in no SBOM.
    for n in sorted(local):
        if n not in listed and local[n].get("project_plugin") and local[n].get("enabled_by_default") is not False:
            enabled.append({"Name": n, "MarketplaceURL": "", "enabled_by": "project_default"})
    plugins = sorted({p["Name"] for p in enabled})
    # Where a plugin comes from decides supplier and version; only engine plugins are Epic's and
    # versioned with the engine. Marketplace (MarketplaceURL) and project plugins are not.
    plugin_meta: dict[str, dict[str, str]] = {}
    for p in enabled:
        n = p["Name"]
        if n in local:
            if "error" in local[n]:
                raise ValueError(f"descriptor of the enabled plugin '{n}' is unusable: {local[n]['error']}")
            plugin_meta[n] = {"source": "project", "supplier": local[n]["supplier"], "version": local[n]["version"]}
        elif p["MarketplaceURL"]:
            plugin_meta[n] = {"source": "marketplace", "supplier": "unknown", "version": "unknown"}
        else:
            plugin_meta[n] = {"source": "engine", "supplier": "Epic Games", "version": engine_version}
        plugin_meta[n]["enabled_by"] = p["enabled_by"]

    build_files = list(_iter_build_cs(target_dir))
    own_modules = {f.name[: -len(".Build.cs")] for f in build_files}
    modules: set[str] = set()
    for i, m in enumerate(expect_list(data.get("Modules"), f"{where}: Modules")):
        mw = f"{where}: Modules[{i}]"
        m = expect_dict(m, mw, optional=False)
        mname = expect_str(m.get("Name"), f"{mw}.Name")
        if mname:
            own_modules.add(mname)
        modules.update(x for x in expect_str_list(m.get("AdditionalDependencies"), f"{mw}.AdditionalDependencies") if x)
    for bf in build_files:
        text = _COMMENT_RE.sub("", bf.read_text(encoding="utf-8-sig", errors="replace"))
        for block in _DEP_BLOCK_RE.findall(text):
            modules.update(_NAME_RE.findall(block))
    modules -= own_modules
    modules -= set(plugins)  # a plugin's module is represented by the plugin component

    return {
        "uproject": up,
        "name": up.stem,
        "engine_association": assoc,
        "engine_version": engine_version,
        "plugins": plugins,
        "plugin_meta": plugin_meta,
        "modules": sorted(modules),
        "own_modules": sorted(own_modules),
        "build_files": [str(b.relative_to(target_dir)).replace("\\", "/") for b in build_files],
    }


# I2-4: a LicenseRef is no SPDX list id; license_entry writes it as {"expression": ...} (CycloneDX 1.6 schema)
UE_EULA = "LicenseRef-Unreal-Engine-EULA"


def to_cyclonedx(info: dict[str, Any], product_version: str = "") -> dict[str, Any]:
    ver = info["engine_version"]
    root_ref = f"unreal-project:{info['name']}"
    engine_ref = build_purl("generic", "unreal-engine", purl_version(ver), namespace="epicgames")
    comps: list[dict[str, Any]] = [{
        "type": "framework", "bom-ref": engine_ref, "name": "UnrealEngine", "version": ver,
        "purl": engine_ref, "supplier": {"name": "Epic Games"},
        "licenses": [license_choice(UE_EULA)],
        "properties": [{"name": "unreal:EngineAssociation", "value": info["engine_association"] or "(empty)"}],
    }]
    meta = info.get("plugin_meta") or {}
    for kind, names in (("plugin", info["plugins"]), ("module", info["modules"])):
        for n in names:
            m = meta.get(n, {}) if kind == "plugin" else {}
            src = m.get("source", "engine")
            cver = m.get("version", ver)
            ref = build_purl("generic", n, purl_version(cver), namespace=f"unreal-{kind}")  # G2-hygiene-13: encoded
            comp: dict[str, Any] = {
                "type": "library", "bom-ref": ref, "name": f"UE{kind.capitalize()}:{n}", "version": cver,
                "purl": ref, "supplier": {"name": m.get("supplier", "Epic Games")},
            }
            if src == "engine":
                comp["licenses"] = [license_choice(UE_EULA)]
            if kind == "plugin":
                comp["properties"] = [{"name": "unreal:plugin_source", "value": src}]
                if m.get("enabled_by"):
                    # CR-E03: "uproject" (Plugins[] entry) or "project_default" (Plugins/ folder, no entry)
                    comp["properties"].append({"name": "unreal:plugin_enabled_by", "value": m["enabled_by"]})
            comps.append(comp)
    deps = [{"ref": root_ref, "dependsOn": [c["bom-ref"] for c in comps]}]
    deps += [{"ref": c["bom-ref"], "dependsOn": []} for c in comps]
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {
            "timestamp": utc_now_rfc9557(),
            "tools": {"components": [{"type": "application", "name": TOOL_NAME, "version": TOOL_VERSION}]},
            "component": {"type": "application", "bom-ref": root_ref, "name": info["name"],
                          "version": product_version or "unknown"},
            "properties": [{"name": "unreal:build_cs", "value": ";".join(info["build_files"])}],
        },
        "components": comps,
        "dependencies": deps,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--project-dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--product-version", default="")
    a = ap.parse_args(argv)
    try:
        info = read_project(Path(a.project_dir))
    except (OSError, ValueError) as exc:
        # exit 2 = input unusable; the marker lets the dispatcher and the pipelines report "nothing verified"
        print(f"FATAL_NOTHING_VERIFIED: unreal_project_to_cdx.py: {exc}", file=sys.stderr)
        return 2
    try:
        bom = to_cyclonedx(info, a.product_version)
    except SpdxDataError as exc:
        print(f"FATAL_NOTHING_VERIFIED: unreal_project_to_cdx.py: {exc}", file=sys.stderr)
        return 2
    write_json_no_bom(Path(a.out), bom)
    by_default = sorted(n for n, m in (info.get("plugin_meta") or {}).items() if m.get("enabled_by") == "project_default")
    print(f"UNREAL_PART: {a.out} (engine={info['engine_version']}, plugins={len(info['plugins'])}, "
          f"modules={len(info['modules'])}, project_plugins_enabled_by_default={len(by_default)})")
    if by_default:
        print(f"UNREAL_PROJECT_PLUGINS_ENABLED_BY_DEFAULT: {', '.join(by_default)} (under Plugins/, no .uproject "
              "entry, EnabledByDefault not false)".encode("ascii", "backslashreplace").decode("ascii"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
