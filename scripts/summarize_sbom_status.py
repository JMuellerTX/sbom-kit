"""Summarize the run status files (sbom_status.json) of many projects: Markdown + JSON with a ranking of the SDKs
whose supplier SBOM is missing (E6, roll-out across many projects).

Inputs are status files or directories (searched for ``sbom_status.json`` up to MAX_DEPTH levels; links and junctions
are not entered). Exit 2 when no status file is found or none can be read ("nothing summarized" is never a result);
every run says "N of M file(s) read" and names each file it could not use.
"""

from __future__ import annotations

import sbomkit_python  # noqa: F401  (version guard: exit 2 below Python 3.9, runs before anything else)

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

STATUS_FILE_NAME = "sbom_status.json"
STATUS_SCHEMA = "sbomkit-run-status"
SUPPORTED_MAJOR = "1"
MAX_DEPTH = 4
MAX_BYTES = 8 * 1024 * 1024
EXIT_OK = 0
EXIT_NOTHING = 2


def _is_link(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        attrs = getattr(os.lstat(path), "st_file_attributes", 0)
    except OSError:
        return False
    return bool(attrs & 0x400)  # FILE_ATTRIBUTE_REPARSE_POINT (Windows junction)


def find_status_files(inputs: list[str]) -> tuple[list[Path], list[str]]:
    """(status files, problems) for the given files and directories."""
    files: list[Path] = []
    problems: list[str] = []
    for raw in inputs:
        path = Path(raw)
        if path.is_file():
            files.append(path)
            continue
        if not path.is_dir():
            problems.append(f"{raw}: neither a file nor a directory")
            continue
        base_depth = len(path.parts)
        for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
            here = Path(dirpath)
            dirnames[:] = sorted(d for d in dirnames
                                 if not _is_link(here / d) and len((here / d).parts) - base_depth <= MAX_DEPTH)
            if STATUS_FILE_NAME in filenames:
                files.append(here / STATUS_FILE_NAME)
    return sorted(dict.fromkeys(files)), problems


def read_status(path: Path) -> tuple[dict[str, Any] | None, str]:
    try:
        if path.stat().st_size > MAX_BYTES:
            return None, f"larger than {MAX_BYTES} bytes"
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        return None, f"not readable as JSON ({type(exc).__name__})"
    if not isinstance(data, dict) or STATUS_SCHEMA != data.get("schema"):
        return None, f"no '{STATUS_SCHEMA}' document"
    if SUPPORTED_MAJOR != str(data.get("schema_version", "")).split(".")[0]:
        return None, f"schema_version {data.get('schema_version')!r} not supported (major {SUPPORTED_MAJOR})"
    return data, ""


def summarize(statuses: list[tuple[Path, dict[str, Any]]]) -> dict[str, Any]:
    projects = []
    ranking: dict[str, dict[str, Any]] = {}
    for path, st in statuses:
        product = st.get("product") if isinstance(st.get("product"), dict) else {}
        name = str(product.get("name") or path.parent.name)
        # schema 1.1: the E6 delivery result of the run (a 1.0 file has none: 'not_recorded', never 'delivered')
        delivery = st.get("delivery") if isinstance(st.get("delivery"), dict) else {}
        projects.append({"product": name, "version": str(product.get("version") or ""),
                         "mode": st.get("mode"), "maturity": st.get("maturity"),
                         "components": st.get("components"), "declared_components": st.get("declared_components"),
                         "supplier_sbom_missing": st.get("supplier_sbom_missing"),
                         "delivery": str(delivery.get("status") or "not_recorded"),
                         "delivery_target": str(delivery.get("target") or ""),
                         "delivery_sha256": str(delivery.get("sha256") or ""),
                         # schema 1.2 (review F12): files the run moved out of the delivery folder into its archive
                         "delivery_archived": (delivery["archived"] if type(delivery.get("archived")) is int
                                               else "not recorded"),
                         # K8 (review 02.12.2026): the gate result when the status file records one
                         "gate": _gate_shown(st.get("gate"))})
        for miss in st.get("missing_supplier_sboms") or []:
            if not isinstance(miss, dict):
                continue
            key = str(miss.get("name") or "").strip().casefold()
            if not key:
                continue
            entry = ranking.setdefault(key, {"name": str(miss.get("name")), "projects": [], "versions": []})
            if name not in entry["projects"]:
                entry["projects"].append(name)
            version = str(miss.get("version") or "")
            if version and version not in entry["versions"]:
                entry["versions"].append(version)
    ranked = sorted(ranking.values(), key=lambda e: (-len(e["projects"]), e["name"].casefold()))
    return {"projects": sorted(projects, key=lambda p: p["product"].casefold()), "missing_sdk_ranking": ranked}


def _gate_shown(gate: Any) -> str:
    """K8: 'exit N' (with the verdict when given) when the status file records the gate result, else 'not recorded'
    (the status file of this kit version records none)."""
    if isinstance(gate, dict) and isinstance(gate.get("exit"), int) and not isinstance(gate.get("exit"), bool):
        verdict = str(gate.get("verdict") or "").strip()
        return f"exit {gate['exit']}" + (f" ({verdict})" if verdict else "")
    return "not recorded"


def _cell(value: Any) -> str:
    """K8: a Markdown table cell - '|' and line breaks of foreign values (product names) never split the row."""
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_md(summary: dict[str, Any], read: int, total: int) -> str:
    lines = ["# SBOM roll-out status", "", f"{read} of {total} status file(s) read.", "",
             "| Product | Version | Mode | Maturity | Components | Declared | Without supplier SBOM | Gate | "
             "SBOM delivery | Archived |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    for p in summary["projects"]:
        shown = p["delivery"] + (f" ({p['delivery_target']})" if p["delivery_target"] else "")
        cells = (p["product"], p["version"], p["mode"], p["maturity"], p["components"], p["declared_components"],
                 p["supplier_sbom_missing"], p["gate"], shown, p["delivery_archived"])
        lines.append("| " + " | ".join(_cell(c) for c in cells) + " |")
    lines += ["", "## SDKs without supplier SBOM (most projects first)", ""]
    if summary["missing_sdk_ranking"]:
        lines += ["| SDK | Projects | Versions |", "|---|---|---|"]
        for e in summary["missing_sdk_ranking"]:
            lines.append(f"| {_cell(e['name'])} | {len(e['projects'])} ({_cell(', '.join(e['projects']))}) | "
                         f"{_cell(', '.join(e['versions']))} |")
    else:
        lines.append(f"No component is marked as missing its supplier SBOM in the {read} status file(s) read.")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("inputs", nargs="+", help="sbom_status.json files or directories holding them")
    parser.add_argument("--out-md", help="Markdown overview")
    parser.add_argument("--out-json", help="JSON overview")
    args = parser.parse_args(argv)
    files, problems = find_status_files(args.inputs)
    statuses: list[tuple[Path, dict[str, Any]]] = []
    for path in files:
        data, why = read_status(path)
        if data is None:
            problems.append(f"{path}: {why}")
        else:
            statuses.append((path, data))
    for problem in problems:
        print(f"WARNING: SBOM_STATUS_NOT_READ: {problem}", file=sys.stderr)
    line = f"SBOM_STATUS_SUMMARY: {len(statuses)} of {len(files)} status file(s) read"
    if not statuses:
        print(f"FATAL_NOTHING_VERIFIED: {line} (inputs: {', '.join(args.inputs)}); nothing summarized",
              file=sys.stderr)
        return EXIT_NOTHING
    summary = summarize(statuses)
    summary["files_read"] = len(statuses)
    summary["files_found"] = len(files)
    if args.out_json:
        Path(args.out_json).write_text(json.dumps(summary, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    md = render_md(summary, len(statuses), len(files))
    if args.out_md:
        Path(args.out_md).write_text(md, encoding="utf-8")
    elif not args.out_json:
        print(md)
    top = summary["missing_sdk_ranking"][:3]
    print(f"{line}; {len(summary['missing_sdk_ranking'])} SDK(s) without supplier SBOM"
          + ("; most frequent: " + ", ".join(f"{e['name']} ({len(e['projects'])})" for e in top) if top else ""))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
