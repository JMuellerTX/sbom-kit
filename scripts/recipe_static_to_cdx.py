"""Static reading of dependency declarations the kit cannot resolve: Conan recipes and CMake FetchContent/ExternalProject.

K1 (auto run 03.12.2026, E6: always build an SBOM and mark what is missing): an ecosystem the discovery recognises but
whose generator is missing used to leave its declared dependencies out of the SBOM without a word (Syft stood in and
found nothing). This reader takes what the declaration states literally and nothing more:

* ``conanfile.py`` is parsed with ``ast`` - NEVER imported or executed. Read are the class attributes ``requires``,
  ``build_requires``, ``tool_requires``, ``test_requires`` (string, list, tuple; Conan 1 ``("ref", "private")``
  pairs) and the calls ``self.requires(...)``, ``self.build_requires(...)``, ``self.tool_requires(...)``,
  ``self.test_requires(...)`` (also ``self.requires.add(...)``), in ``if`` branches too (marked ``conditional``). The
  reference is a string literal or an f-string / ``+`` concatenation whose ``name/version`` part is literal; a computed
  ``@user/channel`` is kept as text, never resolved (the purl then has no user/channel qualifiers).
* ``conanfile.txt``: the sections ``[requires]``, ``[tool_requires]``, ``[build_requires]``, ``[test_requires]``.
* A version range (``name/[>=1.2 <2]``) is no version: version ``unknown``, the range in ``conan:version_range``.
* ``CMakeLists.txt``: ``FetchContent_Declare`` / ``ExternalProject_Add`` with a literal ``GIT_REPOSITORY`` and
  ``GIT_TAG`` become components (github.com: ``pkg:github/<owner>/<repo>@<tag>``, else ``pkg:generic/<name>@<tag>``
  with ``vcs_url``); ``find_package()`` is a hint only (no version, no source: analyze_ci_build.py lists it and
  prepares ``suggestions.declared_components`` entries in the auto manifest). Nothing is guessed.

Every declaration that cannot be read statically (computed name or version, an argument that is no string, a URL
download, a file that does not parse) is counted and named, never dropped silently. Each component carries
``sbomkit:source`` (conan-recipe-static / cmake-static / nuget-static), ``sbomkit:declaration:kind``, ``sbomkit:declaration:location``
(repository-relative file:line), ``sbomkit:declaration:condition`` (conditional / unconditional),
``sbomkit:declaration:resolution`` (not-resolved) and the E5/E6 marks ``sbom:upstream_sbom:status=missing`` /
``sbom:upstream_sbom:action_required=request_supplier_sbom``; enrich_sbom.py adds ``compositions`` aggregate
``unknown`` for them.

CLI (generate_subsystem_sboms.py runs it as the kit generator ``conan_recipe_static`` / ``cmake_static``):
    recipe_static_to_cdx.py --kind conan|cmake --file F [--file F ...] --repo-root R --out PART [--report JSON]
        [--product-name NAME]
Exit 0: part written (it may hold 0 components - the dispatcher decides); exit 1: no file could be read (no part,
the report says why). Never exit 2: a recipe this reader cannot parse is not "nothing verified" of the whole run.
"""

from __future__ import annotations

import argparse
import ast
import configparser
import json
import os
import posixpath
import re
import stat
import sys
import uuid
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

from sbom_common import (
    CARGO_STATIC_SOURCE,
    CMAKE_STATIC_SOURCE,
    CONAN_RECIPE_STATIC_SOURCE,
    DECLARATION_CONDITION_PROPERTY,
    DECLARATION_KIND_PROPERTY,
    DECLARATION_LOCATION_PROPERTY,
    DECLARATION_NOT_RESOLVED,
    DECLARATION_RESOLUTION_PROPERTY,
    DOCKER_STATIC_SOURCE,
    GRADLE_STATIC_SOURCE,
    MAKE_STATIC_SOURCE,
    MAVEN_STATIC_SOURCE,
    NUGET_STATIC_SOURCE,
    PYTHON_STATIC_SOURCE,
    STATIC_SOURCE_PROPERTY,
    UPSTREAM_SBOM_ACTION,
    UPSTREAM_SBOM_ACTION_PROPERTY,
    UPSTREAM_SBOM_MISSING,
    UPSTREAM_SBOM_STATUS_PROPERTY,
    decode_text_bytes,
    is_junction,
    is_virtualenv_dir,
    load_toml,
    matches_any_glob,
    normalize_rel_path,
    parse_xml_safely,
    utc_now_rfc9557,
    write_json_no_bom,
)
from sbom_generator_common import build_purl, purl_version

CONAN_RECIPE_STATIC = "CONAN_RECIPE_STATIC"
CMAKE_DECLARED_STATIC = "CMAKE_DECLARED_STATIC"
CONAN_KINDS = ("requires", "build_requires", "tool_requires", "test_requires")
# A recipe or CMakeLists.txt larger than this is not read (named: 'not readable')
MAX_DECLARATION_BYTES = 2 * 1024 * 1024
# scope per Conan declaration kind: tool_requires (build-context tools) and test_requires never ship. build_requires is
# left without a scope: in Conan 1 recipes real link dependencies are often declared there (the kind is named instead).
_CONAN_SCOPE = {"requires": "required", "tool_requires": "excluded", "test_requires": "excluded"}
_SHOWN_MAX = 10

_CONAN_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_+.\-]*$")
_CONAN_VERSION_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_+.\-]*$")
_CONAN_RANGE_RE = re.compile(r"^\[[^\[\]]*\]$")
_CONAN_UC_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_+.\-]*$")
_CONAN_REV_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")
_CONAN_TXT_SECTION_RE = re.compile(r"^\[([A-Za-z_]+)\]$")


def _ascii(text: str) -> str:
    return str(text).encode("ascii", "backslashreplace").decode("ascii")


def _short(text: str, limit: int = 120) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


# Review of 09.12.2026 (P1-2): the one way every static reader reads a file - the declaration files themselves and
# everything they point to (gradle.properties, requirements -r includes, local version files, workspace manifests).
# Repository content is no source of trust: a symbolic link, junction or reparse point is not followed, a file that
# resolves outside the repository root is not read, only regular files are read (no device, pipe or socket - /dev/zero
# must not hang), and the size is checked before reading and the read itself is bounded. Each refusal is named
# (STATIC_READ_REFUSED: <file>: <why>) and counted in the report ('refused').
STATIC_READ_REFUSED = "STATIC_READ_REFUSED"
_CONTAINMENT_ROOT: list[Path] = []      # set by run(): the repository root every read must stay in
_REFUSED_READS: list[tuple[str, str]] = []
_REPARSE_POINT = 0x400


def set_containment_root(repo_root: Path | None) -> None:
    _CONTAINMENT_ROOT[:] = [Path(repo_root).resolve()] if repo_root is not None else []
    _REFUSED_READS.clear()


def _is_link_like(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    if getattr(st, "st_file_attributes", 0) & _REPARSE_POINT:
        return True
    try:
        return bool(is_junction(path))
    except OSError:
        return False


def _refuse(path: Path, why: str) -> tuple[None, str]:
    shown = str(path)
    if _CONTAINMENT_ROOT:
        try:
            shown = Path(os.path.abspath(path)).relative_to(_CONTAINMENT_ROOT[0]).as_posix()
        except ValueError:
            pass
    _REFUSED_READS.append((shown, why))
    return None, why


def read_declaration_bytes(path: Path, max_bytes: int = None) -> tuple[bytes | None, str]:
    """(bytes, '') or (None, why) under the rules above; never follows a link, never leaves the repository."""
    limit = MAX_DECLARATION_BYTES if max_bytes is None else max_bytes
    path = Path(path)
    if _is_link_like(path):
        return _refuse(path, "not read: link (symbolic link, junction or reparse point is not followed)")
    try:
        resolved = path.resolve()
    except (OSError, RuntimeError) as exc:
        return None, f"cannot be read ({exc})"
    if _CONTAINMENT_ROOT:
        try:
            resolved.relative_to(_CONTAINMENT_ROOT[0])
        except ValueError:
            return _refuse(path, "not read: outside the repository")
    try:
        st = os.stat(resolved)
    except OSError as exc:
        return None, f"cannot be read ({exc.strerror or exc})"
    if not stat.S_ISREG(st.st_mode):
        return _refuse(path, "not read: not a regular file")
    if st.st_size > limit:
        return None, f"{st.st_size} bytes, more than {limit} (not read)"
    try:
        with open(resolved, "rb") as fh:
            data = fh.read(limit + 1)
    except OSError as exc:
        return None, f"cannot be read ({exc.strerror or exc})"
    if len(data) > limit:
        return None, f"more than {limit} bytes (not read)"
    return data, ""


def _read_text(path: Path) -> tuple[str | None, str]:
    """(text, '') or (None, why): read_declaration_bytes, decoding of discover_environment (BOM/UTF-16 aware)."""
    data, why = read_declaration_bytes(path)
    if data is None:
        return None, why
    return decode_text_bytes(data)[0], ""


# ----------------------------------------------------------------------------------------------------------- Conan


def _unparse(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:  # noqa: BLE001 - only for the text that names an unreadable entry
        return type(node).__name__


def _template(node: ast.AST) -> list[tuple[bool, str]]:
    """A string expression as segments (literal?, text): a literal string, an f-string, '+' of such; anything else is
    one placeholder segment '{<expression>}' (it is never evaluated)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [(True, node.value)]
    if isinstance(node, ast.JoinedStr):
        out: list[tuple[bool, str]] = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                out.append((True, value.value))
            elif isinstance(value, ast.FormattedValue):
                out.append((False, "{" + _unparse(value.value) + "}"))
            else:
                out.append((False, "{" + _unparse(value) + "}"))
        return out
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _template(node.left) + _template(node.right)
    return [(False, "{" + _unparse(node) + "}")]


def parse_conan_reference(template: list[tuple[bool, str]]) -> tuple[dict[str, Any] | None, str]:
    """(record, '') or (None, why) for a Conan reference ``name/version[#rrev][@user/channel[#rrev]]``.

    name and version must be literal; a computed user/channel is kept as text (user_channel_unresolved)."""
    head: list[tuple[bool, str]] = []
    tail: list[tuple[bool, str]] = []
    at_found = False
    for literal, text in template:
        if at_found:
            tail.append((literal, text))
        elif literal and "@" in text:
            before, after = text.split("@", 1)
            head.append((True, before))
            tail.append((True, after))
            at_found = True
        else:
            head.append((literal, text))
    if not all(literal for literal, _ in head):
        shown = "".join(text for _, text in head)
        return None, f"name/version is not literal ('{_short(shown, 80)}' is computed when the recipe runs)"
    nv = "".join(text for _, text in head).strip()
    revision = ""
    if "#" in nv:
        nv, revision = (s.strip() for s in nv.split("#", 1))
    if "/" not in nv:
        return None, f"'{_short(nv, 80)}' is no 'name/version' reference"
    name, version = (s.strip() for s in nv.split("/", 1))
    if not _CONAN_NAME_RE.match(name):
        return None, f"'{_short(name, 60)}' is no Conan package name"
    version_range = ""
    if _CONAN_RANGE_RE.match(version):
        version_range, version = version, "unknown"
    elif not _CONAN_VERSION_RE.match(version):
        return None, f"'{_short(version, 60)}' is no Conan version (nor a version range '[...]')"
    if revision and not _CONAN_REV_RE.match(revision):
        return None, f"'{_short(revision, 60)}' is no Conan revision"
    record: dict[str, Any] = {"name": name, "version": version, "version_range": version_range,
                              "revision": revision, "user_channel": "", "user_channel_unresolved": ""}
    if at_found:
        if all(literal for literal, _ in tail):
            uc = "".join(text for _, text in tail).strip()
            if "#" in uc:
                uc, rev2 = (s.strip() for s in uc.split("#", 1))
                if not record["revision"] and _CONAN_REV_RE.match(rev2):
                    record["revision"] = rev2
            user, sep, channel = uc.partition("/")
            if uc in ("", "_/_", "_"):
                pass
            elif not (sep and _CONAN_UC_RE.match(user) and _CONAN_UC_RE.match(channel)):
                return None, f"'@{_short(uc, 60)}' is no Conan user/channel"
            else:
                record["user_channel"] = uc
        else:
            record["user_channel_unresolved"] = "".join(text for _, text in tail).strip()
    return record, ""


def _conditional_kind(node: ast.AST) -> type | None:
    """The AST node types under which a declaration only applies sometimes."""
    kinds: tuple[type, ...] = (ast.If, ast.IfExp, ast.For, ast.While, ast.ExceptHandler, ast.BoolOp, ast.comprehension)
    match = getattr(ast, "Match", None)
    if match is not None:
        kinds = kinds + (match,)
    return type(node) if isinstance(node, kinds) else None


def _parents(tree: ast.AST) -> dict[int, ast.AST]:
    parents: dict[int, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[id(child)] = parent
    return parents


def _is_conditional(node: ast.AST, parents: dict[int, ast.AST]) -> bool:
    cur = parents.get(id(node))
    while cur is not None and not isinstance(cur, (ast.ClassDef, ast.Module)):
        if _conditional_kind(cur) is not None:
            return True
        cur = parents.get(id(cur))
    return False


def _requirement_call_kind(call: ast.Call) -> str:
    """'requires' etc. for self.requires(...), self.build_requires(...), self.requires.add(...); '' otherwise."""
    func = call.func
    if not isinstance(func, ast.Attribute):
        return ""
    if func.attr in CONAN_KINDS and isinstance(func.value, ast.Name) and func.value.id == "self":
        return func.attr
    if (func.attr == "add" and isinstance(func.value, ast.Attribute) and func.value.attr in ("requires", "build_requires")
            and isinstance(func.value.value, ast.Name) and func.value.value.id == "self"):
        return func.value.attr
    return ""


def read_conanfile_py(path: Path, rel: str) -> dict[str, Any]:
    """K1: the requirements a conanfile.py declares, read with ``ast`` (never imported or executed)."""
    report: dict[str, Any] = {"file": rel, "kind": "conanfile.py", "status": "read", "why": "", "requirements": [],
                              "unreadable": []}
    text, why = _read_text(path)
    if text is None:
        report.update(status="unreadable", why=why)
        return report
    try:
        tree = ast.parse(text, filename=rel)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        line = getattr(exc, "lineno", None)
        report.update(status="unreadable", why=f"{type(exc).__name__}{f' line {line}' if line else ''}: "
                                                f"{_short(getattr(exc, 'msg', '') or str(exc), 100)}")
        return report
    parents = _parents(tree)

    def add(kind: str, ref_node: ast.AST, line: int, conditional: bool, options: str = "") -> None:
        record, problem = parse_conan_reference(_template(ref_node))
        if record is None:
            report["unreadable"].append({"kind": kind, "line": line, "text": _short(_unparse(ref_node), 100),
                                         "why": problem})
            return
        record.update(kind=kind, line=line, conditional=conditional, options=options)
        report["requirements"].append(record)

    # class attributes of the module's classes (the recipe class; a helper class rarely declares 'requires')
    for cls in (n for n in tree.body if isinstance(n, ast.ClassDef)):
        for stmt in ast.walk(cls):
            if isinstance(stmt, ast.Assign):
                targets, value = stmt.targets, stmt.value
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                targets, value = [stmt.target], stmt.value
            else:
                continue
            # only assignments of the class body itself (not 'requires = ...' inside a method)
            owner = parents.get(id(stmt))
            while owner is not None and not isinstance(owner, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                owner = parents.get(id(owner))
            if owner is not cls:
                continue
            for target in targets:
                if not (isinstance(target, ast.Name) and target.id in CONAN_KINDS):
                    continue
                conditional = _is_conditional(stmt, parents)
                items = value.elts if isinstance(value, (ast.List, ast.Tuple)) else [value]
                for item in items:
                    options = ""
                    if isinstance(item, (ast.Tuple, ast.List)) and item.elts:
                        # Conan 1: ("ref", "private") / ("ref", "override")
                        options = ", ".join(_unparse(e) for e in item.elts[1:])
                        item = item.elts[0]
                    if (isinstance(item, ast.Constant) and isinstance(item.value, str) and "," in item.value
                            and value is item):
                        # requires = "a/1.0, b/2.0" (one string, comma-separated)
                        for part in (p.strip() for p in item.value.split(",")):
                            if part:
                                add(target.id, ast.Constant(value=part), getattr(item, "lineno", stmt.lineno),
                                    conditional)
                        continue
                    add(target.id, item, getattr(item, "lineno", stmt.lineno), conditional, options)
    # calls anywhere in the module: self.requires(...), self.build_requires(...), ...
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        kind = _requirement_call_kind(node)
        if not kind:
            continue
        options = ", ".join(_unparse(k) for k in node.keywords)
        if not node.args or isinstance(node.args[0], ast.Starred):
            ref_kw = next((k.value for k in node.keywords if k.arg in ("reference", "ref", "str_ref")), None)
            if ref_kw is None:
                report["unreadable"].append({"kind": kind, "line": node.lineno, "text": _short(_unparse(node), 100),
                                             "why": "no reference argument"})
                continue
            add(kind, ref_kw, node.lineno, _is_conditional(node, parents), options)
            continue
        if len(node.args) > 1:
            options = ", ".join([*(_unparse(a) for a in node.args[1:]), *([options] if options else [])])
        add(kind, node.args[0], node.lineno, _is_conditional(node, parents), options)
    report["requirements"].sort(key=lambda r: (r["line"], r["name"]))
    report["unreadable"].sort(key=lambda r: r["line"])
    return report


def read_conanfile_txt(path: Path, rel: str) -> dict[str, Any]:
    """K1: the [requires] / [tool_requires] / [build_requires] / [test_requires] lines of a conanfile.txt."""
    report: dict[str, Any] = {"file": rel, "kind": "conanfile.txt", "status": "read", "why": "", "requirements": [],
                              "unreadable": []}
    text, why = _read_text(path)
    if text is None:
        report.update(status="unreadable", why=why)
        return report
    section = ""
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _CONAN_TXT_SECTION_RE.match(line)
        if m:
            section = m.group(1).lower()
            continue
        if section not in CONAN_KINDS:
            continue
        record, problem = parse_conan_reference([(True, line)])
        if record is None:
            report["unreadable"].append({"kind": section, "line": no, "text": _short(line, 100), "why": problem})
            continue
        record.update(kind=section, line=no, conditional=False, options="")
        report["requirements"].append(record)
    return report


def read_conan_files(files: list[Path], repo_root: Path) -> list[dict[str, Any]]:
    """Reports of the given conanfile.py / conanfile.txt files; a conanfile.txt next to a conanfile.py is not read
    (conan install uses the conanfile.py of the directory) and says so."""
    reports: list[dict[str, Any]] = []
    py_dirs = {f.resolve().parent for f in files if f.name.lower() == "conanfile.py"}
    for f in sorted(files, key=lambda p: str(p).casefold()):
        rel = _rel(f, repo_root)
        if f.name.lower() == "conanfile.py":
            reports.append(read_conanfile_py(f, rel))
        elif f.name.lower() == "conanfile.txt":
            if f.resolve().parent in py_dirs:
                reports.append({"file": rel, "kind": "conanfile.txt", "status": "skipped",
                                "why": "a conanfile.py in the same directory takes precedence (conan install uses it)",
                                "requirements": [], "unreadable": []})
            else:
                reports.append(read_conanfile_txt(f, rel))
    return reports


def _rel(path: Path, repo_root: Path) -> str:
    try:
        return normalize_rel_path(str(path.resolve().relative_to(repo_root.resolve())), reject_traversal=False)
    except ValueError:
        return path.name


def _static_props(source: str, kind: str, locations: list[str], conditional: bool) -> list[dict[str, str]]:
    return [
        {"name": STATIC_SOURCE_PROPERTY, "value": source},
        {"name": DECLARATION_KIND_PROPERTY, "value": kind},
        {"name": DECLARATION_LOCATION_PROPERTY, "value": "; ".join(locations)},
        {"name": DECLARATION_CONDITION_PROPERTY, "value": "conditional" if conditional else "unconditional"},
        {"name": DECLARATION_RESOLUTION_PROPERTY,
         "value": f"{DECLARATION_NOT_RESOLVED}: read statically from the declaration (no lockfile or resolved graph); "
                  "its own dependencies are unknown"},
        {"name": UPSTREAM_SBOM_STATUS_PROPERTY, "value": UPSTREAM_SBOM_MISSING},
        {"name": UPSTREAM_SBOM_ACTION_PROPERTY, "value": UPSTREAM_SBOM_ACTION},
    ]


def _merge_occurrence(comp: dict[str, Any], kind: str, location: str, conditional: bool, file_rel: str,
                      line: int) -> None:
    """The same package declared twice (if/else branches, two files): one component, every location named."""
    props = {p["name"]: p for p in comp["properties"]}
    kinds = props[DECLARATION_KIND_PROPERTY]["value"].split(", ")
    if kind not in kinds:
        props[DECLARATION_KIND_PROPERTY]["value"] = ", ".join([*kinds, kind])
    locs = props[DECLARATION_LOCATION_PROPERTY]["value"].split("; ")
    if location not in locs:
        props[DECLARATION_LOCATION_PROPERTY]["value"] = "; ".join([*locs, location])
    if not conditional:
        props[DECLARATION_CONDITION_PROPERTY]["value"] = "unconditional"
    occ = comp["evidence"]["occurrences"]
    if not any(o.get("location") == file_rel and o.get("line") == line for o in occ):
        occ.append({"location": file_rel, "line": line})


def conan_purl(name: str, version: str, user_channel: str = "", revision: str = "") -> str:
    """The purl of conan_graph_to_cdx._build_conan_purl (CR-E09: user and channel as qualifiers, Conan's '_' is no
    value; CR-E13: an unknown version is no purl version) plus the recipe revision as qualifier 'rrev' (purl type
    conan). tests/test_k1_static_declarations.py binds both spellings."""
    user, _sep, channel = str(user_channel or "").partition("/")
    quals = {k: v.strip() for k, v in (("user", user), ("channel", channel), ("rrev", revision))
             if v.strip() and v.strip() != "_"}
    return build_purl("conan", name, purl_version(version), qualifiers=quals or None)


def conan_components(reports: list[dict[str, Any]]) -> list[dict[str, Any]]:
    components: list[dict[str, Any]] = []
    by_key: dict[tuple[str, ...], dict[str, Any]] = {}
    for rep in reports:
        for req in rep.get("requirements") or []:
            user_channel = req.get("user_channel") or ""
            purl = conan_purl(req["name"], req["version"], user_channel, req.get("revision") or "")
            key = (req["name"].casefold(), req["version"], req.get("version_range") or "", user_channel,
                   req.get("user_channel_unresolved") or "")
            location = f"{rep['file']}:{req['line']}"
            if key in by_key:
                comp = by_key[key]
                _merge_occurrence(comp, req["kind"], location, bool(req.get("conditional")), rep["file"], req["line"])
                # one declaration that may ship wins over 'excluded' (a runtime 'requires' gives 'required')
                new_scope = _CONAN_SCOPE.get(req["kind"])
                if comp.get("scope") != "required" and new_scope != "excluded":
                    comp.pop("scope", None)
                    if new_scope:
                        comp["scope"] = new_scope
                continue
            props = _static_props(CONAN_RECIPE_STATIC_SOURCE, req["kind"], [location], bool(req.get("conditional")))
            props.extend([
                {"name": "bsi:component:filename", "value": rep["file"]},
                {"name": "sbomkit:conan:reference",
                 "value": f"{req['name']}/{req.get('version_range') or req['version']}"},
            ])
            if user_channel:
                props.append({"name": "conan:user_channel", "value": user_channel})
            if req.get("user_channel_unresolved"):
                props.append({"name": "sbomkit:conan:user_channel_unresolved",
                              "value": f"{req['user_channel_unresolved']} (computed when the recipe runs; no purl "
                                       "user/channel qualifiers)"})
            if req.get("version_range"):
                props.append({"name": "conan:version_range", "value": req["version_range"]})
            if req.get("options"):
                props.append({"name": "sbomkit:conan:requirement_options", "value": _short(req["options"], 200)})
            comp: dict[str, Any] = {
                "type": "library",
                "bom-ref": purl,
                "name": req["name"],
                "version": req["version"],
                "purl": purl,
                "properties": props,
                "evidence": {"occurrences": [{"location": rep["file"], "line": req["line"]}]},
            }
            scope = _CONAN_SCOPE.get(req["kind"])
            if scope:
                comp["scope"] = scope
            by_key[key] = comp
            components.append(comp)
    _unique_refs(components)
    return components


# P2-2 (review 09.12.2026): only an EXACT pin is a version. A range, a caret/tilde/wildcard requirement, a dynamic
# version ('1.+', 'latest.release', 'latest') or no version at all gives version 'unknown' (the kit's placeholder,
# counted as SBOM_COMPONENT_VERSION_UNKNOWN, decision 2.5), the requirement as written stays in sbom:declared-spec and
# the purl carries no version. A path or git dependency is no registry package: no registry purl, its origin is kept in
# sbomkit:declared-source.
VERSION_UNKNOWN = "unknown"
DECLARED_SOURCE_PROPERTY = "sbomkit:declared-source"
_URL_USERINFO_RE = re.compile(r"(?<=://)[^/@\s]+@")
_JVM_EXACT_VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$")


def _without_userinfo(text: str) -> str:
    """A declared URL without user:password@ (never copy a credential from a manifest into the SBOM)."""
    return _URL_USERINFO_RE.sub("", str(text or ""))


def jvm_exact_version(value: str) -> str:
    """The Maven/Gradle version when it is exact, '' otherwise (range, '+', latest.*, RELEASE/LATEST, placeholder)."""
    ver = str(value or "").strip()
    if ver.endswith("!!"):                      # Gradle strict version '1.2.3!!' is exact
        ver = ver[:-2]
    # no '+', '[', '(', ',' or '$' (dynamic version, range, placeholder); a digit is required, so 'latest.release',
    # 'latest.integration', 'LATEST' and 'RELEASE' are no version either
    if not _JVM_EXACT_VERSION_RE.match(ver) or not any(ch.isdigit() for ch in ver):
        return ""
    return ver


def _declared_source_props(source: str) -> list[dict[str, str]]:
    return [{"name": DECLARED_SOURCE_PROPERTY, "value": source}] if source else []


def _unique_refs(components: list[dict[str, Any]]) -> None:
    used: set[str] = set()
    for comp in components:
        ref = str(comp["bom-ref"])
        n = 1
        while ref in used:
            n += 1
            ref = f"{comp['bom-ref']}#{n}"
        comp["bom-ref"] = ref
        used.add(ref)


def conan_report_line(rep: dict[str, Any]) -> str:
    """The named CONAN_RECIPE_STATIC line of one recipe file."""
    reqs = rep.get("requirements") or []
    bad = rep.get("unreadable") or []
    total = len(reqs) + len(bad)
    if rep.get("status") == "skipped":
        return _ascii(f"{CONAN_RECIPE_STATIC}: {rep['file']}: not read: {rep.get('why')}")
    if rep.get("status") != "read":
        return _ascii(f"{CONAN_RECIPE_STATIC}: {rep['file']}: not readable ({rep.get('why')}); 0 requirement(s) read; "
                      "the dependencies this recipe declares are NOT in the SBOM")
    cond = sum(1 for r in reqs if r.get("conditional"))
    kinds: dict[str, int] = {}
    for r in reqs:
        kinds[r["kind"]] = kinds.get(r["kind"], 0) + 1
    shown_bad = "; ".join(f"{b['kind']} line {b['line']}: {b['text']} ({b['why']})" for b in bad[:_SHOWN_MAX])
    if len(bad) > _SHOWN_MAX:
        shown_bad += f"; +{len(bad) - _SHOWN_MAX} more"
    uc = sum(1 for r in reqs if r.get("user_channel_unresolved"))
    ranges = sum(1 for r in reqs if r.get("version_range"))
    extras = []
    if kinds:
        extras.append("by kind: " + ", ".join(f"{k} {n}" for k, n in sorted(kinds.items())))
    if uc:
        extras.append(f"{uc} with a computed @user/channel (no purl qualifiers)")
    if ranges:
        extras.append(f"{ranges} version range(s): version unknown")
    return _ascii(f"{CONAN_RECIPE_STATIC}: {rep['file']}: {len(reqs)} of {total} requirement(s) read statically "
                  f"({cond} conditional, {len(bad)} not readable" + (f": {shown_bad}" if bad else "") + ")"
                  + (f"; {'; '.join(extras)}" if extras else "")
                  + "; not resolved (no lockfile/graph): transitive dependencies unknown")


# ----------------------------------------------------------------------------------------------------------- CMake

_CMAKE_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_CMAKE_BLOCK_OPEN = {"if": "endif", "foreach": "endforeach", "while": "endwhile", "function": "endfunction",
                     "macro": "endmacro"}
_CMAKE_KEYWORDS = frozenset({
    "GIT_REPOSITORY", "GIT_TAG", "GIT_SHALLOW", "GIT_PROGRESS", "GIT_SUBMODULES", "GIT_REMOTE_NAME", "GIT_CONFIG",
    "URL", "URL_HASH", "URL_MD5", "SVN_REPOSITORY", "SVN_REVISION", "HG_REPOSITORY", "HG_TAG", "CVS_REPOSITORY",
    "SOURCE_DIR", "BINARY_DIR", "SOURCE_SUBDIR", "PREFIX", "DOWNLOAD_COMMAND", "CONFIGURE_COMMAND", "BUILD_COMMAND",
    "INSTALL_COMMAND", "TEST_COMMAND", "UPDATE_COMMAND", "PATCH_COMMAND", "CMAKE_ARGS", "CMAKE_CACHE_ARGS",
    "FIND_PACKAGE_ARGS", "OVERRIDE_FIND_PACKAGE", "EXCLUDE_FROM_ALL", "SYSTEM", "DEPENDS", "LOG_DOWNLOAD",
    "DOWNLOAD_EXTRACT_TIMESTAMP", "BUILD_BYPRODUCTS", "INSTALL_DIR", "STEP_TARGETS", "TIMEOUT",
})


def parse_cmake_commands(text: str) -> list[tuple[str, list[str], int, bool]]:
    """(command name lower-case, arguments, line, inside if/foreach/while/function/macro) of a CMake file.

    A small tokenizer: line comments, bracket comments/arguments ([[...]], [=[...]=]), quoted arguments with escapes,
    nested parentheses. Variable references stay as text (${...}): an argument holding one is not literal."""
    commands: list[tuple[str, list[str], int, bool]] = []
    i, n, line = 0, len(text), 1
    depth: list[str] = []

    def skip_bracket(pos: int) -> tuple[int, str] | None:
        m = re.match(r"\[(=*)\[", text[pos:])
        if not m:
            return None
        close = "]" + m.group(1) + "]"
        end = text.find(close, pos + len(m.group(0)))
        end = n if end < 0 else end
        return (min(n, end + len(close)), text[pos + len(m.group(0)):end])

    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch in " \t\r":
            i += 1
            continue
        if ch == "#":
            br = skip_bracket(i + 1)
            if br is not None:
                line += text.count("\n", i, br[0])
                i = br[0]
            else:
                end = text.find("\n", i)
                i = n if end < 0 else end
            continue
        m = _CMAKE_IDENT_RE.match(text, i)
        if not m:
            i += 1
            continue
        name = m.group(0).lower()
        j = m.end()
        while j < n and text[j] in " \t":
            j += 1
        if j >= n or text[j] != "(":
            i = m.end()
            continue
        start_line = line
        j += 1
        args: list[str] = []
        level = 0
        cur: list[str] = []

        def flush() -> None:
            if cur:
                args.append("".join(cur))
                cur.clear()

        while j < n:
            c = text[j]
            if c == "\n":
                line += 1
                flush()
                j += 1
            elif c in " \t\r":
                flush()
                j += 1
            elif c == "#":
                br = skip_bracket(j + 1)
                if br is not None:
                    line += text.count("\n", j, br[0])
                    j = br[0]
                else:
                    end = text.find("\n", j)
                    j = n if end < 0 else end
            elif c == '"':
                flush()
                k = j + 1
                buf: list[str] = []
                while k < n and text[k] != '"':
                    if text[k] == "\\" and k + 1 < n:
                        buf.append(text[k + 1])
                        k += 2
                        continue
                    if text[k] == "\n":
                        line += 1
                    buf.append(text[k])
                    k += 1
                args.append("".join(buf))
                j = k + 1
            elif c == "[" and not cur and skip_bracket(j) is not None:
                end, content = skip_bracket(j)  # type: ignore[misc]
                line += text.count("\n", j, end)
                args.append(content)
                j = end
            elif c == "(":
                level += 1
                cur.append(c)
                j += 1
            elif c == ")":
                if level == 0:
                    flush()
                    j += 1
                    break
                level -= 1
                cur.append(c)
                j += 1
            else:
                cur.append(c)
                j += 1
        conditional = bool(depth)
        if name in _CMAKE_BLOCK_OPEN:
            depth.append(_CMAKE_BLOCK_OPEN[name])
        elif depth and name == depth[-1]:
            depth.pop()
        commands.append((name, args, start_line, conditional))
        i = j
    return commands


def _cmake_keyword_values(args: list[str]) -> dict[str, str]:
    values: dict[str, str] = {}
    for idx, arg in enumerate(args):
        if arg in _CMAKE_KEYWORDS and arg not in values:
            nxt = args[idx + 1] if idx + 1 < len(args) else ""
            values[arg] = "" if nxt in _CMAKE_KEYWORDS else nxt
    return values


_GITHUB_RE = re.compile(r"^(?:git\+)?(?:https?://|ssh://git@|git@)github\.com[:/]([^/\s]+)/([^/\s]+?)(?:\.git)?/?$",
                        re.IGNORECASE)


def read_cmakelists(path: Path, rel: str) -> dict[str, Any]:
    """K1: FetchContent_Declare / ExternalProject_Add (components when repository and tag are literal) and
    find_package() hints of one CMakeLists.txt."""
    report: dict[str, Any] = {"file": rel, "kind": "CMakeLists.txt", "status": "read", "why": "", "declarations": [],
                              "unreadable": [], "find_package": []}
    text, why = _read_text(path)
    if text is None:
        report.update(status="unreadable", why=why)
        return report
    for name, args, line, conditional in parse_cmake_commands(text):
        if name in ("fetchcontent_declare", "externalproject_add"):
            kind = "FetchContent_Declare" if name == "fetchcontent_declare" else "ExternalProject_Add"
            dep_name = args[0] if args else ""
            values = _cmake_keyword_values(args[1:])
            repo, tag = values.get("GIT_REPOSITORY", ""), values.get("GIT_TAG", "")
            problem = ""
            if not dep_name or "${" in dep_name or "$<" in dep_name:
                problem = "the name is not literal"
            elif not repo:
                other = next((k for k in ("URL", "SVN_REPOSITORY", "HG_REPOSITORY", "CVS_REPOSITORY",
                                          "DOWNLOAD_COMMAND") if k in values), "")
                problem = (f"no GIT_REPOSITORY ({other} download: the version is not stated)" if other
                           else "no GIT_REPOSITORY")
            elif not tag:
                problem = "no GIT_TAG (the version is not stated)"
            elif "${" in repo or "${" in tag or "$<" in repo or "$<" in tag:
                problem = "GIT_REPOSITORY or GIT_TAG is not literal (a variable)"
            if problem:
                report["unreadable"].append({"kind": kind, "line": line, "text": _short(" ".join(args), 100),
                                             "why": problem})
                continue
            report["declarations"].append({"kind": kind, "name": dep_name, "repository": repo, "tag": tag,
                                           "line": line, "conditional": conditional})
        elif name == "find_package" and args:
            pkg = args[0]
            if "${" in pkg or "$<" in pkg:
                continue
            version = args[1] if len(args) > 1 and re.match(r"^[0-9][0-9A-Za-z.+\-]*$", args[1]) else ""
            report["find_package"].append({"name": pkg, "min_version": version, "line": line,
                                           "conditional": conditional})
    return report


def cmake_components(reports: list[dict[str, Any]]) -> list[dict[str, Any]]:
    components: list[dict[str, Any]] = []
    by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    for rep in reports:
        for dec in rep.get("declarations") or []:
            location = f"{rep['file']}:{dec['line']}"
            key = (dec["name"].casefold(), dec["repository"], dec["tag"])
            if key in by_key:
                _merge_occurrence(by_key[key], dec["kind"], location, bool(dec.get("conditional")), rep["file"],
                                  dec["line"])
                continue
            gh = _GITHUB_RE.match(dec["repository"].strip())
            if gh:
                purl = build_purl("github", gh.group(2), dec["tag"], namespace=gh.group(1).lower())
            else:
                purl = build_purl("generic", dec["name"], dec["tag"],
                                  qualifiers={"vcs_url": "git+" + dec["repository"].strip()})
            props = _static_props(CMAKE_STATIC_SOURCE, dec["kind"], [location], bool(dec.get("conditional")))
            props.extend([{"name": "bsi:component:filename", "value": rep["file"]},
                          {"name": "sbomkit:cmake:git_repository", "value": dec["repository"]},
                          {"name": "sbomkit:cmake:git_tag", "value": dec["tag"]}])
            comp: dict[str, Any] = {
                "type": "library",
                "bom-ref": purl,
                "name": dec["name"],
                "version": dec["tag"],
                "purl": purl,
                "properties": props,
                "externalReferences": [{"type": "vcs", "url": dec["repository"].strip()}],
                "evidence": {"occurrences": [{"location": rep["file"], "line": dec["line"]}]},
            }
            by_key[key] = comp
            components.append(comp)
    _unique_refs(components)
    return components


def cmake_report_line(rep: dict[str, Any]) -> str:
    decs = rep.get("declarations") or []
    bad = rep.get("unreadable") or []
    if rep.get("status") != "read":
        return _ascii(f"{CMAKE_DECLARED_STATIC}: {rep['file']}: not readable ({rep.get('why')})")
    shown_bad = "; ".join(f"{b['kind']} line {b['line']} ({b['why']})" for b in bad[:_SHOWN_MAX])
    if len(bad) > _SHOWN_MAX:
        shown_bad += f"; +{len(bad) - _SHOWN_MAX} more"
    cond = sum(1 for d in decs if d.get("conditional"))
    return _ascii(f"{CMAKE_DECLARED_STATIC}: {rep['file']}: {len(decs)} of {len(decs) + len(bad)} FetchContent/"
                  f"ExternalProject declaration(s) read statically ({cond} conditional, {len(bad)} not readable"
                  + (f": {shown_bad}" if bad else "") + "); not resolved: transitive dependencies unknown")


# ------------------------------------------------------------------------------------------------------------ NuGet
# N2 (auto run 03.12.2026): 15 packages.config files were in no SBOM part because dotnet-cyclonedx was missing
# (ECOSYSTEM_NOT_RESOLVED ... covered_by_fallback). Read statically, the same principle as the Conan reader:
# packages.config <package id= version= targetFramework= developmentDependency=>, <PackageReference Include= Version=>
# (attribute or child element) in *.csproj/*.vcxproj/*.fsproj/*.vbproj/*.props/*.targets and <PackageVersion> of
# Directory.Packages.props (central versions). Only literal versions: $(Var), a range '[1.0,2.0)' or '*' gives version
# 'unknown' (named). developmentDependency="true" -> scope 'excluded' (the kit's rule for Conan test_requires/
# tool_requires), named. The same id/version in several files is ONE component with every location.

NUGET_DECLARED_STATIC = "NUGET_DECLARED_STATIC"
NUGET_PROJECT_SUFFIXES = (".csproj", ".vcxproj", ".fsproj", ".vbproj", ".props", ".targets")
_NUGET_LITERAL_VERSION_RE = re.compile(r"^[0-9][0-9A-Za-z.+\-]*$")


def _local_tag(el: Any) -> str:
    return str(el.tag).rsplit("}", 1)[-1]


def _nuget_version(raw: str) -> tuple[str, str]:
    """(version, why-unknown): a literal NuGet version, else ('unknown', reason)."""
    text = (raw or "").strip()
    if not text:
        return "unknown", "no version"
    if "$(" in text:
        return "unknown", f"MSBuild property {text}"
    if not _NUGET_LITERAL_VERSION_RE.match(text):
        return "unknown", f"range or pattern {text}"
    return text, ""


def read_nuget_file(path: Path, rel: str, central: dict[str, str] | None = None) -> dict[str, Any]:
    """One packages.config / project file: {'file', 'status', 'packages': [...], 'why'}. Never executed, no DTD."""
    report: dict[str, Any] = {"file": rel, "status": "read", "packages": [], "unreadable": []}
    try:
        raw, raw_why = read_declaration_bytes(path)
    except OSError as exc:
        raw, raw_why = None, f"cannot read ({exc.strerror or exc})"
    if raw is None:
        report.update(status="unreadable", why=raw_why)
        return report
    root, why = parse_xml_safely(raw, MAX_DECLARATION_BYTES)
    if root is None:
        report.update(status="unreadable", why=why)
        return report
    is_config = path.name.casefold() == "packages.config"
    # the line of an element is not known to ElementTree; the occurrence names the file (line 0 = whole file)
    for el in root.iter():
        tag = _local_tag(el)
        if is_config and tag == "package":
            pid = (el.attrib.get("id") or "").strip()
            if not pid:
                report["unreadable"].append({"kind": "package", "why": "no id"})
                continue
            ver, why_ver = _nuget_version(el.attrib.get("version") or "")
            report["packages"].append({
                "id": pid, "version": ver, "why_unknown": why_ver, "kind": "packages.config",
                "target_framework": (el.attrib.get("targetFramework") or "").strip(),
                "development": (el.attrib.get("developmentDependency") or "").strip().casefold() == "true"})
        elif not is_config and tag == "PackageReference":
            pid = (el.attrib.get("Include") or el.attrib.get("Update") or "").strip()
            if not pid or "$(" in pid:
                report["unreadable"].append({"kind": "PackageReference", "why": f"name not literal ({pid or 'none'})"})
                continue
            raw_ver = el.attrib.get("Version")
            if raw_ver is None:
                child = next((c for c in el if _local_tag(c) == "Version"), None)
                raw_ver = (child.text or "") if child is not None else ""
            if not raw_ver.strip() and central and pid.casefold() in central:
                raw_ver = central[pid.casefold()]
            ver, why_ver = _nuget_version(raw_ver)
            # PrivateAssets="all" is how NuGet writes a development dependency into a project (not passed on to
            # consumers, not shipped); attribute or child element
            private = el.attrib.get("PrivateAssets")
            if private is None:
                child = next((c for c in el if _local_tag(c) == "PrivateAssets"), None)
                private = (child.text or "") if child is not None else ""
            dev = private.strip().casefold() == "all"
            report["packages"].append({"id": pid, "version": ver, "why_unknown": why_ver, "kind": "PackageReference",
                                       "target_framework": "", "development": dev})
    return report


def _nuget_central_versions(files: list[Path]) -> dict[str, str]:
    """Directory.Packages.props <PackageVersion Include= Version=> (central package management), casefolded id."""
    central: dict[str, str] = {}
    for f in files:
        if f.name.casefold() != "directory.packages.props":
            continue
        try:
            raw_props, _why = read_declaration_bytes(f)
            if raw_props is None:
                continue
            root, _why = parse_xml_safely(raw_props, MAX_DECLARATION_BYTES)
        except OSError:
            continue
        if root is None:
            continue
        for el in root.iter():
            if _local_tag(el) == "PackageVersion" and el.attrib.get("Include"):
                central.setdefault(el.attrib["Include"].strip().casefold(), (el.attrib.get("Version") or "").strip())
    return central


def nuget_components(reports: list[dict[str, Any]]) -> list[dict[str, Any]]:
    components: list[dict[str, Any]] = []
    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for rep in reports:
        for pkg in rep.get("packages") or []:
            key = (pkg["id"].casefold(), pkg["version"])
            if key in by_key:
                comp = by_key[key]
                _merge_occurrence(comp, pkg["kind"], rep["file"], False, rep["file"], 0)
                if not pkg["development"] and comp.get("scope") == "excluded":
                    # one declaration that ships wins over a development-only one
                    comp.pop("scope", None)
                    comp["properties"] = [p for p in comp["properties"]
                                          if p["name"] != "sbomkit:nuget:development_dependency"]
                continue
            purl = build_purl("nuget", pkg["id"], purl_version(pkg["version"]))
            props = _static_props(NUGET_STATIC_SOURCE, pkg["kind"], [rep["file"]], False)
            props.append({"name": "bsi:component:filename", "value": rep["file"]})
            if pkg["target_framework"]:
                props.append({"name": "nuget:target_framework", "value": pkg["target_framework"]})
            if pkg["why_unknown"]:
                props.append({"name": "sbomkit:nuget:version_unknown", "value": pkg["why_unknown"]})
            comp: dict[str, Any] = {
                "type": "library",
                "bom-ref": purl,
                "name": pkg["id"],
                "version": pkg["version"],
                "purl": purl,
                "properties": props,
                "evidence": {"occurrences": [{"location": rep["file"]}]},
            }
            if pkg["development"]:
                comp["scope"] = "excluded"
                props.append({"name": "sbomkit:nuget:development_dependency", "value": "true"})
            by_key[key] = comp
            components.append(comp)
    for comp in components:
        for occ in comp["evidence"]["occurrences"]:
            occ.pop("line", None)
    _unique_refs(components)
    return components


def nuget_report_line(rep: dict[str, Any]) -> str:
    pkgs = rep.get("packages") or []
    bad = rep.get("unreadable") or []
    if rep.get("status") != "read":
        return _ascii(f"{NUGET_DECLARED_STATIC}: {rep['file']}: not readable ({rep.get('why')}); 0 package(s) read; the "
                      "packages this file declares are NOT in the SBOM")
    dev = [p["id"] for p in pkgs if p["development"]]
    unknown = [f"{p['id']} ({p['why_unknown']})" for p in pkgs if p["why_unknown"]]
    extras = []
    if dev:
        extras.append(f"{len(dev)} development dependenc(y/ies) (scope excluded): " + ", ".join(dev[:_SHOWN_MAX])
                      + (f" +{len(dev) - _SHOWN_MAX} more" if len(dev) > _SHOWN_MAX else ""))
    if unknown:
        extras.append(f"{len(unknown)} with version unknown: " + "; ".join(unknown[:_SHOWN_MAX])
                      + (f"; +{len(unknown) - _SHOWN_MAX} more" if len(unknown) > _SHOWN_MAX else ""))
    if bad:
        extras.append(f"{len(bad)} not readable: " + "; ".join(f"{b['kind']} ({b['why']})" for b in bad[:_SHOWN_MAX]))
    return _ascii(f"{NUGET_DECLARED_STATIC}: {rep['file']}: {len(pkgs)} of {len(pkgs) + len(bad)} NuGet package "
                  "declaration(s) read statically" + (f"; {'; '.join(extras)}" if extras else "")
                  + "; not resolved (no restore/assets file): transitive dependencies unknown")


# ----------------------------------------------------------------------------------------------------------- Python
# Step 3: Static Python manifest reader (pyproject.toml, setup.cfg, setup.py via AST only, requirements*.txt).
# NEVER executes setup.py or any Python module.

PYTHON_DECLARED_STATIC = "PYTHON_DECLARED_STATIC"
_PY_SKIP_DIRS = frozenset({
    ".git", ".vs", "node_modules", ".venv", "venv", "__pycache__", "build_sbom", "sbom_out", "sbom_staging",
    "dist", "build", ".tox", ".nox", ".mypy_cache", ".pytest_cache",
})
_PEP503_NORM_RE = re.compile(r"[-_.]+")
_PEP508_HEAD_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[([^\]]*)\])?\s*(.*)$")
_EXACT_PIN_RE = re.compile(r"^===\s*([A-Za-z0-9.+!_-]+)\s*$|^==\s*([A-Za-z0-9.+!_-]+)\s*$")
_UNRESOLVED_SENTINEL = object()
_PEP508_DIRECT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\s*(?:\[[^\]]*\])?\s*@")


def _norm_pypi_name(name: str) -> str:
    return _PEP503_NORM_RE.sub("-", name.strip()).lower()


def _normalize_python_spec(raw_spec: str) -> tuple[str, str]:
    """Return (cdx_version, declared_spec) for a PEP 508 / Poetry specifier.

    P2-2: only an exact pin ('==1.2.3', '===1.2.3', no wildcard) is a version; a range, '~=', '!=', '==1.*' or no
    specifier gives VERSION_UNKNOWN, the specifier as written is the declared spec ('unpinned' when there is none).
    """
    spec = " ".join(str(raw_spec or "").split()).strip()
    m = _EXACT_PIN_RE.match(spec)
    if m:
        ver = (m.group(1) or m.group(2) or "").strip()
        if ver and "*" not in ver and any(ch.isalnum() for ch in ver):
            return ver, spec
    return VERSION_UNKNOWN, spec or "unpinned"


def _parse_pep508_item(raw_item: str) -> dict[str, Any] | None:
    """Parse one PEP 508 dependency string like 'requests[socks]>=2.25,<3; python_version>="3.8"'."""
    text = str(raw_item or "").strip()
    if not text:
        return None
    # Strip trailing environment marker after ';'
    req_part, _, marker = text.partition(";")
    req_part = req_part.strip()
    # PEP 508 direct reference 'pkg @ https://...' / 'pkg @ git+https://...' (checked first: the URL contains '://')
    if _PEP508_DIRECT_REF_RE.match(req_part):
        pkg_part, _, url_part = req_part.partition("@")
        m_head = _PEP508_HEAD_RE.match(pkg_part.strip())
        if not m_head:
            return None
        source = _without_userinfo(url_part.strip())
        return {
            "name": m_head.group(1),
            "version": VERSION_UNKNOWN,
            "declared_spec": f"@{source}",
            "declared_source": source,
            "marker": marker.strip(),
        }
    # VCS / direct URL with #egg=name
    if "://" in text or text.startswith(("git+", "hg+", "svn+", "bzr+")):
        egg_m = re.search(r"#egg=([A-Za-z0-9._-]+)", text)
        if egg_m:
            # P2-2: a VCS/URL requirement is no PyPI release: version unknown (a git ref is no version), no pypi purl
            source = _without_userinfo(text)
            return {"name": egg_m.group(1), "version": VERSION_UNKNOWN, "declared_spec": source,
                    "declared_source": source, "marker": ""}
        return None
    m = _PEP508_HEAD_RE.match(req_part)
    if not m:
        return None
    name = m.group(1)
    spec = (m.group(3) or "").strip()
    ver, declared = _normalize_python_spec(spec)
    return {"name": name, "version": ver, "declared_spec": declared, "marker": marker.strip()}


def _ast_const_map_from_file(py_path: Path, base_dir: Path, visited: set[Path] | None = None) -> dict[str, Any]:
    """Extract top-level literal constants from a small Python file via ast.parse (never executed)."""
    visited = visited if visited is not None else set()
    try:
        resolved = py_path.resolve()
        resolved.relative_to(base_dir.resolve())
    except (OSError, ValueError):
        return {}
    if resolved in visited or not resolved.is_file():
        return {}
    visited.add(resolved)
    text, _why = _read_text(resolved)
    if text is None:
        return {}
    try:
        tree = ast.parse(text, filename=resolved.name)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return {}
    consts: dict[str, Any] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            val = _eval_py_ast(stmt.value, consts)
            if val is not _UNRESOLVED_SENTINEL:
                consts[stmt.targets[0].id] = val
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            val = _eval_py_ast(stmt.value, consts)
            if val is not _UNRESOLVED_SENTINEL:
                consts[stmt.target.id] = val
    return consts


# Bounds for the literal evaluator: a few lines like "a = b + b" double a value per line, so a small file could ask for
# gigabytes; deeply nested literals would end in RecursionError. Beyond a bound the value is unresolved (named like any
# other unresolved value), never an exception (review of the merge of the field-run copy, 09.12.2026).
_EVAL_MAX_STR = 64 * 1024
_EVAL_MAX_ITEMS = 10_000


def _eval_py_ast(node: ast.AST, constants: dict[str, Any]) -> Any:
    """Safely evaluate simple literal/constant AST expressions; never calls or executes code (bounded, see above)."""
    try:
        return _eval_py_ast_inner(node, constants)
    except (RecursionError, MemoryError):
        return _UNRESOLVED_SENTINEL


def _eval_py_ast_inner(node: ast.AST, constants: dict[str, Any]) -> Any:
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (str, int, float, bool)) or node.value is None:
            return node.value
        return _UNRESOLVED_SENTINEL
    if isinstance(node, ast.Name):
        return constants.get(node.id, _UNRESOLVED_SENTINEL)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        out: list[Any] = []
        for elt in node.elts:
            val = _eval_py_ast(elt, constants)
            if val is _UNRESOLVED_SENTINEL:
                return _UNRESOLVED_SENTINEL
            out.append(val)
        return out
    if isinstance(node, ast.Dict):
        out_d: dict[Any, Any] = {}
        for k_node, v_node in zip(node.keys, node.values):
            if k_node is None:
                return _UNRESOLVED_SENTINEL
            k_val = _eval_py_ast(k_node, constants)
            v_val = _eval_py_ast(v_node, constants)
            if k_val is _UNRESOLVED_SENTINEL or v_val is _UNRESOLVED_SENTINEL:
                return _UNRESOLVED_SENTINEL
            out_d[k_val] = v_val
        return out_d
    if isinstance(node, ast.Subscript):
        base = _eval_py_ast(node.value, constants)
        sl = _eval_py_ast(node.slice, constants)
        if isinstance(base, dict) and sl is not _UNRESOLVED_SENTINEL and sl in base:
            return base[sl]
        return _UNRESOLVED_SENTINEL
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _eval_py_ast(node.left, constants)
        right = _eval_py_ast(node.right, constants)
        if isinstance(left, str) and isinstance(right, str):
            return left + right if len(left) + len(right) <= _EVAL_MAX_STR else _UNRESOLVED_SENTINEL
        if isinstance(left, list) and isinstance(right, list):
            return left + right if len(left) + len(right) <= _EVAL_MAX_ITEMS else _UNRESOLVED_SENTINEL
        return _UNRESOLVED_SENTINEL
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for val_node in node.values:
            if isinstance(val_node, ast.Constant) and isinstance(val_node.value, str):
                parts.append(val_node.value)
            elif isinstance(val_node, ast.FormattedValue):
                ev = _eval_py_ast(val_node.value, constants)
                if not isinstance(ev, (str, int, float)):
                    return _UNRESOLVED_SENTINEL
                parts.append(str(ev))
            else:
                return _UNRESOLVED_SENTINEL
        joined = "".join(parts)
        return joined if len(joined) <= _EVAL_MAX_STR else _UNRESOLVED_SENTINEL
    return _UNRESOLVED_SENTINEL


def _resolve_setup_py_imports(tree: ast.Module, setup_dir: Path, repo_root: Path) -> dict[str, Any]:
    """Resolve simple local imports (e.g. `from ._version import __version__`) and version files via AST."""
    imported: dict[str, Any] = {}
    visited: set[Path] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            mod_parts = [p for p in node.module.split(".") if p]
            cand_paths = [
                setup_dir.joinpath(*mod_parts).with_suffix(".py"),
                setup_dir.joinpath(*mod_parts, "__init__.py"),
            ]
            for cand in cand_paths:
                consts = _ast_const_map_from_file(cand, repo_root, visited)
                if consts:
                    for alias in node.names:
                        if alias.name == "*":
                            imported.update(consts)
                        elif alias.name in consts:
                            imported[alias.asname or alias.name] = consts[alias.name]
                    break
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            val = node.value.strip().replace("\\", "/")
            if val.endswith(("_version.py", "version.py")) and not val.startswith(("/", "..")):
                consts = _ast_const_map_from_file(setup_dir / val, repo_root, visited)
                for k, v in consts.items():
                    if k in ("__version__", "VERSION", "version") and k not in imported:
                        imported[k] = v
    return imported


def read_setup_py(path: Path, rel: str, repo_root: Path) -> dict[str, Any]:
    """Read setup.py purely via ast.parse (never executed or imported)."""
    report: dict[str, Any] = {
        "file": rel, "kind": "setup.py", "status": "read", "why": "", "dependencies": [],
        "unreadable": [], "package_name": "", "package_version": "", "package_license": "",
    }
    text, why = _read_text(path)
    if text is None:
        report.update(status="unreadable", why=why)
        return report
    try:
        tree = ast.parse(text, filename=rel)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        line = getattr(exc, "lineno", None)
        report.update(status="unreadable", why=f"{type(exc).__name__}{f' line {line}' if line else ''}: "
                                                f"{_short(getattr(exc, 'msg', '') or str(exc), 100)}")
        return report

    constants: dict[str, Any] = _resolve_setup_py_imports(tree, path.parent, repo_root)
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            val = _eval_py_ast(stmt.value, constants)
            if val is not _UNRESOLVED_SENTINEL:
                constants[stmt.targets[0].id] = val
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            val = _eval_py_ast(stmt.value, constants)
            if val is not _UNRESOLVED_SENTINEL:
                constants[stmt.target.id] = val

    def _add_req_list(raw_list: Any, req_kind: str, line: int, scope: str = "required") -> None:
        if isinstance(raw_list, str):
            raw_list = [raw_list]
        if not isinstance(raw_list, (list, tuple)):
            return
        for item in raw_list:
            if not isinstance(item, str):
                continue
            parsed = _parse_pep508_item(item)
            if parsed:
                parsed.update(kind=req_kind, line=line, scope=scope)
                report["dependencies"].append(parsed)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        is_setup = (isinstance(fn, ast.Name) and fn.id == "setup") or (
            isinstance(fn, ast.Attribute) and fn.attr == "setup"
        )
        if not is_setup:
            continue
        for kw in node.keywords:
            if kw.arg in ("name", "version", "license"):
                val = _eval_py_ast(kw.value, constants)
                if isinstance(val, str) and val.strip():
                    report[f"package_{kw.arg}"] = val.strip()
            elif kw.arg in ("install_requires", "setup_requires", "tests_require"):
                val = _eval_py_ast(kw.value, constants)
                if val is _UNRESOLVED_SENTINEL:
                    report["unreadable"].append({
                        "kind": kw.arg, "line": node.lineno, "text": _short(_unparse(kw.value), 100),
                        "why": "computed when setup.py runs (not executed)",
                    })
                else:
                    scope = "excluded" if kw.arg == "tests_require" else "required"
                    _add_req_list(val, kw.arg, node.lineno, scope=scope)
            elif kw.arg == "extras_require":
                # repo round 4, P2-3: the extras of the package (installed only when asked for): scope optional
                val = _eval_py_ast(kw.value, constants)
                if not isinstance(val, dict):
                    report["unreadable"].append({
                        "kind": kw.arg, "line": node.lineno, "text": _short(_unparse(kw.value), 100),
                        "why": "computed when setup.py runs (not executed)",
                    })
                else:
                    for extra, reqs in val.items():
                        _add_req_list(reqs, f"extras_require[{extra}]", node.lineno, scope="optional")
    return report


def read_setup_cfg(path: Path, rel: str, repo_root: Path) -> dict[str, Any]:
    """Read setup.cfg via configparser (never executes code)."""
    report: dict[str, Any] = {
        "file": rel, "kind": "setup.cfg", "status": "read", "why": "", "dependencies": [],
        "unreadable": [], "package_name": "", "package_version": "", "package_license": "",
    }
    text, why = _read_text(path)
    if text is None:
        report.update(status="unreadable", why=why)
        return report
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(text)
    except configparser.Error as exc:
        report.update(status="unreadable", why=f"ConfigParser error: {_short(str(exc), 100)}")
        return report
    for key, rkey in (("name", "package_name"), ("version", "package_version"), ("license", "package_license")):
        if parser.has_option("metadata", key):
            val = parser.get("metadata", key).strip()
            if key == "version" and val.startswith("attr:"):
                attr_spec = val[5:].strip()
                mod_path, _, attr_name = attr_spec.rpartition(".")
                if mod_path and attr_name:
                    parts = [p for p in mod_path.split(".") if p]
                    for cand in (path.parent.joinpath(*parts).with_suffix(".py"), path.parent.joinpath(*parts, "__init__.py")):
                        consts = _ast_const_map_from_file(cand, repo_root)
                        if isinstance(consts.get(attr_name), str):
                            val = consts[attr_name].strip()
                            break
            elif key == "version" and val.startswith("file:"):
                f_rel = val[5:].strip()
                try:
                    cand = (path.parent / f_rel).resolve()
                    cand.relative_to(repo_root.resolve())
                    if cand.is_file():
                        f_txt, _ = _read_text(cand)
                        if f_txt:
                            val = f_txt.strip().splitlines()[0].strip()
                except (OSError, ValueError):
                    pass
            report[rkey] = val
    for opt, scope in (("install_requires", "required"), ("setup_requires", "required"), ("tests_require", "excluded")):
        if parser.has_option("options", opt):
            raw = parser.get("options", opt)
            for idx, line in enumerate(raw.splitlines(), 1):
                clean = line.split("#", 1)[0].strip()
                if not clean:
                    continue
                parsed = _parse_pep508_item(clean)
                if parsed:
                    parsed.update(kind=f"setup.cfg:{opt}", line=idx, scope=scope)
                    report["dependencies"].append(parsed)
    # repo round 4, P2-3: the extras of the package: scope optional
    if parser.has_section("options.extras_require"):
        for extra in parser.options("options.extras_require"):
            raw = parser.get("options.extras_require", extra)
            for idx, line in enumerate(raw.splitlines(), 1):
                clean = line.split("#", 1)[0].strip()
                if not clean:
                    continue
                parsed = _parse_pep508_item(clean)
                if parsed:
                    parsed.update(kind=f"setup.cfg:extras_require[{extra}]", line=idx, scope="optional")
                    report["dependencies"].append(parsed)
    return report


def read_pyproject_toml(path: Path, rel: str) -> dict[str, Any]:
    """Read pyproject.toml [project] and [tool.poetry] dependencies via sbomkit_toml."""
    report: dict[str, Any] = {
        "file": rel, "kind": "pyproject.toml", "status": "read", "why": "", "dependencies": [],
        "unreadable": [], "package_name": "", "package_version": "", "package_license": "",
    }
    text, why = _read_text(path)
    if text is None:
        report.update(status="unreadable", why=why)
        return report
    try:
        data = load_toml(text)
    except (ValueError, RecursionError) as exc:
        report.update(status="unreadable", why=f"TOML error: {_short(str(exc), 100)}")
        return report
    if not isinstance(data, dict):
        return report
    proj = data.get("project") if isinstance(data.get("project"), dict) else {}
    if isinstance(proj.get("name"), str):
        report["package_name"] = proj["name"].strip()
    if isinstance(proj.get("version"), str):
        report["package_version"] = proj["version"].strip()
    lic = proj.get("license")
    if isinstance(lic, str) and lic.strip():
        report["package_license"] = lic.strip()
    elif isinstance(lic, dict) and isinstance(lic.get("text"), str) and lic["text"].strip():
        report["package_license"] = lic["text"].strip()
    for idx, dep in enumerate(proj.get("dependencies") if isinstance(proj.get("dependencies"), list) else [], 1):
        if not isinstance(dep, str):
            continue
        parsed = _parse_pep508_item(dep)
        if parsed:
            parsed.update(kind="pyproject.project.dependencies", line=idx, scope="required")
            report["dependencies"].append(parsed)
    # repo round 4, P2-3: extras of the package (scope optional) and PEP 735 dependency groups (development only,
    # never part of the package metadata: scope excluded). An {include-group = ...} entry is named as not read.
    opt = proj.get("optional-dependencies") if isinstance(proj.get("optional-dependencies"), dict) else {}
    groups = data.get("dependency-groups") if isinstance(data.get("dependency-groups"), dict) else {}
    for table, kind_base, scope in ((opt, "pyproject.project.optional-dependencies", "optional"),
                                    (groups, "pyproject.dependency-groups", "excluded")):
        for extra, items in table.items():
            for idx, dep in enumerate(items if isinstance(items, list) else [], 1):
                if isinstance(dep, str):
                    parsed = _parse_pep508_item(dep)
                    if parsed:
                        parsed.update(kind=f"{kind_base}[{extra}]", line=idx, scope=scope)
                        report["dependencies"].append(parsed)
                else:
                    report["unreadable"].append({"kind": f"{kind_base}[{extra}]", "line": idx,
                                                 "text": _short(str(dep), 100), "why": "not a requirement string"})
    poetry = ((data.get("tool") or {}).get("poetry") or {}) if isinstance(data.get("tool"), dict) else {}
    if isinstance(poetry, dict):
        if not report["package_name"] and isinstance(poetry.get("name"), str):
            report["package_name"] = poetry["name"].strip()
        if not report["package_version"] and isinstance(poetry.get("version"), str):
            report["package_version"] = poetry["version"].strip()
        if not report["package_license"] and isinstance(poetry.get("license"), str):
            report["package_license"] = poetry["license"].strip()
        pdeps = poetry.get("dependencies") if isinstance(poetry.get("dependencies"), dict) else {}
        # repo round 4, P2-3: dev-dependencies and [tool.poetry.group.<name>.dependencies] are development groups
        # (not in the package metadata): scope excluded; a main dependency with optional = true is an extra: optional
        poetry_tables: list[tuple[str, dict[str, Any], str]] = [("pyproject.poetry.dependencies", pdeps, "required")]
        if isinstance(poetry.get("dev-dependencies"), dict):
            poetry_tables.append(("pyproject.poetry.dev-dependencies", poetry["dev-dependencies"], "excluded"))
        for gname, gtable in (poetry.get("group") or {}).items() if isinstance(poetry.get("group"), dict) else []:
            if isinstance(gtable, dict) and isinstance(gtable.get("dependencies"), dict):
                poetry_tables.append((f"pyproject.poetry.group[{gname}]", gtable["dependencies"], "excluded"))
        for p_kind, p_table, p_scope in poetry_tables:
            _read_poetry_table(p_table, p_kind, p_scope, report)
    return report


def _read_poetry_table(pdeps: dict[str, Any], p_kind: str, p_scope: str, report: dict[str, Any]) -> None:
    for idx, (pname, pspec) in enumerate(pdeps.items(), 1):
        if str(pname).strip().lower() == "python":
            continue
        raw_spec = ""
        source = ""
        if isinstance(pspec, str):
            raw_spec = pspec.strip()
        elif isinstance(pspec, dict):
            raw_spec = str(pspec.get("version") or "").strip()
            for src_key in ("git", "path", "url"):
                if isinstance(pspec.get(src_key), str) and pspec[src_key].strip():
                    source = f"{src_key}: {_without_userinfo(pspec[src_key].strip())}"
                    break
        # Poetry caret/tilde -> compact spec
        if raw_spec.startswith(("^", "~")) and not raw_spec.startswith("~="):
            ver, decl = _normalize_python_spec(raw_spec)
        elif raw_spec and raw_spec[0].isdigit():
            ver, decl = _normalize_python_spec("==" + raw_spec)
            decl = raw_spec
        else:
            ver, decl = _normalize_python_spec(raw_spec)
        optional = isinstance(pspec, dict) and pspec.get("optional") is True and p_scope == "required"
        dep_entry = {
            "name": str(pname).strip(),
            "version": VERSION_UNKNOWN if source else ver,
            "declared_spec": decl if not source else (f"{source} ({decl})" if raw_spec else source),
            "marker": "",
            "kind": p_kind,
            "line": idx,
            "scope": "optional" if optional else p_scope,
        }
        if source:
            dep_entry["declared_source"] = source
        report["dependencies"].append(dep_entry)


_REQ_EXCLUDED_DIR_SEGMENTS = frozenset({"test", "tests", "testing", "doc", "docs"})
_REQ_EXCLUDED_FILE_RE = re.compile(
    r"^(?:requirements[-_.](?:dev|develop|development|test|tests|testing|lint|linting|doc|docs)(?:[-_.][^/]*)?"
    r"|(?:dev|develop|test|tests|testing|lint|doc|docs)[-_.]requirements(?:[-_.][^/]*)?)\.(?:txt|in)$")


def requirements_scope(rel: str) -> str:
    """Scope of a requirements file: 'excluded' only for whole test/doc path segments or a dev/test/lint/doc file name.

    Substrings never decide ('docker/', 'latest/', 'docs-api/', 'contest/' stay required): an excluded scope says
    "not shipped", so in doubt the dependency stays required.
    """
    parts = [p for p in str(rel or "").replace("\\", "/").lower().split("/") if p and p != "."]
    if not parts:
        return "required"
    if any(seg in _REQ_EXCLUDED_DIR_SEGMENTS for seg in parts[:-1]):
        return "excluded"
    return "excluded" if _REQ_EXCLUDED_FILE_RE.match(parts[-1]) else "required"


def read_requirements_txt(path: Path, rel: str, repo_root: Path, visited: set[Path] | None = None) -> dict[str, Any]:
    """Read a requirements*.txt file safely (handling -r includes inside repo_root)."""
    visited = visited if visited is not None else set()
    report: dict[str, Any] = {"file": rel, "kind": "requirements.txt", "status": "read", "why": "",
                              "dependencies": [], "unreadable": []}
    try:
        resolved = path.resolve()
        resolved.relative_to(repo_root.resolve())
    except (OSError, ValueError):
        report.update(status="unreadable", why="outside repository root")
        return report
    if resolved in visited:
        return report
    visited.add(resolved)
    text, why = _read_text(path)
    if text is None:
        report.update(status="unreadable", why=why)
        return report
    scope = requirements_scope(rel)
    # Join backslash-continued lines while tracking approximate line numbers
    joined_lines: list[tuple[int, str]] = []
    buf = ""
    start_no = 1
    for no, raw in enumerate(text.splitlines(), 1):
        stripped = raw.rstrip()
        if not buf:
            start_no = no
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            joined_lines.append((start_no, buf + raw))
            buf = ""
    if buf:
        joined_lines.append((start_no, buf))

    for line_no, raw in joined_lines:
        # Preserve #egg=... in VCS URLs; strip regular comments
        if "#egg=" in raw:
            line = raw.strip()
        else:
            line = re.sub(r"(?:^|\s)#.*$", "", raw).strip()
        if not line:
            continue
        if line.startswith(("-r ", "--requirement ", "-r\t", "--requirement=")):
            inc = line.split("=", 1)[1].strip() if "=" in line else line.split(None, 1)[1].strip()
            inc_path = (path.parent / inc).resolve()
            sub = read_requirements_txt(inc_path, _rel(inc_path, repo_root), repo_root, visited)
            report["dependencies"].extend(sub.get("dependencies") or [])
            continue
        if line.startswith(("-c ", "--constraint", "-i ", "--index-url", "--extra-index-url", "-f ", "--find-links",
                            "--trusted-host", "--no-binary", "--only-binary", "--pre", "--hash")):
            continue
        if line.startswith(("-e ", "--editable ")):
            line = line.split(None, 1)[1].strip()
        # Strip trailing --hash=... options
        line = re.sub(r"\s+--hash=\S+", "", line).strip()
        parsed = _parse_pep508_item(line)
        if parsed:
            parsed.update(kind="requirements.txt", line=line_no, scope=scope)
            report["dependencies"].append(parsed)
    return report


def _discover_python_manifest_files(root_dir: Path, exclude_globs: Iterable[str] = ()) -> list[Path]:
    """Walk root_dir (no symlinks/junctions) for pyproject.toml, setup.cfg, setup.py, requirements*.txt."""
    root = Path(root_dir).resolve()
    globs = list(exclude_globs or ())
    found: list[Path] = []
    for cur_str, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        cur = Path(cur_str)
        kept: list[str] = []
        for d in sorted(dirnames):
            dp = cur / d
            if dp.is_symlink() or is_junction(dp):
                continue
            if d.lower() in _PY_SKIP_DIRS or is_virtualenv_dir(dp):
                continue
            rel_d = normalize_rel_path(str(dp.relative_to(root)), reject_traversal=False)
            if globs and matches_any_glob(f"{rel_d}/x", globs):
                continue
            kept.append(d)
        dirnames[:] = kept
        for fname in sorted(filenames):
            low = fname.lower()
            is_req = low.startswith("requirements") and low.endswith(".txt")
            is_req_dir = cur.name.lower() == "requirements" and low.endswith(".txt")
            if low in ("pyproject.toml", "setup.cfg", "setup.py") or is_req or is_req_dir:
                fp = cur / fname
                rel_f = normalize_rel_path(str(fp.relative_to(root)), reject_traversal=False)
                if globs and matches_any_glob(rel_f, globs):
                    continue
                found.append(fp)
    return found


def _immediate_python_requirements(root: Path, exclude_globs: Iterable[str] = ()) -> list[Path]:
    """Return immediate sibling requirements*.txt and requirements/*.txt directly under root (no recursion)."""
    globs = list(exclude_globs or ())
    found: list[Path] = []
    if not root.is_dir():
        return found
    try:
        entries = sorted(root.iterdir(), key=lambda p: p.name)
    except OSError:
        return found
    for entry in entries:
        if entry.is_symlink() or is_junction(entry):
            continue
        low = entry.name.lower()
        if entry.is_file() and low.startswith("requirements") and low.endswith(".txt"):
            rel_f = normalize_rel_path(str(entry.relative_to(root)), reject_traversal=False)
            if not (globs and matches_any_glob(rel_f, globs)):
                found.append(entry)
        elif entry.is_dir() and low == "requirements":
            rel_d = normalize_rel_path(str(entry.relative_to(root)), reject_traversal=False)
            if globs and matches_any_glob(f"{rel_d}/x", globs):
                continue
            try:
                sub_entries = sorted(entry.iterdir(), key=lambda p: p.name)
            except OSError:
                continue
            for sub in sub_entries:
                if sub.is_symlink() or is_junction(sub):
                    continue
                if sub.is_file() and sub.name.lower().endswith(".txt"):
                    rel_f = normalize_rel_path(str(sub.relative_to(root)), reject_traversal=False)
                    if not (globs and matches_any_glob(rel_f, globs)):
                        found.append(sub)
    return found


def _pypi_purl_version(ver: str) -> str | None:
    """Omit @version from the PyPI purl unless the version is an exact pin (P2-2: everything else is 'unknown')."""
    if not ver or ver == VERSION_UNKNOWN or any(op in ver for op in "<>=~!,*"):
        return None
    return ver


def python_components(reports: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build CycloneDX 1.6 components from static Python manifest reports."""
    components: list[dict[str, Any]] = []
    by_norm_name: dict[tuple[str, str], dict[str, Any]] = {}
    for rep in reports:
        for dep in rep.get("dependencies") or []:
            norm_name = _norm_pypi_name(dep["name"])
            if not norm_name:
                continue
            ver = dep["version"]
            declared = dep.get("declared_spec") or ver
            source = str(dep.get("declared_source") or "")
            location = f"{rep['file']}:{dep.get('line', 0)}"
            existing = by_norm_name.get((norm_name, source))
            if existing is not None:
                _merge_occurrence(existing, dep["kind"], location, False, rep["file"], int(dep.get("line") or 0))
                # Upgrade an unknown version to an exact pin if another manifest pins the exact version (registry only)
                cur_ver = str(existing.get("version") or "")
                if not source and ver != VERSION_UNKNOWN and cur_ver == VERSION_UNKNOWN:
                    existing["version"] = ver
                    new_purl = build_purl("pypi", norm_name, _pypi_purl_version(ver))
                    existing["purl"] = new_purl
                    existing["bom-ref"] = new_purl
                    for prop in existing.get("properties") or []:
                        if prop.get("name") == "sbom:declared-spec":
                            prop["value"] = declared
                # repo round 4, P2-3: the strongest scope of the occurrences wins (required > optional > excluded)
                rank = {"required": 2, "optional": 1, "excluded": 0}
                new_scope = dep.get("scope") or "required"
                if rank.get(new_scope, 2) > rank.get(existing.get("scope") or "required", 2):
                    existing["scope"] = new_scope
                continue
            # P2-2: a VCS/URL/path requirement is no PyPI package: generic purl without version, origin as property
            purl = (build_purl("generic", norm_name) if source
                    else build_purl("pypi", norm_name, _pypi_purl_version(ver)))
            props = _static_props(PYTHON_STATIC_SOURCE, dep["kind"], [location], False)
            props.extend([
                {"name": "bsi:component:filename", "value": rep["file"]},
                {"name": "sbom:declared-spec", "value": declared},
            ])
            props.extend(_declared_source_props(source))
            comp: dict[str, Any] = {
                "type": "library",
                "bom-ref": purl,
                "name": norm_name,
                "version": ver,
                "purl": purl,
                "properties": props,
                "evidence": {"occurrences": [{"location": rep["file"], "line": int(dep.get("line") or 0)}]},
            }
            if dep.get("scope"):
                comp["scope"] = dep["scope"]
            by_norm_name[(norm_name, source)] = comp
            components.append(comp)
    _unique_refs(components)
    return components


def python_report_line(rep: dict[str, Any]) -> str:
    deps = rep.get("dependencies") or []
    bad = rep.get("unreadable") or []
    if rep.get("status") != "read":
        return _ascii(f"{PYTHON_DECLARED_STATIC}: {rep['file']}: not readable ({rep.get('why')})")
    shown_bad = "; ".join(f"{b['kind']} line {b['line']} ({b['why']})" for b in bad[:_SHOWN_MAX])
    return _ascii(f"{PYTHON_DECLARED_STATIC}: {rep['file']}: {len(deps)} dependency(ies) read statically"
                  + (f" ({len(bad)} dynamic/unreadable: {shown_bad})" if bad else "")
                  + "; not resolved (no lockfile): transitive dependencies unknown")


def scan_static_python_manifests(
    root_dir: Path | str,
    exclude_globs: Iterable[str] = (),
    files: Iterable[Path] | None = None,
) -> dict[str, Any]:
    """Statically scan Python manifests (pyproject.toml, setup.cfg, setup.py via AST, requirements*.txt)."""
    root = Path(root_dir).resolve()
    if files is not None:
        candidates = list(files)
        # Include immediate sibling requirements*.txt (and requirements/*.txt) in root_dir without recursing into
        # nested subprojects or git submodules.
        discovered_extra = _immediate_python_requirements(root, exclude_globs)
    else:
        candidates = _discover_python_manifest_files(root, exclude_globs)
        discovered_extra = []
    seen_paths: set[Path] = set()
    ordered_files: list[Path] = []
    for fp in [*candidates, *discovered_extra]:
        res = fp.resolve()
        if res not in seen_paths and res.is_file():
            seen_paths.add(res)
            ordered_files.append(fp)
    ordered_files.sort(key=lambda p: str(p).casefold())

    reports: list[dict[str, Any]] = []
    req_visited: set[Path] = set()
    for fp in ordered_files:
        rel = _rel(fp, root)
        low = fp.name.lower()
        if low == "setup.py":
            reports.append(read_setup_py(fp, rel, root))
        elif low == "setup.cfg":
            reports.append(read_setup_cfg(fp, rel, root))
        elif low == "pyproject.toml":
            reports.append(read_pyproject_toml(fp, rel))
        elif low.endswith(".txt"):
            reports.append(read_requirements_txt(fp, rel, root, req_visited))
    components = python_components(reports)
    package_license = next((r.get("package_license") for r in reports if r.get("package_license")), "")
    lines = [python_report_line(r) for r in reports if r.get("status") != "read" or r.get("dependencies") or r.get("unreadable")]
    return {
        "reports": reports,
        "components": components,
        "package_license": package_license,
        "lines": lines,
    }


# ------------------------------------------------------------------------------------------------------------- Java
# Step 3: Static Maven (pom.xml) and Gradle (build.gradle / build.gradle.kts) dependency readers.

MAVEN_DECLARED_STATIC = "MAVEN_DECLARED_STATIC"
GRADLE_DECLARED_STATIC = "GRADLE_DECLARED_STATIC"
_PROP_REF_RE = re.compile(r"\$\{([A-Za-z0-9_.-]+)\}")
_GRADLE_INCLUDE_CONFS = frozenset({"compile", "implementation", "api", "runtimeonly", "compileonly", "runtime"})
_GRADLE_IGNORE_CONFS = frozenset({
    "testcompile", "testimplementation", "testruntimeonly", "testcompileonly",
    "androidtestimplementation", "androidtestcompile", "testapi",
})


# Review of 09.12.2026 (P1-2): a value taken from properties (gradle.properties, ext/def, Maven <properties>) is used as
# a version only when it looks like one; anything else (a token, a password, a path) never enters version or purl -
# the version is 'unknown' and the requirement is kept as written, unresolved (counted: property_values_refused).
_VERSION_LIKE_RE = re.compile(r"^v?[0-9][0-9A-Za-z.+_~-]{0,63}$")
_COORDINATE_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,199}$")


def _version_from_properties(raw: str, resolved: str) -> str:
    """resolved when no property was used or it looks like a version; '' otherwise."""
    if resolved == raw.strip():
        return resolved
    return resolved if _VERSION_LIKE_RE.match(resolved) else ""


def _resolve_maven_props(raw: str, props: dict[str, str], max_depth: int = 8) -> str:
    val = raw.strip()
    for _ in range(max_depth):
        if "${" not in val:
            break
        nxt = _PROP_REF_RE.sub(lambda m: props.get(m.group(1), m.group(0)), val)
        if nxt == val:
            break
        val = nxt
    return val


def read_pom_xml(path: Path, rel: str) -> dict[str, Any]:
    """Read pom.xml statically via parse_xml_safely, resolving <properties> and skipping <scope>test</scope>."""
    report: dict[str, Any] = {"file": rel, "kind": "pom.xml", "status": "read", "why": "", "dependencies": [],
                              "unreadable": []}
    try:
        raw, raw_why = read_declaration_bytes(path)
    except OSError as exc:
        raw, raw_why = None, f"cannot read ({exc.strerror or exc})"
    if raw is None:
        report.update(status="unreadable", why=raw_why)
        return report
    root, why = parse_xml_safely(raw, MAX_DECLARATION_BYTES)
    if root is None:
        report.update(status="unreadable", why=why)
        return report

    props: dict[str, str] = {}
    for child in root:
        tag = _local_tag(child)
        if tag in ("groupId", "artifactId", "version") and child.text and child.text.strip():
            props[f"project.{tag}"] = child.text.strip()
        elif tag == "parent":
            for pc in child:
                ptag = _local_tag(pc)
                if ptag in ("groupId", "artifactId", "version") and pc.text and pc.text.strip():
                    props[f"project.parent.{ptag}"] = pc.text.strip()
        elif tag == "properties":
            for prop_el in child:
                ptag = _local_tag(prop_el)
                if prop_el.text is not None:
                    props[ptag] = prop_el.text.strip()
    if "project.version" not in props and "project.parent.version" in props:
        props["project.version"] = props["project.parent.version"]
    if "project.groupId" not in props and "project.parent.groupId" in props:
        props["project.groupId"] = props["project.parent.groupId"]

    mgmt_versions: dict[tuple[str, str], str] = {}
    for child in root:
        if _local_tag(child) == "dependencyManagement":
            for sub in child:
                if _local_tag(sub) == "dependencies":
                    for dep in sub:
                        if _local_tag(dep) != "dependency":
                            continue
                        g = a = v = ""
                        for dc in dep:
                            dt = _local_tag(dc)
                            if dt == "groupId" and dc.text:
                                g = _resolve_maven_props(dc.text, props)
                            elif dt == "artifactId" and dc.text:
                                a = _resolve_maven_props(dc.text, props)
                            elif dt == "version" and dc.text:
                                v = _resolve_maven_props(dc.text, props)
                        if g and a and v:
                            mgmt_versions[(g, a)] = v

    for child in root:
        if _local_tag(child) != "dependencies":
            continue
        for dep in child:
            if _local_tag(dep) != "dependency":
                continue
            fields: dict[str, str] = {}
            for dc in dep:
                if dc.text is not None:
                    fields[_local_tag(dc)] = dc.text.strip()
            scope = _resolve_maven_props(fields.get("scope", ""), props).lower()
            if scope == "test":
                continue
            group = _resolve_maven_props(fields.get("groupId", ""), props)
            artifact = _resolve_maven_props(fields.get("artifactId", ""), props)
            if not group or not artifact or "${" in group or "${" in artifact or not (
                    _COORDINATE_RE.match(group) and _COORDINATE_RE.match(artifact)):
                report["unreadable"].append({"kind": "dependency", "text": f"{group}:{artifact}", "why": "unresolved coordinates"})
                continue
            raw_ver = fields.get("version", "") or mgmt_versions.get((group, artifact), "")
            resolved_ver = _resolve_maven_props(raw_ver, props)
            if resolved_ver and "${" not in resolved_ver and not _version_from_properties(raw_ver, resolved_ver):
                report["property_values_refused"] = report.get("property_values_refused", 0) + 1
                resolved_ver = ""
            exact = jvm_exact_version(resolved_ver) if "${" not in resolved_ver else ""
            if not exact:
                ver = VERSION_UNKNOWN               # P2-2: a range, LATEST/RELEASE or no version is no version
                decl = raw_ver or "unpinned"
            else:
                ver = exact
                decl = raw_ver or resolved_ver
            report["dependencies"].append({
                "group": group, "artifact": artifact, "version": ver, "declared_spec": decl,
                "scope": "required" if scope in ("", "compile", "runtime") else "optional",
            })
    return report


def _strip_c_style_comments(text: str) -> str:
    pattern = re.compile(r'("""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|/\*[\s\S]*?\*/|//[^\n]*)')
    def repl(m: re.Match[str]) -> str:
        tok = m.group(0)
        if tok.startswith(("//", "/*")):
            return "\n" * tok.count("\n")
        return tok
    return pattern.sub(repl, text)


def _read_gradle_properties(path: Path) -> dict[str, str]:
    props: dict[str, str] = {}
    for cand in (path.parent / "gradle.properties",):
        if not cand.is_file():
            continue
        txt, _ = _read_text(cand)
        if not txt:
            continue
        for line in txt.splitlines():
            s = line.strip()
            if not s or s.startswith(("#", "!")):
                continue
            if "=" in s:
                k, v = s.split("=", 1)
                props[k.strip()] = v.strip()
    return props


def _extract_gradle_vars(cleaned: str, base_props: dict[str, str]) -> dict[str, str]:
    vars_map = dict(base_props)
    # def/val/ext.name = 'value' or "value"
    for m in re.finditer(
        r"""(?:^|[;\n])\s*(?:(?:def|val|var)\s+|ext\.)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:extra\s*\(\s*)?(['"])([^'"\r\n]+)\2""",
        cleaned,
    ):
        vars_map[m.group(1)] = m.group(3)
    # extra["name"] = "value" or ext { name = 'value' }
    for m in re.finditer(r"""extra\s*\[\s*(['"])([A-Za-z_][A-Za-z0-9_]*)\1\s*\]\s*=\s*(['"])([^'"\r\n]+)\3""", cleaned):
        vars_map[m.group(2)] = m.group(4)
    for m in re.finditer(r"""\bext\s*\{([^}]*)\}""", cleaned, re.DOTALL):
        for vm in re.finditer(r"""([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(['"])([^'"\r\n]+)\2""", m.group(1)):
            vars_map[vm.group(1)] = vm.group(3)
    return vars_map


def _resolve_gradle_vars(raw: str, vars_map: dict[str, str]) -> str:
    val = raw.strip()
    for _ in range(4):
        nxt = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_.]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)",
                     lambda m: vars_map.get(m.group(1) or m.group(2), m.group(0)), val)
        if nxt == val:
            break
        val = nxt
    return val


def _extract_gradle_dep_blocks(cleaned: str) -> list[tuple[int, str]]:
    blocks: list[tuple[int, str]] = []
    for m in re.finditer(r"\bdependencies\s*\{", cleaned):
        start = m.end()
        depth = 1
        i = start
        in_str: str | None = None
        while i < len(cleaned) and depth > 0:
            ch = cleaned[i]
            if in_str:
                if ch == "\\" and i + 1 < len(cleaned):
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
            else:
                if ch in ("'", '"'):
                    in_str = ch
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            i += 1
        if depth == 0:
            line_offset = cleaned[:m.start()].count("\n") + 1
            blocks.append((line_offset, cleaned[start:i - 1]))
    return blocks


# P2-3 (review 09.12.2026): Gradle version catalogs. 'implementation libs.foo.bar' names an alias of the catalog
# gradle/libs.versions.toml (read through the safe read helper). Without a readable catalog, or for an alias it does
# not hold, each reference is listed as not readable - never silently dropped.
GRADLE_VERSION_CATALOG = "gradle/libs.versions.toml"
_GRADLE_CATALOG_REF_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(\s*|\s+)(?:(?:platform|enforcedPlatform)\s*\(\s*)?"
    r"libs\.([A-Za-z0-9_.]+?)\s*(?:\)\s*)*(?:\{.*)?$")


def _catalog_key(alias: str) -> str:
    return re.sub(r"[-_.]+", ".", str(alias)).lower()


def _catalog_version(value: Any, versions: dict[str, Any]) -> str:
    """The version text of a catalog entry's 'version' (string, {ref=...}, {strictly/require/prefer=...})."""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, dict):
        if isinstance(value.get("ref"), str):
            return _catalog_version(versions.get(value["ref"].strip()), versions)
        for key in ("strictly", "require", "prefer"):
            if isinstance(value.get(key), str) and value[key].strip():
                return value[key].strip()
    return ""


def read_gradle_version_catalog(repo_root: Path) -> dict[str, Any]:
    """{'status': 'read'|'missing'|'unreadable', 'why', 'libraries': {key: (group, artifact, version)}, 'bundles'}."""
    cat: dict[str, Any] = {"file": GRADLE_VERSION_CATALOG, "status": "missing", "why": "no " + GRADLE_VERSION_CATALOG,
                           "libraries": {}, "bundles": {}}
    path = Path(repo_root) / "gradle" / "libs.versions.toml"
    if not path.exists() and not path.is_symlink():
        return cat
    text, why = _read_text(path)
    if text is None:
        cat.update(status="unreadable", why=why)
        return cat
    try:
        data = load_toml(text)
    except (ValueError, RecursionError) as exc:
        cat.update(status="unreadable", why=f"TOML error: {_short(str(exc), 100)}")
        return cat
    if not isinstance(data, dict):
        cat.update(status="unreadable", why="no TOML table")
        return cat
    versions = data.get("versions") if isinstance(data.get("versions"), dict) else {}
    libraries = data.get("libraries") if isinstance(data.get("libraries"), dict) else {}
    for alias, entry in libraries.items():
        group = artifact = version = ""
        if isinstance(entry, str):
            parts = entry.strip().split(":")
            if len(parts) >= 2:
                group, artifact = parts[0].strip(), parts[1].strip()
                version = parts[2].strip() if len(parts) >= 3 else ""
        elif isinstance(entry, dict):
            if isinstance(entry.get("module"), str) and ":" in entry["module"]:
                group, artifact = (s.strip() for s in entry["module"].split(":", 1))
            else:
                group = str(entry.get("group") or "").strip()
                artifact = str(entry.get("name") or "").strip()
            version = _catalog_version(entry.get("version"), versions)
        if group and artifact:
            cat["libraries"][_catalog_key(alias)] = (group, artifact, version)
    bundles = data.get("bundles") if isinstance(data.get("bundles"), dict) else {}
    for name, members in bundles.items():
        if isinstance(members, list):
            cat["bundles"][_catalog_key(name)] = [_catalog_key(m) for m in members if isinstance(m, str)]
    cat.update(status="read", why="")
    return cat


def read_gradle_file(path: Path, rel: str, repo_root: Path) -> dict[str, Any]:
    """Read build.gradle / build.gradle.kts statically (declarative dependencies blocks)."""
    report: dict[str, Any] = {"file": rel, "kind": path.name, "status": "read", "why": "", "dependencies": [],
                              "unreadable": []}
    text, why = _read_text(path)
    if text is None:
        report.update(status="unreadable", why=why)
        return report
    cleaned = _strip_c_style_comments(text)
    base_props = _read_gradle_properties(path)
    root_props = _read_gradle_properties(repo_root / "build.gradle")
    merged_props = {**root_props, **base_props}
    vars_map = _extract_gradle_vars(cleaned, merged_props)
    catalog: dict[str, Any] | None = None

    str_dep_re = re.compile(
        r"""^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(\s*|\s+)(?:platform\s*\(\s*|enforcedPlatform\s*\(\s*)?(['"])([^'"\r\n]+)\2"""
    )
    map_dep_re = re.compile(
        r"""^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(\s*|\s+)(?=.*\bgroup\s*[:=])(.+)$"""
    )

    for base_line, block in _extract_gradle_dep_blocks(cleaned):
        for rel_ln, raw_line in enumerate(block.splitlines()):
            line = raw_line.strip()
            if not line:
                continue
            line_no = base_line + rel_ln
            m_cat = _GRADLE_CATALOG_REF_RE.match(line)
            if m_cat:
                conf = m_cat.group(1).lower()
                if conf in _GRADLE_IGNORE_CONFS or conf not in _GRADLE_INCLUDE_CONFS:
                    continue
                accessor = "libs." + m_cat.group(2)
                if catalog is None:
                    catalog = read_gradle_version_catalog(repo_root)
                if catalog["status"] != "read":
                    report["unreadable"].append({"kind": m_cat.group(1), "line": line_no, "text": accessor,
                                                 "why": f"not readable: version catalog reference ({catalog['why']})"})
                    continue
                key = _catalog_key(m_cat.group(2))
                if key.startswith("bundles."):
                    members = catalog["bundles"].get(key[len("bundles."):])
                    keys = members if members is not None else []
                    if members is None:
                        report["unreadable"].append({"kind": m_cat.group(1), "line": line_no, "text": accessor,
                                                     "why": "version catalog alias not found (bundle)"})
                else:
                    keys = [key]
                for lib_key in keys:
                    entry = catalog["libraries"].get(lib_key)
                    if entry is None:
                        report["unreadable"].append({"kind": m_cat.group(1), "line": line_no,
                                                     "text": "libs." + lib_key,
                                                     "why": "version catalog alias not found"})
                        continue
                    group, artifact, cat_ver = entry
                    if not (_COORDINATE_RE.match(group) and _COORDINATE_RE.match(artifact)):
                        report["unreadable"].append({"kind": m_cat.group(1), "line": line_no, "text": "(not shown)",
                                                     "why": "coordinates are no plain group/artifact names"})
                        continue
                    exact = jvm_exact_version(cat_ver)
                    report["dependencies"].append({
                        "group": group, "artifact": artifact, "version": exact or VERSION_UNKNOWN,
                        "declared_spec": f"libs.{lib_key} ({GRADLE_VERSION_CATALOG}: {cat_ver or 'unpinned'})",
                        "kind": m_cat.group(1), "line": line_no,
                    })
                continue
            m_str = str_dep_re.match(line)
            if m_str:
                conf = m_str.group(1).lower()
                if conf in _GRADLE_IGNORE_CONFS or conf not in _GRADLE_INCLUDE_CONFS:
                    continue
                raw_parts = m_str.group(3).split(":")
                written_ver = raw_parts[2].strip() if len(raw_parts) >= 3 else ""
                coords = _resolve_gradle_vars(m_str.group(3), vars_map)
                parts = coords.split(":")
                if len(parts) < 2 or not parts[0] or not parts[1]:
                    continue
                group, artifact = parts[0].strip(), parts[1].strip()
                raw_ver = parts[2].strip() if len(parts) >= 3 else ""
            else:
                m_map = map_dep_re.match(line)
                if not m_map:
                    continue
                conf = m_map.group(1).lower()
                if conf in _GRADLE_IGNORE_CONFS or conf not in _GRADLE_INCLUDE_CONFS:
                    continue
                rest = m_map.group(2)
                g_m = re.search(r"""\bgroup\s*[:=]\s*(['"])([^'"]+)\1""", rest)
                a_m = re.search(r"""\bname\s*[:=]\s*(['"])([^'"]+)\1""", rest)
                v_m = re.search(r"""\bversion\s*[:=]\s*(['"])([^'"]+)\1""", rest)
                if not g_m or not a_m:
                    continue
                group = _resolve_gradle_vars(g_m.group(2), vars_map)
                artifact = _resolve_gradle_vars(a_m.group(2), vars_map)
                written_ver = v_m.group(2).strip() if v_m else ""
                raw_ver = _resolve_gradle_vars(v_m.group(2), vars_map) if v_m else ""

            if "$" in group or "$" in artifact:
                report["unreadable"].append({"kind": conf, "line": line_no, "text": f"{group}:{artifact}", "why": "unresolved variable"})
                continue
            if not (_COORDINATE_RE.match(group) and _COORDINATE_RE.match(artifact)):
                report["unreadable"].append({"kind": conf, "line": line_no, "text": "(not shown)",
                                             "why": "coordinates are no plain group/artifact names"})
                continue
            if raw_ver and "$" not in raw_ver and not _version_from_properties(written_ver, raw_ver):
                report["property_values_refused"] = report.get("property_values_refused", 0) + 1
                raw_ver = ""
            exact = jvm_exact_version(raw_ver.split("@", 1)[0]) if "$" not in raw_ver else ""
            if not exact:
                ver = VERSION_UNKNOWN               # P2-2: '1.+', a range, latest.* or no version is no version
                decl = written_ver or "unpinned"
            else:
                ver = exact
                decl = written_ver or raw_ver
            report["dependencies"].append({
                "group": group, "artifact": artifact, "version": ver, "declared_spec": decl,
                "kind": m_str.group(1) if m_str else m_map.group(1), "line": line_no,
            })
    return report


def java_components(reports: list[dict[str, Any]], source_id: str, decl_kind: str) -> list[dict[str, Any]]:
    components: list[dict[str, Any]] = []
    by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    for rep in reports:
        for dep in rep.get("dependencies") or []:
            key = (dep["group"], dep["artifact"], dep["version"])
            line = int(dep.get("line") or 0)
            location = f"{rep['file']}:{line}" if line else rep["file"]
            kind = dep.get("kind") or decl_kind
            if key in by_key:
                _merge_occurrence(by_key[key], kind, location, False, rep["file"], line)
                continue
            p_ver = None if dep["version"] == VERSION_UNKNOWN else dep["version"]
            purl = build_purl("maven", dep["artifact"], p_ver, namespace=dep["group"])
            props = _static_props(source_id, kind, [location], False)
            props.extend([
                {"name": "bsi:component:filename", "value": rep["file"]},
                {"name": "sbom:static-declaration", "value": decl_kind},
                {"name": "sbom:declared-spec", "value": dep.get("declared_spec") or dep["version"]},
            ])
            comp: dict[str, Any] = {
                "type": "library",
                "bom-ref": purl,
                "group": dep["group"],
                "name": dep["artifact"],
                "version": dep["version"],
                "purl": purl,
                "properties": props,
                "evidence": {"occurrences": [{"location": rep["file"], **({"line": line} if line else {})}]},
            }
            if dep.get("scope"):
                comp["scope"] = dep["scope"]
            by_key[key] = comp
            components.append(comp)
    _unique_refs(components)
    return components


def java_report_line(rep: dict[str, Any], tag: str) -> str:
    deps = rep.get("dependencies") or []
    bad = rep.get("unreadable") or []
    if rep.get("status") != "read":
        return _ascii(f"{tag}: {rep['file']}: not readable ({rep.get('why')})")
    whys: dict[str, int] = {}
    for b in bad:
        whys[str(b.get("why") or "")] = whys.get(str(b.get("why") or ""), 0) + 1
    shown = "; ".join(f"{n}x {w}" for w, n in sorted(whys.items())[:_SHOWN_MAX])
    return _ascii(f"{tag}: {rep['file']}: {len(deps)} dependency(ies) read statically"
                  + (f" ({len(bad)} unresolved: {shown})" if bad else "")
                  + "; not resolved (no resolver output): transitive dependencies unknown")


# ------------------------------------------------------------------------------------------------------------ Cargo
# Step 3: Static Cargo.toml reader when Cargo.lock is missing or cargo-cyclonedx is unavailable.

CARGO_DECLARED_STATIC = "CARGO_DECLARED_STATIC"
# P2-2: only an '=' requirement is exact; a bare "1.0" in Cargo means ^1.0 (a range)
_CARGO_LITERAL_VER_RE = re.compile(r"^=\s*([0-9]+(?:\.[0-9]+)*(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$")


def read_cargo_toml(path: Path, rel: str, workspace_deps: dict[str, Any] | None = None) -> dict[str, Any]:
    report: dict[str, Any] = {"file": rel, "kind": "Cargo.toml", "status": "read", "why": "", "dependencies": [],
                              "unreadable": []}
    text, why = _read_text(path)
    if text is None:
        report.update(status="unreadable", why=why)
        return report
    try:
        data = load_toml(text)
    except (ValueError, RecursionError) as exc:
        report.update(status="unreadable", why=f"TOML error: {_short(str(exc), 100)}")
        return report
    if not isinstance(data, dict):
        return report

    ws_deps = dict(workspace_deps or {})
    local_ws = (data.get("workspace") or {}).get("dependencies") if isinstance(data.get("workspace"), dict) else None
    if isinstance(local_ws, dict):
        ws_deps.update(local_ws)

    sections: list[tuple[str, dict[str, Any], str]] = []
    for sec, scope in (("dependencies", "required"), ("build-dependencies", ""), ("dev-dependencies", "excluded")):
        if isinstance(data.get(sec), dict):
            sections.append((sec, data[sec], scope))
    targets = data.get("target")
    if isinstance(targets, dict):
        for tcfg, tval in targets.items():
            if not isinstance(tval, dict):
                continue
            for sec, scope in (("dependencies", "required"), ("build-dependencies", ""), ("dev-dependencies", "excluded")):
                if isinstance(tval.get(sec), dict):
                    sections.append((f"target.{tcfg}.{sec}", tval[sec], scope))

    for sec_name, table, scope in sections:
        for dep_key, spec in table.items():
            crate_name = str(dep_key).strip()
            raw_spec = ""
            source_table: dict[str, Any] = {}
            if isinstance(spec, str):
                raw_spec = spec.strip()
            elif isinstance(spec, dict):
                if isinstance(spec.get("package"), str) and spec["package"].strip():
                    crate_name = spec["package"].strip()
                if spec.get("workspace") is True and crate_name in ws_deps:
                    ws_val = ws_deps[crate_name]
                    if isinstance(ws_val, str):
                        raw_spec = ws_val.strip()
                    elif isinstance(ws_val, dict):
                        raw_spec = str(ws_val.get("version") or "").strip()
                        source_table = ws_val
                else:
                    raw_spec = str(spec.get("version") or "").strip()
                    source_table = spec
            source = ""
            for src_key in ("git", "path"):
                if isinstance(source_table.get(src_key), str) and source_table[src_key].strip():
                    source = f"{src_key}: {_without_userinfo(source_table[src_key].strip())}"
                    for ref_key in ("rev", "tag", "branch"):
                        if isinstance(source_table.get(ref_key), str) and source_table[ref_key].strip():
                            source += f" ({ref_key} {source_table[ref_key].strip()})"
                            break
                    break
            m_lit = _CARGO_LITERAL_VER_RE.match(raw_spec)
            ver = m_lit.group(1) if m_lit else VERSION_UNKNOWN
            decl = raw_spec or source or "unpinned"
            entry = {"name": crate_name, "version": ver, "declared_spec": decl, "kind": sec_name, "scope": scope}
            if source:
                entry["declared_source"] = source
            report["dependencies"].append(entry)
    return report


def cargo_components(reports: list[dict[str, Any]]) -> list[dict[str, Any]]:
    components: list[dict[str, Any]] = []
    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for rep in reports:
        for dep in rep.get("dependencies") or []:
            source = str(dep.get("declared_source") or "")
            key = (dep["name"].casefold(), dep["version"], source)
            if key in by_key:
                _merge_occurrence(by_key[key], dep["kind"], rep["file"], False, rep["file"], 0)
                continue
            p_ver = None if dep["version"] == VERSION_UNKNOWN else dep["version"]
            # P2-2: a path/git crate is no crates.io package: generic purl without version, origin as property
            purl = build_purl("generic", dep["name"]) if source else build_purl("cargo", dep["name"], p_ver)
            props = _static_props(CARGO_STATIC_SOURCE, dep["kind"], [rep["file"]], False)
            props.extend([
                {"name": "bsi:component:filename", "value": rep["file"]},
                {"name": "sbom:declared-spec", "value": dep["declared_spec"]},
            ])
            props.extend(_declared_source_props(source))
            comp: dict[str, Any] = {
                "type": "library",
                "bom-ref": purl,
                "name": dep["name"],
                "version": dep["version"],
                "purl": purl,
                "properties": props,
                "evidence": {"occurrences": [{"location": rep["file"]}]},
            }
            if dep.get("scope"):
                comp["scope"] = dep["scope"]
            by_key[key] = comp
            components.append(comp)
    _unique_refs(components)
    return components


# ------------------------------------------------------------------------------------------------- install commands
# Repo round 4 (12.12.2026), P1-1/P1-3: software that a Dockerfile RUN instruction or a shell script installs
# (apt-get/apk/dnf/yum/zypper, pip, npm/yarn/pnpm, gem, go, cargo, conda, choco/winget/scoop, dpkg/rpm, a download piped
# into a shell, git clone, curl/wget downloads, ADD <url>) is not read into the SBOM. The kit names it - file, line,
# tool and the packages as written - and writes no component: a package name in a command proves neither the version
# nor the repository nor what else was installed with it. Nothing is executed; ${VAR} stays as written unless an ARG
# default of the same Dockerfile names it.
DOCKER_RUN_INSTALLS_NOT_IN_SBOM = "DOCKER_RUN_INSTALLS_NOT_IN_SBOM"
# Review of round 4 (P2-1): a logical line (an instruction with its continuations, a Makefile line, a script line)
# longer than this is not read - named as not readable ("not read: logical line longer than ..."), never skipped
# silently; for the dispatcher it is an open item like any entry it could not read.
LOGICAL_LINE_MAX = 64 * 1024
LOGICAL_LINE_TOO_LONG = f"not read: logical line longer than {LOGICAL_LINE_MAX} characters"
_INSTALL_PACKAGES_SHOWN = 6
_PIPED_INTERPRETERS = frozenset({"sh", "bash", "zsh", "dash", "ash", "ksh", "python", "python3", "perl", "ruby",
                                 "node", "pwsh", "powershell", "iex", "invoke-expression"})
_COMMAND_PREFIXES = frozenset({"sudo", "doas", "env", "exec", "time", "nohup", "command", "nice", "then", "do",
                               "else", "elif", "if", "while", "until", "!", "call"})
_PREFIX_OPTS_WITH_VALUE = frozenset({"-u", "--user", "-g", "--group", "-C", "--chdir"})
_OPTS_WITH_VALUE: dict[str, frozenset[str]] = {
    "apt": frozenset({"-o", "-t", "-c", "--option", "--target-release", "--config-file"}),
    "apk": frozenset({"-X", "--repository", "-t", "--virtual", "-p", "--root", "--repositories-file", "--keys-dir",
                      "--arch", "--cache-dir"}),
    "rpm": frozenset({"-c", "--config", "--installroot", "--releasever", "-x", "--exclude", "--enablerepo",
                      "--disablerepo", "--repo", "--setopt", "-r", "--repo-from-path"}),
    "pip": frozenset({"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url",
                      "--extra-index-url", "-f", "--find-links", "-t", "--target", "--prefix", "--root", "--platform",
                      "--python-version", "--implementation", "--abi", "--trusted-host", "--src", "--cache-dir",
                      "--progress-bar", "--log", "--proxy", "--retries", "--timeout", "--exists-action", "--cert",
                      "--client-cert", "--upgrade-strategy", "--no-binary", "--only-binary", "--global-option",
                      "--install-option", "--config-settings", "-C", "--python"}),
    "npm": frozenset({"--prefix", "--registry", "-w", "--workspace", "--cache", "--userconfig", "--tag", "--omit",
                      "--include", "--location", "--modules-folder", "--cwd", "--dir", "-C"}),
    "gem": frozenset({"-v", "--version", "-i", "--install-dir", "-n", "--bindir", "--source", "-s", "--platform"}),
    "go": frozenset({"-o", "-C", "-p", "-tags", "-ldflags", "-gcflags", "-mod", "-modfile", "-overlay", "-pkgdir",
                     "-toolexec", "-asmflags", "-buildmode", "-compiler"}),
    "cargo": frozenset({"--version", "--vers", "--root", "--git", "--branch", "--tag", "--rev", "--path",
                        "--registry", "--index", "--target", "--features", "-F", "--bin", "--example", "-j", "--jobs",
                        "--profile", "--target-dir", "--config", "-Z"}),
    "conda": frozenset({"-c", "--channel", "-n", "--name", "-p", "--prefix", "--file"}),
    "win": frozenset({"--version", "-v", "--source", "-s", "--params", "--package-parameters", "--install-arguments",
                      "--ia", "--id", "--scope", "--architecture", "-a", "--location", "-l", "--override"}),
    "git": frozenset({"-b", "--branch", "--depth", "-c", "--config", "-o", "--origin", "--reference",
                      "--reference-if-able", "-j", "--jobs", "--separate-git-dir", "--template", "-u", "--upload-pack",
                      "--shallow-since", "--shallow-exclude", "--filter", "--server-option"}),
    "none": frozenset(),
}
_APT = frozenset({"apt-get", "apt", "aptitude"})
_RPM_FAMILY = frozenset({"dnf", "yum", "microdnf", "zypper", "tdnf"})
_WIN_INSTALLERS = frozenset({"choco", "winget", "scoop"})


def _program_name(token: str) -> str:
    base = token.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()
    return base[:-4] if base.endswith(".exe") else base


def _split_commands(text: str) -> list[list[str]]:
    """Pipelines of the shell text (split at unquoted ;, &, &&, ||, newline; unquoted '#' after a blank ends the line),
    each a list of the commands joined by '|'. Quotes and backslash escapes are kept in the command text."""
    pipelines: list[list[str]] = []
    cur: list[str] = []
    buf: list[str] = []
    quote = ""
    i, n = 0, len(text)

    def end_command() -> None:
        cur.append("".join(buf).strip())
        buf.clear()

    def end_pipeline() -> None:
        end_command()
        cmds = [c for c in cur if c]
        if cmds:
            pipelines.append(cmds)
        cur.clear()

    while i < n:
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            buf.append(ch)
        elif ch == "\\" and i + 1 < n:
            buf.append(text[i:i + 2])
            i += 2
            continue
        elif ch == "#" and (not buf or buf[-1][-1:].isspace()):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif ch in ";\n":
            end_pipeline()
        elif ch == "&":
            prev = buf[-1][-1:] if buf else ""
            if text[i + 1:i + 2] == "&":
                end_pipeline()
                i += 2
                continue
            if prev in (">", "<") or text[i + 1:i + 2] == ">":
                buf.append(ch)  # a redirection (2>&1, &>file), no separator
            else:
                end_pipeline()
        elif ch == "|":
            if text[i + 1:i + 2] == "|":
                end_pipeline()
                i += 2
                continue
            end_command()
        else:
            buf.append(ch)
        i += 1
    end_pipeline()
    return pipelines


def _argv(command: str) -> list[str]:
    import shlex  # noqa: PLC0415  (only here)

    try:
        tokens = shlex.split(command, posix=True)
    except ValueError:
        tokens = command.split()
    out: list[str] = []
    for tok in tokens:
        # grouping ( ... ) / { ...; } around a command; ${VAR} and $(cmd) inside a token stay as written. Review of
        # round 4 (P2-1): the bracket balance is counted once per token and the ends are cut by index (linear; before,
        # a count per removed character made a line of ')' quadratic).
        start, end = 0, len(tok)
        while start < end and tok[start] in "({":
            start += 1
        body = tok[start:end]
        open_p, close_p = body.count("("), body.count(")")
        open_b, close_b = body.count("{"), body.count("}")
        while end > start:
            ch = tok[end - 1]
            if ch == ")" and open_p < close_p:
                close_p -= 1
            elif ch == "}" and open_b < close_b:
                close_b -= 1
            else:
                break
            end -= 1
        if end > start:
            out.append(tok[start:end])
    return out


def _strip_command_prefixes(argv: list[str]) -> list[str]:
    i = 0
    while i < len(argv):
        tok = argv[i]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
            i += 1
            continue
        if _program_name(tok) in _COMMAND_PREFIXES:
            i += 1
            while i < len(argv) and argv[i].startswith("-"):
                i += 2 if argv[i] in _PREFIX_OPTS_WITH_VALUE else 1
            continue
        break
    return argv[i:]


def _positionals(rest: list[str], with_value: frozenset[str],
                 captured: tuple[str, ...] = ()) -> tuple[list[str], list[tuple[str, str]]]:
    """(positional tokens, [(option, value)] for the options named in ``captured``)."""
    pos: list[str] = []
    caught: list[tuple[str, str]] = []
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--":
            pos.extend(rest[i + 1:])
            break
        if tok.startswith("-") and len(tok) > 1:
            name, eq, val = tok.partition("=")
            if eq:
                if name in captured:
                    caught.append((name, val))
            elif tok in with_value and i + 1 < len(rest):
                if tok in captured:
                    caught.append((tok, rest[i + 1]))
                i += 2
                continue
            i += 1
            continue
        pos.append(tok)
        i += 1
    return pos, caught


def _install_of(argv: list[str]) -> tuple[str, list[str]] | None:
    """(tool, packages as written) when ``argv`` installs or fetches software, else None."""
    argv = _strip_command_prefixes(argv)
    if not argv:
        return None
    prog, rest = _program_name(argv[0]), argv[1:]
    if re.fullmatch(r"(?:python|py)(?:\d+(?:\.\d+)?)?", prog) and rest[:1] == ["-m"] and len(rest) > 1 and \
            re.fullmatch(r"pip\d*(?:\.\d+)?", rest[1]):
        prog, rest = "pip", rest[2:]
    elif prog == "uv" and rest[:1] == ["pip"]:
        prog, rest = "pip", rest[1:]
    if re.fullmatch(r"pip\d*(?:\.\d+)?|pipx", prog):
        pos, caught = _positionals(rest, _OPTS_WITH_VALUE["pip"], ("-r", "--requirement", "-e", "--editable"))
        if pos[:1] != ["install"]:
            return None
        pkgs = pos[1:] + [f"-r {v}" if o in ("-r", "--requirement") else v for o, v in caught]
        return (f"{prog} install", pkgs) if pkgs else None
    if prog in _APT:
        pos, _ = _positionals(rest, _OPTS_WITH_VALUE["apt"])
        return (f"{prog} install", pos[1:]) if pos[:1] == ["install"] and pos[1:] else None
    if prog == "apk":
        pos, _ = _positionals(rest, _OPTS_WITH_VALUE["apk"])
        return ("apk add", pos[1:]) if pos[:1] == ["add"] and pos[1:] else None
    if prog in _RPM_FAMILY:
        pos, _ = _positionals(rest, _OPTS_WITH_VALUE["rpm"])
        return (f"{prog} install", pos[1:]) if pos[:1] and pos[0] in ("install", "in") and pos[1:] else None
    if prog in ("npm", "pnpm"):
        pos, _ = _positionals(rest, _OPTS_WITH_VALUE["npm"])
        if not pos or pos[0] not in ("install", "i", "add", "in", "isntall") or not pos[1:]:
            return None  # 'npm install' / 'npm ci' without packages installs what the package manifest declares
        is_global = any(t in ("-g", "--global", "--location=global") for t in rest)
        return (f"{prog} {pos[0]}" + (" -g" if is_global else ""), pos[1:])
    if prog == "yarn":
        pos, _ = _positionals(rest, _OPTS_WITH_VALUE["npm"])
        if pos[:2] == ["global", "add"] and pos[2:]:
            return "yarn global add", pos[2:]
        return ("yarn add", pos[1:]) if pos[:1] == ["add"] and pos[1:] else None
    if prog == "gem":
        pos, _ = _positionals(rest, _OPTS_WITH_VALUE["gem"])
        return ("gem install", pos[1:]) if pos[:1] == ["install"] and pos[1:] else None
    if prog == "go":
        pos, _ = _positionals(rest, _OPTS_WITH_VALUE["go"])
        return (f"go {pos[0]}", pos[1:]) if pos[:1] and pos[0] in ("install", "get") and pos[1:] else None
    if prog == "cargo":
        pos, caught = _positionals(rest, _OPTS_WITH_VALUE["cargo"], ("--git",))
        pkgs = pos[1:] + [f"git: {v}" for _o, v in caught]
        return ("cargo install", pkgs) if pos[:1] == ["install"] and pkgs else None
    if prog in ("conda", "mamba", "micromamba"):
        pos, _ = _positionals(rest, _OPTS_WITH_VALUE["conda"])
        return (f"{prog} {pos[0]}", pos[1:]) if pos[:1] and pos[0] in ("install", "create") and pos[1:] else None
    if prog in _WIN_INSTALLERS:
        pos, caught = _positionals(rest, _OPTS_WITH_VALUE["win"], ("--id",))
        pkgs = pos[1:] + [v for _o, v in caught]
        return (f"{prog} install", pkgs) if pos[:1] == ["install"] and pkgs else None
    if prog == "dpkg":
        pos, _ = _positionals(rest, _OPTS_WITH_VALUE["none"])
        return ("dpkg -i", pos) if any(t in ("-i", "--install") for t in rest) and pos else None
    if prog == "rpm":
        pos, _ = _positionals(rest, _OPTS_WITH_VALUE["none"])
        installs = any(re.fullmatch(r"-[A-Za-z]*[iU][A-Za-z]*|--install|--upgrade", t) for t in rest)
        return ("rpm -i", pos) if installs and pos else None
    if prog == "git":
        pos, _ = _positionals(rest, _OPTS_WITH_VALUE["git"])
        return ("git clone", pos[1:2]) if pos[:1] == ["clone"] and pos[1:] else None
    if prog in ("curl", "wget"):
        urls = [t for t in rest if "://" in t]
        return (prog, urls) if urls else None
    return None


def install_commands(command: str) -> list[dict[str, Any]]:
    """[{"tool", "packages"}] for every install/fetch in the shell text ``command`` (never executed)."""
    found: list[dict[str, Any]] = []
    for pipeline in _split_commands(command):
        argvs = [_argv(c) for c in pipeline]
        first = _strip_command_prefixes(argvs[0]) if argvs and argvs[0] else []
        if (len(argvs) > 1 and first and _program_name(first[0]) in ("curl", "wget")
                and any(a and _program_name((_strip_command_prefixes(a) or [""])[0]) in _PIPED_INTERPRETERS
                        for a in argvs[1:])):
            urls = [t for t in first[1:] if "://" in t] or ["(no URL as written)"]
            found.append({"tool": f"{_program_name(first[0])} | sh", "packages": urls})
            continue
        for argv in argvs:
            hit = _install_of(argv)
            if hit is not None:
                found.append({"tool": hit[0], "packages": hit[1]})
    return found


def install_entry_text(entry: dict[str, Any], with_location: str = "") -> str:
    """'<file>:<line> <tool> <pkg>, <pkg>, ... (+N more)' (ASCII)."""
    pkgs = [_short(p, 80) for p in entry.get("packages") or []]
    shown = ", ".join(pkgs[:_INSTALL_PACKAGES_SHOWN]) + (
        f" (+{len(pkgs) - _INSTALL_PACKAGES_SHOWN} more)" if len(pkgs) > _INSTALL_PACKAGES_SHOWN else "")
    where = f"{with_location}:{entry.get('line')} " if with_location else ""
    stage = "(builder stage) " if entry.get("stage") == "builder" else ""
    return _ascii(f"{where}{stage}{entry.get('tool')} {shown}".rstrip())


_HEREDOC_RE = re.compile(r"(?:^|\s)<<(-?)([\"']?)([A-Za-z_][A-Za-z0-9_]*)\2(?=\s|$)")


def _dockerfile_instructions(text: str, heredoc: bool = True) -> list[tuple[int, str, str]]:
    """[(first line, KEYWORD, arguments)] of a Dockerfile: escape directive, line continuations (comment and empty
    lines inside one are skipped, as Docker does) and here-documents of RUN/COPY/ADD (<<EOF ... EOF, kept with their
    newlines). A here-document that never ends is read again without here-documents (no instruction is lost)."""
    lines = text.splitlines()
    escape = "\\"
    for raw in lines:
        m = re.match(r"^\s*#\s*([A-Za-z]+)\s*=\s*(\S+)\s*$", raw)
        if not m:
            break
        if m.group(1).lower() == "escape" and m.group(2) in ("\\", "`"):
            escape = m.group(2)
    out: list[tuple[int, str, str]] = []
    buf = ""
    start = 0
    heredocs: list[tuple[str, bool]] = []
    for no, raw in enumerate(lines, 1):
        if heredocs:
            delim, strip_tabs = heredocs[0]
            buf += "\n" + raw
            if (raw.lstrip("\t") if strip_tabs else raw).strip() == delim:
                heredocs.pop(0)
                if not heredocs:
                    out.append((start, buf))
                    buf = ""
            continue
        stripped = raw.strip()
        if not buf:
            if not stripped or stripped.startswith("#"):
                continue
            start = no
        elif not stripped or stripped.startswith("#"):
            continue
        body = raw.rstrip()
        if body.endswith(escape):
            buf += body[:-1] + " "
            continue
        buf += raw
        if heredoc and buf.lstrip()[:4].upper() in ("RUN ", "COPY", "ADD "):
            heredocs = [(m.group(3), m.group(1) == "-") for m in _HEREDOC_RE.finditer(buf)]
        if not heredocs:
            out.append((start, buf))
            buf = ""
    if heredocs:
        return _dockerfile_instructions(text, heredoc=False)
    if buf:
        out.append((start, buf))
    result: list[tuple[int, str, str]] = []
    for no, instr in out:
        parts = instr.strip().split(None, 1)
        result.append((no, parts[0].upper(), parts[1] if len(parts) > 1 else ""))
    return result


def _run_command_text(args: str) -> str:
    """The shell text of a RUN instruction: flags (--mount, --network, ...) dropped, exec form joined."""
    rest = args.strip()
    while rest.startswith("--"):
        parts = rest.split(None, 1)
        rest = parts[1] if len(parts) > 1 else ""
    if rest.startswith("["):
        try:
            argv = json.loads(rest)
        except ValueError:
            return rest
        if isinstance(argv, list) and all(isinstance(a, str) for a in argv):
            if len(argv) >= 3 and _program_name(argv[0]) in _PIPED_INTERPRETERS and argv[1] in ("-c", "/c", "/C"):
                return argv[2]
            import shlex  # noqa: PLC0415

            return " ".join(shlex.quote(a) for a in argv)
    return rest


def docker_run_installs_line(rep: dict[str, Any]) -> str | None:
    """The DOCKER_RUN_INSTALLS_NOT_IN_SBOM line of one Dockerfile report, None without an install and without a RUN/ADD
    instruction it could not read (delta review of round 4, P2-C: such an instruction may install software)."""
    entries = list(rep.get("run_installs") or [])
    not_read = [u for u in rep.get("unreadable") or [] if isinstance(u, dict) and u.get("kind") in ("RUN", "ADD")]
    if not entries and not not_read:
        return None
    not_read_text = (f"; {len(not_read)} RUN/ADD instruction(s) not read: "
                     + "; ".join(f"line {u.get('line')} ({u.get('why')})" for u in not_read[:_SHOWN_MAX])
                     + (f"; +{len(not_read) - _SHOWN_MAX} more" if len(not_read) > _SHOWN_MAX else "")
                     if not_read else "")
    total = int(rep.get("run_instructions") or 0)
    with_install = len({e["line"] for e in entries if e.get("instruction") == "RUN"})
    adds = sum(1 for e in entries if e.get("instruction") == "ADD")
    shown = "; ".join(install_entry_text(e, rep["file"]) for e in entries[:_SHOWN_MAX])
    if len(entries) > _SHOWN_MAX:
        shown += f"; +{len(entries) - _SHOWN_MAX} more"
    add_text = f" and {adds} ADD instruction(s) download from a URL" if adds else ""
    return _ascii(
        f"{DOCKER_RUN_INSTALLS_NOT_IN_SBOM}: {rep['file']}: {with_install} of {total} RUN instruction(s) install or "
        f"fetch software{add_text} ({len(entries)} command(s)): {shown or 'none read'} - read as written, not resolved "
        "and not in the SBOM (no component is made of a command); declare what the image ships in the manifest "
        f"(declared_components){not_read_text}")


# --------------------------------------------------------------------------------------------------------- Dockerfile
# Step 3: Static Dockerfile FROM base image reader.

DOCKER_DECLARED_STATIC = "DOCKER_DECLARED_STATIC"
DOCKER_STAGE_PROPERTY = "sbomkit:docker:stage"


def _substitute_args(text: str, args_map: dict[str, str]) -> str:
    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)",
                  lambda m: args_map.get(m.group(1) or m.group(2), m.group(0)), text)


def read_dockerfile(path: Path, rel: str) -> dict[str, Any]:
    report: dict[str, Any] = {"file": rel, "kind": "Dockerfile", "status": "read", "why": "", "images": [],
                              "unreadable": [], "run_instructions": 0, "run_installs": []}
    text, why = _read_text(path)
    if text is None:
        report.update(status="unreadable", why=why)
        return report
    args_map: dict[str, str] = {}
    global_args: dict[str, str] = {}   # ARG defaults before the first FROM
    stage_args: dict[str, str] = {}    # what a RUN of the current stage sees (Docker: a global ARG only if re-declared)
    in_stage = False
    stages: set[str] = set()
    stage_list: list[dict[str, Any]] = []
    stage_index: dict[str, int] = {}
    for line_no, keyword, args in _dockerfile_instructions(text):
        if len(args) > LOGICAL_LINE_MAX:
            report["run_instructions"] += keyword == "RUN"
            report["unreadable"].append({"kind": keyword, "line": line_no, "text": _short(f"{keyword} {args}", 80),
                                         "why": LOGICAL_LINE_TOO_LONG})
            continue
        if keyword in ("RUN", "ADD"):
            if keyword == "RUN":
                report["run_instructions"] += 1
                hits = install_commands(_substitute_args(_run_command_text(args), stage_args))
            else:
                srcs = [t for t in _argv(args) if not t.startswith("--")][:-1]
                urls = [_substitute_args(t, stage_args) for t in srcs if "://" in t]
                hits = [{"tool": "ADD", "packages": urls}] if urls else []
            for hit in hits:
                report["run_installs"].append({"line": line_no, "instruction": keyword, **hit,
                                               "_stage": len(stage_list) - 1})
            continue
        line = f"{keyword} {args}".strip()
        m_arg = re.match(r"^ARG\s+([A-Za-z_][A-Za-z0-9_]*)(?:=(.*))?$", line, re.IGNORECASE)
        if m_arg:
            name, value = m_arg.group(1), m_arg.group(2)
            if value is not None:
                args_map[name] = value.strip().strip("\"'")
                (stage_args if in_stage else global_args)[name] = args_map[name]
            elif in_stage and name in global_args:
                stage_args[name] = global_args[name]
            continue
        if keyword == "FROM":
            in_stage = True
            stage_args = {}
        m_from = re.match(r"^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", line, re.IGNORECASE)
        if not m_from:
            continue
        ref = m_from.group(1)
        stage_alias = m_from.group(2)
        ref = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)",
                     lambda m: args_map.get(m.group(1) or m.group(2), m.group(0)), ref)
        # P2-4 (repo round 4): the stages; a FROM naming an earlier stage builds on it (its parent)
        stage_list.append({"parent": stage_index.get(ref.lower()), "images": []})
        if stage_alias:
            stage_index[stage_alias.lower()] = len(stage_list) - 1
        if stage_alias:
            stages.add(stage_alias.lower())
        if ref.lower() == "scratch" or ref.lower() in stages:
            continue
        name_part = ref.split("@", 1)[0]
        name_part = name_part[:name_part.rfind(":")] if name_part.rfind(":") > name_part.rfind("/") else name_part
        if "$" in name_part:
            # P2-2: an image named by a build argument without default is not known statically: no component
            report["unreadable"].append({"kind": "FROM", "line": line_no, "text": _short(ref, 80),
                                         "why": "unresolved build argument"})
            continue
        digest = ""
        if "@" in ref:
            name_tag, digest = ref.split("@", 1)
        else:
            name_tag = ref
        last_slash = name_tag.rfind("/")
        last_colon = name_tag.rfind(":")
        if last_colon > last_slash:
            image_name = name_tag[:last_colon]
            tag = name_tag[last_colon + 1:]
        else:
            image_name = name_tag
            tag = "latest"
        ver = digest or tag or "latest"
        # P2-2: 'latest' (or no tag) and an unresolved tag name no version; a digest or a fixed tag does
        if "$" in ver or not any(ch.isalnum() for ch in ver) or ver.lower() == "latest":
            ver = VERSION_UNKNOWN
        report["images"].append({
            "image": image_name, "version": ver, "declared_spec": ref, "line": line_no,
        })
        stage_list[-1]["images"].append(report["images"][-1])
    # P2-4: only the last stage and the stages it builds on (FROM <stage>) make the image; every other stage is a
    # builder stage (its base image is not shipped; what COPY --from takes out of it is not read). A single FROM is the
    # runtime image. Which stage 'docker build --target' picks is not known statically: the last one is assumed.
    runtime: set[int] = set()
    cur = len(stage_list) - 1 if stage_list else None
    while cur is not None and cur not in runtime:
        runtime.add(cur)
        cur = stage_list[cur]["parent"]
    for idx, stage in enumerate(stage_list):
        for img in stage["images"]:
            img["stage"] = "runtime" if idx in runtime else "builder"
    # review of round 4 (P3-6): every install carries the stage it runs in (builder stages are not the image)
    for entry in report["run_installs"]:
        entry["stage"] = "runtime" if entry.pop("_stage") in runtime or not stage_list else "builder"
    report["stages"] = len(stage_list)
    return report


def docker_components(reports: list[dict[str, Any]]) -> list[dict[str, Any]]:
    components: list[dict[str, Any]] = []
    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for rep in reports:
        for img in rep.get("images") or []:
            key = (img["image"].casefold(), img["version"])
            location = f"{rep['file']}:{img['line']}"
            builder = img.get("stage") == "builder"
            if key in by_key:
                _merge_occurrence(by_key[key], "FROM", location, False, rep["file"], int(img["line"]))
                if not builder and by_key[key].get("scope") == "excluded":
                    # the same image is also a runtime base: required wins, the builder mark goes
                    by_key[key].pop("scope", None)
                    by_key[key]["properties"] = [pr for pr in by_key[key]["properties"]
                                                 if pr.get("name") != DOCKER_STAGE_PROPERTY]
                continue
            image_name = img["image"]
            short_name = image_name.rsplit("/", 1)[-1]
            quals = {"repository_url": image_name} if "/" in image_name else None
            p_ver = None if img["version"] == VERSION_UNKNOWN else img["version"]
            purl = build_purl("oci", short_name, p_ver, qualifiers=quals)
            props = _static_props(DOCKER_STATIC_SOURCE, "FROM", [location], False)
            props.extend([
                {"name": "bsi:component:filename", "value": rep["file"]},
                {"name": "sbom:declared-spec", "value": img["declared_spec"]},
            ])
            if builder:
                props.append({"name": DOCKER_STAGE_PROPERTY, "value": "builder"})
            comp: dict[str, Any] = {
                "type": "container",
                "bom-ref": purl,
                "name": image_name,
                "version": img["version"],
                "purl": purl,
                "properties": props,
                "evidence": {"occurrences": [{"location": rep["file"], "line": int(img["line"])}]},
                **({"scope": "excluded"} if builder else {}),  # a runtime base keeps no scope (required), as before
            }
            by_key[key] = comp
            components.append(comp)
    _unique_refs(components)
    return components


# ----------------------------------------------------------------------------------------------------------- Makefile
# Step 3: Static Makefile pkg-config / -l<lib> reader.

MAKE_DECLARED_STATIC = "MAKE_DECLARED_STATIC"
_SYS_LIBS = frozenset({
    "c", "m", "pthread", "dl", "rt", "stdc++", "gcc", "gcc_s", "util", "resolv", "nsl", "crypt",
    "ws2_32", "kernel32", "user32", "advapi32", "shell32", "ole32", "ssp", "mingw32",
})
# Repo round 4 (P3-4): '-luuid' is the Windows SDK's uuid.lib only next to Windows libraries; elsewhere it is libuuid
# (util-linux), a library of its own that belongs in the SBOM.
_WINDOWS_SYS_LIBS = frozenset({"ws2_32", "kernel32", "user32", "advapi32", "shell32", "ole32", "mingw32", "gdi32",
                               "comdlg32", "oleaut32", "winmm", "iphlpapi", "crypt32", "bcrypt", "secur32"})


# P2-2: '-l<lib>' counts only on a link line: an assignment to a link variable (LDLIBS, LIBS, LDFLAGS, *_LDADD, ...)
# or a command that runs the compiler/linker. 'ls -la' in a clean recipe is no library 'a'.
_MAKE_LINK_VAR_RE = re.compile(
    r"^(?:export\s+|override\s+)?[A-Za-z0-9_.]*(?:LIBS|LIBADD|LDADD|LDFLAGS|LDLIBS)\s*(?:[:+?!]|::)?=")
_MAKE_LINK_CMD_RE = re.compile(
    r"\$[({](?:CC|CXX|LD|LINK(?:\.[a-z]+)?)[)}]"
    r"|(?:^|[\s;&|@(`])(?:[A-Za-z0-9_.+-]*-)?(?:gcc|g\+\+|cc|c\+\+|clang|clang\+\+|ld|ld\.[a-z]+)(?=\s|$)")


def _make_link_line(line: str) -> bool:
    return bool(_MAKE_LINK_VAR_RE.match(line) or _MAKE_LINK_CMD_RE.search(line))


# Repo round 4 (12.12.2026), P1-2: a Makefile that takes its link line from another file ('include ../config.mk')
# was "nothing to declare". include / -include / sinclude are followed now: relative to the folder of the Makefile
# given to the reader (make's working directory), inside the repository only (read_declaration_bytes), each file once
# (a cycle ends there), at most MAKE_INCLUDE_DEPTH_MAX levels deep. A make variable in the name is replaced only by a
# plain value assigned before it in the files read; what cannot be followed (unresolved name, missing file, outside the
# repository, too deep) is listed in "unreadable" (kind "include") - then the dispatcher does not say "nothing to
# declare". An optional include (-include/sinclude) of generated dependency files ('$(OBJS:.o=.d)', '*.d') is no
# declaration and only counted ("includes" with status "dependency files").
MAKE_INCLUDE_DEPTH_MAX = 8
_MAKE_INCLUDE_RE = re.compile(r"^(-include|sinclude|include)\s+(.+)$")
_MAKE_ASSIGN_RE = re.compile(r"^(?:export\s+|override\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*(::?=|:::=|\?=|\+=|=)\s*(.*)$")
_MAKE_VAR_RE = re.compile(r"\$[({]([A-Za-z_][A-Za-z0-9_.-]*)[)}]")
_DEP_FILE_ENDS = (".d", ".dep", ".d)", ".d}", ".dep)", ".dep}")


def _dep_files(token: str) -> bool:
    """Generated dependency files: the name (or a substitution reference such as $(OBJS:.o=.d)) ends with .d/.dep.
    Review of round 4 (P2-1): no regular expression - the former second branch ':[^=]*=...' was quadratic on ':=:=...'
    and only repeated what the first one (the end of the name) already decided."""
    return token.endswith(_DEP_FILE_ENDS)


def _make_logical_lines(text: str) -> list[tuple[int, str]]:
    """(first line, text) with backslash continuations joined; the line number is that of the first physical line."""
    out: list[tuple[int, str]] = []
    parts: list[str] = []
    start = 0
    for no, raw in enumerate(text.splitlines(), 1):
        if not parts:
            start = no
        if raw.endswith("\\"):
            parts.append(raw[:-1] + " ")
            continue
        parts.append(raw)
        out.append((start, "".join(parts)))
        parts = []
    if parts:
        out.append((start, "".join(parts)))
    return out


def _make_expand(value: str, variables: dict[str, str]) -> str:
    return _MAKE_VAR_RE.sub(lambda m: variables.get(m.group(1), m.group(0)), value)


def read_makefile(path: Path, rel: str) -> dict[str, Any]:
    report: dict[str, Any] = {"file": rel, "kind": path.name, "status": "read", "why": "", "libraries": [],
                              "unreadable": [], "includes": []}
    text, why = _read_text(path)
    if text is None:
        report.update(status="unreadable", why=why)
        return report
    base_dir = path.parent
    try:
        visited: set[Path] = {path.resolve()}
    except (OSError, RuntimeError):
        visited = set()
    report["library_dirs"] = []
    report["library_dirs_unresolved"] = []
    report["library_targets"] = {}
    _read_make_text(text, rel, base_dir, report, set(), {}, visited, 0)
    if report.get("windows_libraries"):
        report["libraries"] = [lib for lib in report["libraries"] if lib["name"].lower() != "uuid"]
    _mark_first_party_libraries(report)
    return report


# Review of round 4 (P2-2), corrected by the delta review (P1): '-l<name>' is first-party (no component, named
# "first-party library, built in this repository: K of N -l entries") only when a make target lib<name>.* builds it -
# in a Makefile read for this one (the file itself and its includes) or in a Makefile of an '-L<dir>' inside the
# repository - AND nothing says the code is somebody else's: no folder part third_party / vendor / external / deps /
# contrib / extern (and their usual spellings, any letter case) in the folder of that Makefile, in a folder its rule
# enters ('-C <dir>', 'cd <dir>') or in a path of the rule's prerequisites and recipe, and no license file of its own
# (LICENSE*, COPYING*) in those folders or a folder above them up to the repository root (the root's own license does
# not count). A library file in the -L folder is NO evidence (a checked-in libssl.a, an old libcurl.so.4 is no proof of
# a build here). When a target builds it but one of these says "third party", the library stays a component with the
# property sbomkit:make:built_in_repository and a WARNING (MAKE_LIBRARY_ORIGIN_UNDECIDED): the manifest decides. In
# doubt the component stays - a missing third-party library is worse than an own library listed as a component.
# When an -L directory cannot be resolved (a make variable without a plain value) and nothing proves the library
# first-party, it stays a component and is named in the same WARNING: it may be one built here.
MAKE_LIBRARY_ORIGIN_UNDECIDED = "MAKE_LIBRARY_ORIGIN_UNDECIDED"
MAKE_BUILT_IN_REPOSITORY_PROPERTY = "sbomkit:make:built_in_repository"
_MAKE_LDIR_RE = re.compile(r"(?:^|\s)-L\s*(\S+)")
_LIB_TARGET_RE = re.compile(r"^lib(.+?)\.(?:a|so|dylib)(?:\.[0-9][0-9.]*)?$")
_MAKEFILE_NAMES_IN_DIR = ("Makefile", "makefile", "GNUmakefile")
_THIRD_PARTY_DIR_PARTS = frozenset({"third_party", "third-party", "thirdparty", "3rdparty", "3rd_party", "3rd-party",
                                    "vendor", "vendors", "vendored", "external", "externals", "deps", "contrib",
                                    "extern"})
_OWN_LICENSE_RE = re.compile(r"^(?:licen[cs]e|copying)", re.IGNORECASE)
_MAKE_ENTER_DIR_RE = re.compile(r"(?:(?<![A-Za-z0-9_-])-C\s*|(?<![A-Za-z0-9_])cd\s+)([^\s;&|()'\"]+)")


def _make_lib_targets(line: str) -> list[str]:
    """Library names of the targets of a rule line ('libfoo.a libfoo.so: ...' -> ['foo']); none for ':='."""
    cut = line.find(":")
    if cut <= 0 or line[cut + 1:cut + 2] == "=" or "=" in line[:cut]:
        return []
    names: list[str] = []
    for target in line[:cut].split():
        m = _LIB_TARGET_RE.match(target)
        if m:
            names.append(m.group(1))
    return names


def _make_lib_rules(text: str) -> dict[str, tuple[int, str]]:
    """{name: (line, rule line + its recipe lines)} for every target lib<name>.* of a Makefile text (first rule)."""
    rules: dict[str, tuple[int, str]] = {}
    current: list[str] = []
    for line_no, raw in _make_logical_lines(text):
        if len(raw) > LOGICAL_LINE_MAX:
            current = []
            continue
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if raw.startswith("\t"):
            for name in current:
                rules[name] = (rules[name][0], rules[name][1] + "\n" + line)
            continue
        current = []
        for name in _make_lib_targets(line):
            if name not in rules:
                rules[name] = (line_no, line)
                current.append(name)
    return rules


def _own_license_file(rel_dir: str) -> str:
    """The first license file (LICENSE*, COPYING*) in rel_dir or a folder above it, the repository root excluded."""
    root = Path(_CONTAINMENT_ROOT[0])
    current = PurePosixPath(rel_dir)
    while str(current) not in ("", "."):
        folder = root / current
        if folder.is_dir() and not _is_link_like(folder):
            try:
                entries = sorted(os.listdir(folder))
            except OSError:
                entries = []
            for entry in entries:
                if _OWN_LICENSE_RE.match(entry) and (folder / entry).is_file():
                    return f"{current.as_posix()}/{entry}"
        current = current.parent
    return ""


_GITMODULES_PATH_RE = re.compile(r"^\s*path\s*=\s*(.+?)\s*$")


def _git_submodule_paths() -> tuple[list[str], str]:
    """Final review of round 4 (A1b): the submodule paths of the repository root's .gitmodules (read only, no git
    call) and '' - or ([], why) when the file exists but cannot be read or a [submodule] section has no path: then
    the submodules are unknown and no make target counts as first-party (in doubt the component stays)."""
    path = Path(_CONTAINMENT_ROOT[0]) / ".gitmodules"
    if not path.exists() and not _is_link_like(path):
        return [], ""
    text, why = _read_text(path)
    if text is None:
        return [], f".gitmodules not readable ({why}): submodule paths unknown"
    paths: list[str] = []
    sections = 0
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("[submodule"):
            sections += 1
        m = _GITMODULES_PATH_RE.match(line)
        if m:
            paths.append(m.group(1).strip().strip('"').replace(chr(92), "/").strip("/"))
    if sections != len(paths) or (sections == 0 and text.strip()):
        return [], f".gitmodules without a path for every [submodule] section ({len(paths)} of {sections}): " \
                   "submodule paths unknown"
    return paths, ""


def _repo_dir_of(folder: PurePosixPath, token: str) -> str | None:
    """The repository folder a path token of a rule names ('../libs/zlib/adler32.o' -> 'libs/zlib'), relative to the
    folder of its Makefile; None for a token with a make variable or one outside the repository."""
    value = re.sub(r"^-[A-Za-z]{1,2}(?=[./])", "", token)          # -I../inc, -L./lib
    if "$" in value or not value or os.path.isabs(value) or re.match(r"^[A-Za-z]:", value):
        return None
    joined = os.path.normpath(os.path.join(folder.as_posix(), value.replace(chr(92), "/"))).replace(os.sep, "/")
    if joined == ".." or joined.startswith("../"):
        return None
    root = Path(_CONTAINMENT_ROOT[0])
    target = root / joined
    rel = joined if target.is_dir() else posixpath.dirname(joined)
    return rel or "."


def _third_party_reason(rule_file_rel: str, rule_text: str) -> str:
    """'' when the make target of rule_file_rel may build code of this repository, else why it may not."""
    if not _CONTAINMENT_ROOT:
        return "repository root not known (license files not checked)"
    folder = PurePosixPath(rule_file_rel).parent
    dirs = [folder.as_posix()]
    for m in _MAKE_ENTER_DIR_RE.finditer(rule_text):
        entered = os.path.normpath(os.path.join(folder.as_posix(), m.group(1))).replace(os.sep, "/")
        if entered == ".." or entered.startswith("../") or os.path.isabs(m.group(1)):
            return f"its rule enters a folder outside the repository ({m.group(1)})"
        dirs.append(entered)
    path_tokens = [tok for tok in re.findall(r"[^\s:;=&|()'\"]+", rule_text) if "/" in tok or chr(92) in tok]
    paths = dirs + path_tokens
    for path in paths:
        for part in re.split(r"[/\\]", path):
            if part.lower() in _THIRD_PARTY_DIR_PARTS:
                return f"folder part '{part}' in {path}"
    # final review of round 4 (A1a): the folders of the prerequisite and recipe paths inside the repository as well
    # (a central build/Makefile building '../libs/zlib/adler32.o' builds what libs/zlib/LICENSE covers)
    for tok in path_tokens:
        rel = _repo_dir_of(folder, tok)
        if rel is not None and rel not in dirs:
            dirs.append(rel)
    # final review of round 4 (A1b): a folder under a git submodule is somebody else's repository
    submodules, unknown = _git_submodule_paths()
    if unknown:
        return unknown
    for d in dirs:
        for sub in submodules:
            if sub and (d == sub or d.startswith(sub + "/")):
                return f"under the git submodule '{sub}' (.gitmodules)"
    for d in dirs:
        lic = _own_license_file(d)
        if lic:
            return f"license file of its own: {lic}"
    return ""


def _known_third_party_library(name: str) -> str | None:
    """Final review of round 4 (A1c): the library of detect_vendored_headers' table a '-l<name>' links (one source:
    its link_names); such a library is never first-party."""
    try:
        import detect_vendored_headers  # noqa: PLC0415  (only when a target builds it: no import cost otherwise)
    except ImportError:
        return "unknown (the table is not importable)"   # in doubt: not first-party
    return detect_vendored_headers.known_library_for_link_name(name)


def _dir_lib_evidence(directory: Path, rel_dir: str, name: str) -> tuple[str, str, str] | None:
    """(evidence, Makefile, rule text) when a Makefile in ``directory`` (inside the repository) has a target
    lib<name>.*; None otherwise. A library FILE there is no evidence (delta review of round 4, P1)."""
    if _is_link_like(directory) or not directory.is_dir():
        return None
    try:
        entries = sorted(os.listdir(directory))
    except OSError:
        return None
    candidates = [e for e in entries if e in _MAKEFILE_NAMES_IN_DIR or e.endswith(".mk")][:20]
    for entry in candidates:
        text, _why = _read_text(directory / entry)
        rules = _make_lib_rules(text or "")
        if name in rules:
            rule_file = entry if rel_dir == "." else f"{rel_dir}/{entry}"
            return f"make target lib{name}.* in {rule_file}:{rules[name][0]}", rule_file, rules[name][1]
    return None


def _mark_first_party_libraries(report: dict[str, Any]) -> None:
    rules = report.pop("_library_target_rules", None) or {}
    for lib in report.get("libraries") or []:
        if lib.get("kind") != "linker-flag":
            continue
        name = lib["name"]
        found: tuple[str, str, str] | None = None
        if name in rules:
            rule_file, line_no, text = rules[name]
            found = (f"make target lib{name}.* in {rule_file}:{line_no}", rule_file, text)
        for directory, rel_dir in report.get("_library_dir_paths") or []:
            if found:
                break
            found = _dir_lib_evidence(directory, rel_dir, name)
        if found:
            evidence, rule_file, text = found
            why = _third_party_reason(rule_file, text)
            known = None if why else _known_third_party_library(name)
            if known:  # final review of round 4 (A1c): never first-party, whatever the folder says
                why = f"known third-party library {known} (detect_vendored_headers.py table)"
            if why:
                lib["built_in_repository"] = f"{evidence}; may be third-party code: {why}"
            else:
                lib["first_party"] = evidence
        elif report.get("library_dirs_unresolved"):
            lib["origin_undecided"] = True
    report.pop("_library_dir_paths", None)


def make_origin_warning(r: dict[str, Any]) -> str | None:
    """The MAKE_LIBRARY_ORIGIN_UNDECIDED warning of one Makefile report for an unresolved -L directory, None
    without such a library."""
    undecided = [lib["name"] for lib in r.get("libraries") or [] if lib.get("origin_undecided")]
    if not undecided:
        return None
    total = sum(1 for lib in r.get("libraries") or [] if lib.get("kind") == "linker-flag")
    dirs = ", ".join(r.get("library_dirs_unresolved") or [])
    return _ascii(f"WARNING: {MAKE_LIBRARY_ORIGIN_UNDECIDED}: {r['file']}: {len(undecided)} of {total} -l entries "
                  f"kept as components although an -L directory could not be resolved ({dirs}): "
                  + ", ".join(undecided[:_SHOWN_MAX]) + (" ..." if len(undecided) > _SHOWN_MAX else "")
                  + " - one of them may be a library built in this repository")


def make_built_here_warning(r: dict[str, Any]) -> str | None:
    """Delta review of round 4, P1: the MAKE_LIBRARY_ORIGIN_UNDECIDED warning for libraries a make target of this
    repository builds from what may be third-party code - they stay components; None without such a library."""
    built = [lib for lib in r.get("libraries") or [] if lib.get("built_in_repository")]
    if not built:
        return None
    total = sum(1 for lib in r.get("libraries") or [] if lib.get("kind") == "linker-flag")
    shown = "; ".join(f"{lib['name']}: {lib['built_in_repository']}" for lib in built[:_SHOWN_MAX])
    return _ascii(f"WARNING: {MAKE_LIBRARY_ORIGIN_UNDECIDED}: {r['file']}: {len(built)} of {total} -l entries kept "
                  f"as components although a make target in this repository builds them ({shown}"
                  + ("; ..." if len(built) > _SHOWN_MAX else "")
                  + f") - third-party code built here stays a component (property {MAKE_BUILT_IN_REPOSITORY_PROPERTY});"
                  " if it is code of your own, exclude it in the manifest (excluded_dependencies)")


def _read_make_text(text: str, file_rel: str, base_dir: Path, report: dict[str, Any], seen: set[str],
                    variables: dict[str, str], visited: set[Path], depth: int) -> None:
    # delta review of round 4, P1: the lib<name>.* targets of this file with their recipes (first rule wins)
    for lib_name, (rule_line, rule_text) in _make_lib_rules(text).items():
        report.setdefault("library_targets", {}).setdefault(lib_name, f"{file_rel}:{rule_line}")
        report.setdefault("_library_target_rules", {}).setdefault(lib_name, (file_rel, rule_line, rule_text))
    for line_no, raw in _make_logical_lines(text):
        if len(raw) > LOGICAL_LINE_MAX:
            report["unreadable"].append({"kind": "line", "line": line_no, "text": _short(raw, 80),
                                         "why": LOGICAL_LINE_TOO_LONG if file_rel == report["file"]
                                         else f"{LOGICAL_LINE_TOO_LONG}; in {file_rel}"})
            continue
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m_inc = _MAKE_INCLUDE_RE.match(line)
        if m_inc:
            _follow_make_includes(m_inc.group(1), m_inc.group(2), line_no, file_rel, base_dir, report, seen,
                                  variables, visited, depth)
            continue
        m_set = _MAKE_ASSIGN_RE.match(line)
        if m_set and not raw.startswith("\t"):
            name, op, value = m_set.group(1), m_set.group(2), _make_expand(m_set.group(3).strip(), variables)
            variables["%raw%:" + name] = m_set.group(3).strip()
            if "$" in value:
                variables.pop(name, None)
            elif op == "?=":
                variables.setdefault(name, value)
            elif op == "+=":
                if name in variables:
                    variables[name] = (variables[name] + " " + value).strip()
            else:
                variables[name] = value
        for m in re.finditer(r"\bpkg-config\b([^;)\n`]+)", line):
            for tok in m.group(1).split():
                if tok.startswith("-") or tok.startswith("$"):
                    continue
                if tok not in seen:
                    seen.add(tok)
                    report["libraries"].append({"name": tok, "spec": "pkg-config", "kind": "pkg-config",
                                                "line": line_no, "file": file_rel})
        if not _make_link_line(line):
            continue
        for m in _MAKE_LDIR_RE.finditer(line):
            _note_library_dir(m.group(1), base_dir, variables, report)
        for m in re.finditer(r"(?:^|\s)-l([A-Za-z0-9_+.-]+)", line):
            lib = m.group(1).strip()
            if lib.lower() in _WINDOWS_SYS_LIBS:
                report["windows_libraries"] = True
            if lib.lower() in _SYS_LIBS or lib.startswith("$"):
                continue
            if lib not in seen:
                seen.add(lib)
                report["libraries"].append({"name": lib, "spec": f"-l{lib}", "kind": "linker-flag", "line": line_no,
                                            "file": file_rel})


def _note_library_dir(token: str, base_dir: Path, variables: dict[str, str], report: dict[str, Any]) -> None:
    """An -L directory of a link line: inside the repository (kept for the first-party rule), outside (ignored) or
    unresolved (a make variable without a plain value)."""
    value = _make_expand(token, variables).strip("'\"")
    if "$" in value:
        if token not in report.setdefault("library_dirs_unresolved", []):
            report["library_dirs_unresolved"].append(token)
        return
    if not value or not _CONTAINMENT_ROOT:
        return
    try:
        resolved = (base_dir / value).resolve()
        rel_dir = resolved.relative_to(_CONTAINMENT_ROOT[0]).as_posix() or "."
    except (OSError, RuntimeError, ValueError):
        return  # outside the repository: a library from there is no first-party evidence
    if rel_dir not in report.setdefault("library_dirs", []):
        report["library_dirs"].append(rel_dir)
        report.setdefault("_library_dir_paths", []).append((resolved, rel_dir))


def _make_words(text: str) -> list[str]:
    """Review of round 4, P3(5): the names of an include line split at blanks OUTSIDE '$(...)' / '${...}' - a make
    function call ('$(wildcard mk/*.mk config/*.mk)') is one word, never torn into pieces. Linear in the text."""
    words: list[str] = []
    buf: list[str] = []
    depth = 0
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "$" and i + 1 < n and text[i + 1] in "({":
            depth += 1
            buf.append(text[i:i + 2])
            i += 2
            continue
        if depth and ch in "({":
            depth += 1
        elif depth and ch in ")}":
            depth -= 1
        elif not depth and ch.isspace():
            if buf:
                words.append("".join(buf))
                buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    if buf:
        words.append("".join(buf))
    return words


_MAKE_FUNCTION_RE = re.compile(r"^\$[({]([a-z][a-z-]*)\s")


def _glob_inside_repository(pattern: str) -> bool:
    """Review of round 4, P3(5): True when a glob can only match inside the repository root - its fixed part (the
    folders before the first part with a glob character) resolves inside the root and no '..' follows a glob part.
    Without a containment root (a reader used on its own): True, as before."""
    if not _CONTAINMENT_ROOT:
        return True
    parts = re.split(r"[/\\]", pattern)
    first = next((i for i, part in enumerate(parts) if any(ch in part for ch in "*?[")), len(parts))
    if any(part == ".." for part in parts[first:]):
        return False
    fixed = os.sep.join(parts[:first]) or os.sep
    if re.fullmatch(r"[A-Za-z]:", fixed):
        fixed += os.sep
    try:
        Path(fixed).resolve().relative_to(_CONTAINMENT_ROOT[0])
    except (ValueError, OSError, RuntimeError):
        return False
    return True


def _follow_make_includes(directive: str, names: str, line_no: int, file_rel: str, base_dir: Path,
                          report: dict[str, Any], seen: set[str], variables: dict[str, str], visited: set[Path],
                          depth: int) -> None:
    optional = directive != "include"

    def not_followed(token: str, why: str) -> None:
        report["includes"].append({"file": file_rel, "line": line_no, "target": token, "optional": optional,
                                   "status": "not followed", "why": why})
        report["unreadable"].append({"kind": "include", "line": line_no, "text": _short(f"{directive} {token}", 80),
                                     "why": why if file_rel == report["file"] else f"{why}; in {file_rel}"})

    for token in _make_words(names):
        target = _make_expand(token, variables)
        if "$" in target:
            m_one = re.fullmatch(r"\$[({]([A-Za-z_][A-Za-z0-9_.-]*)[)}]", token)
            raw_def = variables.get("%raw%:" + m_one.group(1), "") if m_one else ""
            if optional and (_dep_files(token) or _dep_files(raw_def)):
                report["includes"].append({"file": file_rel, "line": line_no, "target": token, "optional": True,
                                           "status": "dependency files", "why": "generated dependency files"})
                continue
            m_fn = _MAKE_FUNCTION_RE.match(token)
            # review of round 4, P3(5): a make function is not evaluated - one open item for the whole call
            not_followed(token, f"make function '{m_fn.group(1)}' not evaluated" if m_fn else "unresolved make variable")
            continue
        if optional and re.search(r"\.d$|\.dep$", target):
            report["includes"].append({"file": file_rel, "line": line_no, "target": token, "optional": True,
                                       "status": "dependency files", "why": "generated dependency files"})
            continue
        if any(ch in target for ch in "*?["):
            import glob as _glob  # noqa: PLC0415

            pattern = os.path.join(str(base_dir), target)
            if not _glob_inside_repository(pattern):
                # review of round 4, P3(5): never list folders outside the repository ('include ../../*/*/*')
                not_followed(token, "glob outside the repository (not expanded)")
                continue
            matches = sorted(Path(m) for m in _glob.glob(pattern) if os.path.isfile(m))
            if not matches:
                not_followed(token, "no file matches")
                continue
        else:
            matches = [base_dir / target]
        for inc in matches:
            inc_rel = _rel(inc, Path(_CONTAINMENT_ROOT[0])) if _CONTAINMENT_ROOT else inc.as_posix()
            if depth + 1 > MAKE_INCLUDE_DEPTH_MAX:
                not_followed(token, f"include depth limit {MAKE_INCLUDE_DEPTH_MAX}")
                continue
            try:
                resolved = inc.resolve()
            except (OSError, RuntimeError):
                resolved = inc
            if resolved in visited:
                report["includes"].append({"file": file_rel, "line": line_no, "target": inc_rel, "optional": optional,
                                           "status": "already read", "why": ""})
                continue
            if not inc.is_file() and not _is_link_like(inc):
                not_followed(token, "file not found" + (" (optional include; generated at build time?)"
                                                        if optional else ""))
                continue
            inc_text, why = _read_text(inc)
            if inc_text is None:
                not_followed(token, why)
                continue
            visited.add(resolved)
            report["includes"].append({"file": file_rel, "line": line_no, "target": inc_rel, "optional": optional,
                                       "status": "read", "why": ""})
            _read_make_text(inc_text, inc_rel, base_dir, report, seen, variables, visited, depth + 1)


def make_report_line(r: dict[str, Any]) -> str:
    """MAKE_DECLARED_STATIC line: libraries read, includes followed N of M, what was not followed (P1-2)."""
    if r.get("status") != "read":
        return _ascii(f"{MAKE_DECLARED_STATIC}: {r['file']}: not readable ({r.get('why')})")
    incs = r.get("includes") or []
    read = sum(1 for i in incs if i.get("status") in ("read", "already read"))
    deps = sum(1 for i in incs if i.get("status") == "dependency files")
    text = f"{MAKE_DECLARED_STATIC}: {r['file']}: {len(r.get('libraries') or [])} library reference(s) read statically"
    if incs:
        text += f" (includes followed: {read} of {len(incs) - deps}" + (
            f"; {deps} optional include(s) of generated dependency files not read" if deps else "") + ")"
    own = [lib for lib in r.get("libraries") or [] if lib.get("first_party")]
    if own:
        total = sum(1 for lib in r.get("libraries") or [] if lib.get("kind") == "linker-flag")
        text += (f"; first-party library, built in this repository: {len(own)} of {total} -l entries ("
                 + "; ".join(f"{lib['name']}: {lib['first_party']}" for lib in own[:_SHOWN_MAX])
                 + ") - no component")
    bad = r.get("unreadable") or []
    if bad:
        shown = "; ".join(f"line {b['line']} {b['text']} ({b['why']})" for b in bad[:_SHOWN_MAX])
        if len(bad) > _SHOWN_MAX:
            shown += f"; +{len(bad) - _SHOWN_MAX} more"
        text += f"; {len(bad)} not followed: {shown}"
    return _ascii(text)


def make_components(reports: list[dict[str, Any]]) -> list[dict[str, Any]]:
    components: list[dict[str, Any]] = []
    by_name: dict[str, dict[str, Any]] = {}
    for rep in reports:
        for lib in rep.get("libraries") or []:
            if lib.get("first_party"):
                continue  # review of round 4 (P2-2): built in this repository, named in the reader's line
            key = lib["name"].casefold()
            lib_file = str(lib.get("file") or rep["file"])  # P1-2: an included file names its own location
            location = f"{lib_file}:{lib['line']}"
            if key in by_name:
                _merge_occurrence(by_name[key], lib["kind"], location, False, lib_file, int(lib["line"]))
                continue
            purl = build_purl("generic", lib["name"])
            props = _static_props(MAKE_STATIC_SOURCE, lib["kind"], [location], False)
            props.extend([
                {"name": "bsi:component:filename", "value": lib_file},
                {"name": "sbom:declared-spec", "value": lib["spec"]},
            ])
            if lib.get("built_in_repository"):  # delta review of round 4, P1: the manifest decides
                props.append({"name": MAKE_BUILT_IN_REPOSITORY_PROPERTY, "value": str(lib["built_in_repository"])})
            comp: dict[str, Any] = {
                "type": "library",
                "bom-ref": purl,
                "name": lib["name"],
                "version": VERSION_UNKNOWN,
                "purl": purl,
                "properties": props,
                "evidence": {"occurrences": [{"location": lib_file, "line": int(lib["line"])}]},
            }
            by_name[key] = comp
            components.append(comp)
    _unique_refs(components)
    return components


# ------------------------------------------------------------------------------------------------------------ part


def build_part(
    components: list[dict[str, Any]],
    product_name: str,
    tool_name: str,
    scope: str = "",
) -> dict[str, Any]:
    """A CycloneDX 1.6 part; its root carries no evidence of its own and folds into the product root in the merge."""
    root_name = product_name.strip() or "declared-dependencies"
    tool_tag = re.sub(r"[^a-zA-Z0-9._-]+", "-", (tool_name or "static").strip()) or "static"
    scope_norm = re.sub(r"[^a-zA-Z0-9._/-]+", "-", (scope or "").strip().replace("\\", "/"))
    scope_tag = "/".join(seg for seg in scope_norm.split("/") if seg)
    part_tag = f"{tool_tag}:{scope_tag}" if scope_tag else tool_tag
    if scope_tag:
        root_ref = f"sbomkit-static-root:{tool_tag}:{scope_tag}:{root_name}"
    else:
        root_ref = f"sbomkit-static-root:{tool_tag}:{root_name}"
    scoped_components: list[dict[str, Any]] = []
    used_refs: set[str] = {root_ref}
    for comp in components:
        copied = dict(comp)
        old_ref = str(copied["bom-ref"])
        if scope_tag:
            suffix = f"#{part_tag}"
            base_ref = old_ref if old_ref.endswith(suffix) else f"{old_ref}{suffix}"
        else:
            base_ref = old_ref
        candidate = base_ref
        n = 2
        while candidate in used_refs:
            candidate = f"{base_ref}#{n}"
            n += 1
        copied["bom-ref"] = candidate
        used_refs.add(candidate)
        scoped_components.append(copied)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": utc_now_rfc9557(),
            "tools": {"components": [{"type": "application", "name": tool_name, "version": "1.0.0"}]},
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": root_name,
                "properties": [{"name": "sbomkit:static_part_root", "value": "true"}],
            },
        },
        "components": scoped_components,
        "dependencies": [{"ref": root_ref, "dependsOn": sorted(str(c["bom-ref"]) for c in scoped_components)},
                         *({"ref": str(c["bom-ref"]), "dependsOn": []} for c in scoped_components)],
    }


def run(kind: str, files: list[Path], repo_root: Path, out: Path, report_path: Path | None,
        product_name: str = "", target_dir: Path | None = None,
        exclude_globs: Iterable[str] = ()) -> tuple[int, dict[str, Any]]:
    """Read ``files`` of ``kind`` statically (contained in ``repo_root``, see read_declaration_bytes)."""
    set_containment_root(repo_root)
    try:
        return _run(kind, files, repo_root, out, report_path, product_name, target_dir, exclude_globs)
    finally:
        _CONTAINMENT_ROOT.clear()


def _run(kind: str, files: list[Path], repo_root: Path, out: Path, report_path: Path | None,
        product_name: str = "", target_dir: Path | None = None,
        exclude_globs: Iterable[str] = ()) -> tuple[int, dict[str, Any]]:
    """Read ``files`` of ``kind`` statically; write the part ``out`` (also with 0 components) and the report."""
    extra_summary: dict[str, Any] = {}
    if kind == "conan":
        reports = read_conan_files(files, repo_root)
        components = conan_components(reports)
        lines = [conan_report_line(r) for r in reports]
        tool = "sbomkit-conan-recipe-static"
    elif kind == "nuget":
        ordered = sorted(files, key=lambda p: str(p).casefold())
        # central package management: Directory.Packages.props in the file's folder or above it (up to the root)
        props_files = list(ordered)
        root_resolved = repo_root.resolve()
        for f in ordered:
            d = f.resolve().parent
            while True:
                cand = d / "Directory.Packages.props"
                if cand.is_file() and cand not in props_files:
                    props_files.append(cand)
                if d == root_resolved or d.parent == d or root_resolved not in d.parents:
                    break
                d = d.parent
        central = _nuget_central_versions(props_files)
        reports = [read_nuget_file(f, _rel(f, repo_root), central) for f in ordered
                   if f.name.casefold() == "packages.config" or f.name.casefold().endswith(NUGET_PROJECT_SUFFIXES)]
        components = nuget_components(reports)
        # a project file without PackageReference says nothing here
        lines = [nuget_report_line(r) for r in reports
                 if r.get("status") != "read" or r.get("packages") or r.get("unreadable")]
        tool = "sbomkit-nuget-static"
    elif kind == "python":
        py_res = scan_static_python_manifests(target_dir or repo_root, exclude_globs=exclude_globs, files=files or None)
        reports = py_res["reports"]
        components = py_res["components"]
        lines = py_res["lines"]
        extra_summary["package_license"] = py_res.get("package_license") or ""
        tool = "sbomkit-python-static"
    elif kind == "maven":
        mvn_files = files or ([p for p in [Path(target_dir or repo_root) / "pom.xml"] if p.is_file()] if target_dir else [])
        reports = [read_pom_xml(f, _rel(f, repo_root)) for f in sorted(mvn_files, key=lambda p: str(p).casefold())]
        components = java_components(reports, MAVEN_STATIC_SOURCE, "maven")
        lines = [java_report_line(r, MAVEN_DECLARED_STATIC) for r in reports
                 if r.get("status") != "read" or r.get("dependencies") or r.get("unreadable")]
        tool = "sbomkit-maven-static"
    elif kind == "gradle":
        tdir = Path(target_dir or repo_root)
        grd_files = files or ([p for p in (tdir / "build.gradle", tdir / "build.gradle.kts") if p.is_file()] if target_dir else [])
        reports = [read_gradle_file(f, _rel(f, repo_root), repo_root) for f in sorted(grd_files, key=lambda p: str(p).casefold())]
        components = java_components(reports, GRADLE_STATIC_SOURCE, "gradle")
        lines = [java_report_line(r, GRADLE_DECLARED_STATIC) for r in reports
                 if r.get("status") != "read" or r.get("dependencies") or r.get("unreadable")]
        tool = "sbomkit-gradle-static"
    elif kind == "cargo":
        ws_deps: dict[str, Any] = {}
        root_cargo = repo_root / "Cargo.toml"
        if root_cargo.is_file():
            txt, _ = _read_text(root_cargo)
            if txt:
                try:
                    cdata = load_toml(txt)
                    if isinstance(cdata, dict) and isinstance((cdata.get("workspace") or {}).get("dependencies"), dict):
                        ws_deps = dict(cdata["workspace"]["dependencies"])
                except (ValueError, RecursionError):
                    pass
        tdir = Path(target_dir or repo_root)
        cg_files = files or ([tdir / "Cargo.toml"] if target_dir and (tdir / "Cargo.toml").is_file() else [])
        reports = [read_cargo_toml(f, _rel(f, repo_root), ws_deps) for f in sorted(cg_files, key=lambda p: str(p).casefold())]
        components = cargo_components(reports)
        lines = [java_report_line(r, CARGO_DECLARED_STATIC) for r in reports
                 if r.get("status") != "read" or r.get("dependencies") or r.get("unreadable")]
        tool = "sbomkit-cargo-static"
    elif kind == "docker":
        tdir = Path(target_dir or repo_root)
        dk_files = files or ([tdir / "Dockerfile"] if target_dir and (tdir / "Dockerfile").is_file() else [])
        reports = [read_dockerfile(f, _rel(f, repo_root)) for f in sorted(dk_files, key=lambda p: str(p).casefold())]
        components = docker_components(reports)
        lines = [
            _ascii(f"{DOCKER_DECLARED_STATIC}: {r['file']}: {len(r.get('images') or [])} base image(s) read statically"
                   + (f" ({sum(1 for i in r['images'] if i.get('stage') == 'builder')} of them in builder stage(s): "
                      "scope excluded, sbomkit:docker:stage=builder)"
                      if any(i.get("stage") == "builder" for i in r.get("images") or []) else "")
                   + (f"; {len(r['unreadable'])} not readable: " + "; ".join(
                       f"line {b['line']} {b['text']} ({b['why']})" for b in r["unreadable"][:_SHOWN_MAX])
                      if r.get("unreadable") else ""))
            if r.get("status") == "read" else _ascii(f"{DOCKER_DECLARED_STATIC}: {r['file']}: not readable ({r.get('why')})")
            for r in reports if r.get("status") != "read" or r.get("images") or r.get("unreadable")
        ]
        # repo round 4, P1-1: what RUN/ADD install or fetch is named per Dockerfile (never a component)
        lines += [ln for ln in (docker_run_installs_line(r) for r in reports if r.get("status") == "read") if ln]
        extra_summary["run_installs"] = sum(len(r.get("run_installs") or []) for r in reports)
        tool = "sbomkit-docker-static"
    elif kind == "make":
        tdir = Path(target_dir or repo_root)
        mk_files = files or ([p for p in (tdir / "Makefile", tdir / "makefile", tdir / "GNUmakefile") if p.is_file()] if target_dir else [])
        reports = [read_makefile(f, _rel(f, repo_root)) for f in sorted(mk_files, key=lambda p: str(p).casefold())]
        components = make_components(reports)
        lines = [make_report_line(r) for r in reports
                 if r.get("status") != "read" or r.get("libraries") or r.get("unreadable") or r.get("includes")]
        lines += [w for r in reports if r.get("status") == "read"
                  for w in (make_origin_warning(r), make_built_here_warning(r)) if w]
        tool = "sbomkit-make-static"
    else:
        reports = [read_cmakelists(f, _rel(f, repo_root)) for f in sorted(files, key=lambda p: str(p).casefold())]
        components = cmake_components(reports)
        # a CMakeLists.txt without FetchContent/ExternalProject says nothing here (find_package: analyze_ci_build.py)
        lines = [cmake_report_line(r) for r in reports
                 if r.get("status") != "read" or r.get("declarations") or r.get("unreadable")]
        tool = "sbomkit-cmake-static"
    read_ok = any(r.get("status") == "read" for r in reports)
    declared = sum(
        len(r.get("requirements") or r.get("declarations") or r.get("packages") or r.get("dependencies")
            or r.get("images") or r.get("libraries") or [])
        + len(r.get("unreadable") or [])
        for r in reports
    )
    read = sum(
        len(r.get("requirements") or r.get("declarations") or r.get("packages") or r.get("dependencies")
            or r.get("images") or r.get("libraries") or [])
        for r in reports
    )
    summary: dict[str, Any] = {
        "kind": kind,
        "files": reports,
        "components": len(components),
        "declarations_read": read,
        "declarations_total": declared,
        "files_unreadable": [r["file"] for r in reports if r.get("status") == "unreadable"],
        "lines": lines + [_ascii(f"{STATIC_READ_REFUSED}: {f}: {w}") for f, w in _REFUSED_READS],
        "refused": [{"file": f, "why": w} for f, w in _REFUSED_READS],
        **extra_summary,
    }
    if report_path is not None:
        write_json_no_bom(report_path, summary)
    if not read_ok:
        return 1, summary
    scope = "root"
    if target_dir is not None:
        try:
            rel_scope = target_dir.resolve().relative_to(repo_root.resolve()).as_posix()
            if rel_scope and rel_scope != ".":
                scope = rel_scope
        except ValueError:
            scope = "root"
    write_json_no_bom(out, build_part(components, product_name, tool, scope=scope))
    return 0, summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read dependency declarations statically (never executed) into a CycloneDX 1.6 part.")
    parser.add_argument("--kind", choices=("conan", "cmake", "nuget", "python", "maven", "gradle", "cargo", "docker", "make"), required=True)
    parser.add_argument("--file", dest="files", action="append", default=[],
                        help="Declaration file(s) to read statically; repeatable (optional when --target-dir is passed)")
    parser.add_argument("--repo-root", required=True, help="Repository root (locations are relative to it)")
    parser.add_argument("--target-dir", help="Optional subsystem root directory for scanning sibling manifests (Python)")
    parser.add_argument("--exclude-glob", dest="exclude_globs", action="append", default=[],
                        help="Optional exclusion glob for static Python manifest walk; repeatable")
    parser.add_argument("--out", required=True, help="Output CycloneDX part")
    parser.add_argument("--report", help="Optional JSON report of what was read and what was not")
    parser.add_argument("--product-name", default="", help="Product name (the part root folds into the product)")
    args = parser.parse_args(argv)
    if not args.files and not args.target_dir:
        parser.error("either --file or --target-dir is required")
    rc, summary = run(
        args.kind, [Path(f) for f in args.files], Path(args.repo_root), Path(args.out),
        Path(args.report) if args.report else None, args.product_name,
        target_dir=Path(args.target_dir) if args.target_dir else None,
        exclude_globs=args.exclude_globs,
    )
    for line in summary["lines"]:
        print(line)
    if rc == 0:
        print(_ascii(f"STATIC_PART_WRITTEN: {args.out} (components={summary['components']}, declarations read "
                     f"{summary['declarations_read']} of {summary['declarations_total']})"))
    else:
        print(_ascii(f"ERROR: no {args.kind} declaration file could be read: "
                     + ", ".join(summary["files_unreadable"]) + "; no part written"), file=sys.stderr)
    return rc


if __name__ == "__main__":
    sys.exit(main())
