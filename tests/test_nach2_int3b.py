"""Nachbesserung 30.11.2026, Bereich int3b: Python-Skripte ausserhalb der Pipelines an die gemeinsamen Funktionen.

  1  G2-pipeline-01 (Python): generate_subsystem_sboms.py (shutil.which), verify_ship_hygiene.py (dumpbin/ldd/otool
     mit blossem Namen, git der Legacy-Eigentuemerschaft) und scan_lfs_and_staging.py (git) nahmen Werkzeuge aus dem
     Arbeitsverzeichnis bzw. aus einem PATH-Eintrag ins gepruefte Repo. Jetzt discover_environment.resolve_tool
     (absolute PATH-Eintraege ausserhalb des Repos) und safe_child_env fuer die Kinder; TOOL_IN_REPO_IGNORED.
  2  Lizenz-/purl-Schreiber: sbom_common.license_entry = license_choice (license.id nur fuer SPDX-IDs, die CycloneDX 1.6
     kennt); enrich/ingest/scanner_adapters/merge kodieren purls mit build_purl; Vergleich ueber canonical_purl
     ('+' und '%2B' sind ein purl, auch im Waiver-Abgleich ueber purl_prefix).
  3  Gate: zugelassene Schluessel-Ausnahmen (waivers.shipped_private_keys) stehen im Gate-Bericht
     (ship_check_private_keys_waived, Hinweis private_keys_waived, Zeile SHIP_CHECK_PRIVATE_KEYS_WAIVED).
  4  Ordnerschreibweise 'legacy' / 'legacy/' = 'legacy/**' in compile_exclusions, generate_subsystem_sboms und Hygiene.
  5  build_bom_api_to_cdx.py: gemeinsame Schwaerzung nach Name und Wert (discover_environment).
  6  SBOM_EXTRA_EXCLUDE_GLOBS beim Einzelaufruf sichtbar (Zeile, Property, Feld).
  7  merge: evidence.licenses nie gemischt, verify prueft es; Legacy-benannte, vom Build referenzierte Verzeichnisse
     werden nicht mehr nach Namen uebersprungen.

Alle Geheimnisse hier sind erkennbar kuenstlich (TESTONLY / fake).
"""

from __future__ import annotations

import hashlib
import importlib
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

import build_bom_api_to_cdx as bom_api  # noqa: E402
import compile_exclusions  # noqa: E402
import discover_environment as de  # noqa: E402
import enforce_gate  # noqa: E402
import evaluate_gate  # noqa: E402
import generate_subsystem_sboms as gss  # noqa: E402
import merge_sboms  # noqa: E402
import sbom_common  # noqa: E402
import sbom_generator_common as sgc  # noqa: E402
import scanner_adapters  # noqa: E402
import verify_ship_hygiene as vsh  # noqa: E402
from py39_compat import write_text_nl  # Path.write_text(newline=) needs Python 3.10

hier = importlib.import_module("test_offen_hierarchisch")
i2 = importlib.import_module("test_offen_integration2")
hyg = importlib.import_module("test_offen_hygiene")

LF = chr(10)
CR = chr(13)
WIN = os.name == "nt"
CDX_CLI = hier.CDX_CLI
needs_cli = hier.needs_cli
# eine der 81 SPDX-IDs, die das CycloneDX-1.6-Schema als license.id nicht kennt (schema/spdx/)
UNKNOWN_TO_CDX = sorted(json.loads((sgc.SPDX_DATA_DIR / "cyclonedx16_unknown_license_ids.json")
                                   .read_text(encoding="utf-8"))["ids"])[0]


def _write(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _run(script: str, *args: Any, cwd: Path | None = None, env: dict[str, str] | None = None
         ) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / script), *map(str, args)], capture_output=True,
                          text=True, timeout=600, cwd=str(cwd) if cwd else None, env=env, stdin=subprocess.DEVNULL,
                          encoding="utf-8", errors="replace")


# ----------------------------------------------------------------------------------------------
# 1  Werkzeuge nie aus dem gepruften Repo
# ----------------------------------------------------------------------------------------------


def _plant(folder: Path, name: str, marker: Path) -> None:
    """Ein Programm, das nur festhaelt, dass es lief (Windows .cmd, sonst ausfuehrbares sh)."""
    folder.mkdir(parents=True, exist_ok=True)
    if WIN:
        write_text_nl((folder / f"{name}.cmd"), f'@echo off{CR}{LF}echo {name} %* >> "{marker}"{CR}{LF}exit /b 0{CR}{LF}',
                                            encoding="utf-8", newline="")
    else:
        path = folder / name
        write_text_nl(path, f'#!/bin/sh{LF}echo "{name} $*" >> "{marker}"{LF}exit 0{LF}', encoding="utf-8", newline=LF)
        os.chmod(path, 0o755)


def _ran(marker: Path) -> list[str]:
    return [ln.strip() for ln in marker.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()] \
        if marker.is_file() else []


def _minimal_env(*front: str) -> dict[str, str]:
    """PATH = <front> + Interpreter + Systemverzeichnis (cmd.exe), ohne NoDefaultCurrentDirectoryInExePath (ein
    CI-Agent setzt es nicht) und ohne Kit-Schalter."""
    env = {k: v for k, v in os.environ.items()
           if k.upper() not in {"NODEFAULTCURRENTDIRECTORYINEXEPATH", "PYTHONPATH", "SBOM_EXTRA_EXCLUDE_GLOBS"}
           and not k.upper().startswith("SBOMKIT_") and k.upper() != "PATH"}
    system = [os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")] if WIN else ["/usr/bin", "/bin"]
    env["PATH"] = os.pathsep.join([*front, str(Path(sys.executable).parent), *system])
    return env


PLANTED = ("syft", "git", "dumpbin", "ldd", "otool", "cdxgen", "conan", "npx", "cyclonedx-npm", "cyclonedx-py",
           "python", "git-lfs")


def _planted_repo(tmp_path: Path, repo: Path | None = None) -> tuple[Path, Path, Path]:
    repo = repo or tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    marker = tmp_path / "PLANTED_RAN.txt"
    for name in PLANTED:
        _plant(repo, name, marker)  # im Arbeitsverzeichnis (Windows CreateProcess / shutil.which suchen dort zuerst)
        _plant(repo / "tools", name, marker)  # und unter einem absoluten PATH-Eintrag ins Repo
    # Kanarienvogel: das gepflanzte Programm laeuft, wenn man es ruft
    probe = repo / "tools" / ("syft.cmd" if WIN else "syft")
    subprocess.run([str(probe), "canary"], capture_output=True, check=False)
    assert _ran(marker) == ["syft canary"], _ran(marker)
    marker.unlink()
    return repo, repo / "tools", marker


def test_t1_resolve_tool_and_child_env_never_point_into_the_repo(tmp_path: Path) -> None:
    repo, tools, _marker = _planted_repo(tmp_path)
    outside = tmp_path / "outside"
    _plant(outside, "syft", tmp_path / "outside_ran.txt")
    path = os.pathsep.join([".", "", str(tools), str(outside)])
    rejected: list[dict[str, str]] = []
    found = de.resolve_tool("syft", [repo], path=path, rejected=rejected)
    assert found and Path(found).parent == outside, found
    assert any("repository" in r.get("reason", "") for r in rejected), rejected
    assert de.resolve_tool("syft", [repo], path=os.pathsep.join([".", str(tools)])) is None
    env, dropped = de.safe_child_env([repo], {"PATH": path, "NODEFAULTCURRENTDIRECTORYINEXEPATH": "0"})
    assert env["PATH"].split(os.pathsep) == [str(outside)], env["PATH"]
    assert str(tools) in dropped and "." in dropped
    assert env["NoDefaultCurrentDirectoryInExePath"] == "1"
    assert not [k for k in env if k.upper() == "NODEFAULTCURRENTDIRECTORYINEXEPATH" and k != "NoDefaultCurrentDirectoryInExePath"]


def test_t1_generator_runs_no_tool_from_the_checkout_or_a_path_entry_into_it(tmp_path: Path) -> None:
    """Nachstellung p02_cwd_tool.py: syft.cmd im Repo (Arbeitsverzeichnis = Repo) und ein PATH-Eintrag ins Repo."""
    repo, tools, marker = _planted_repo(tmp_path)
    (repo / "package.json").write_text('{"name": "alpha", "version": "1.0.0"}', encoding="utf-8")
    (repo / "requirements.txt").write_text("requests==2.31.0" + LF, encoding="utf-8")
    proc = _run("generate_subsystem_sboms.py", "--repo-root", repo, "--config-dir", tmp_path / "cfg", "--out-dir",
                tmp_path / "out", "--allow-syft-fallback", "--allow-partial", cwd=repo, env=_minimal_env(".", str(tools)))
    assert _ran(marker) == [], (_ran(marker), proc.stdout[-1500:], proc.stderr[-1500:])
    assert "TOOL_IN_REPO_IGNORED" in proc.stderr, proc.stderr[-2000:]
    summary = _load(tmp_path / "out" / "dispatch_summary.json")
    assert summary["tools_in_repo_ignored"], summary.get("tools_in_repo_ignored")
    for job in summary["jobs"]:
        for attempt in job.get("attempts") or []:
            assert not str(attempt["command"][0]).startswith(str(repo)), attempt["command"]


def test_t1_ship_hygiene_runs_no_inspector_or_git_from_the_repo(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    repo, tools, marker = _planted_repo(tmp_path, repo)
    (repo / "dist" / "Helper.dll").write_bytes(b"MZ-clean-helper-TESTONLY")
    out = tmp_path / "ship.json"
    proc = _run("verify_ship_hygiene.py", "--manifest", repo / ".sbom" / "manifest.json", "--dist-dir", repo / "dist",
                "--out", out, "--repo-root", repo, cwd=repo, env=_minimal_env(".", str(tools), str(repo / "dist")))
    assert _ran(marker) == [], (_ran(marker), proc.stderr[-2000:])
    report = _load(out)
    if WIN:
        assert report["tools_in_repo_ignored"], report.get("tools_in_repo_ignored")
        assert "TOOL_IN_REPO_IGNORED: 'dumpbin'" in proc.stderr, proc.stderr[-2000:]


@pytest.mark.parametrize(("suffix", "tool"), [(".dll", "dumpbin"), (".so", "ldd"), (".dylib", "otool")])
def test_t1_inspector_is_started_by_its_resolved_absolute_path(tmp_path: Path, monkeypatch, suffix: str,
                                                                tool: str) -> None:
    """argv[0] ist der aufgeloeste absolute Pfad: mit blossem Namen sucht CreateProcess im Arbeitsverzeichnis."""
    target = tmp_path / f"x{suffix}"
    target.write_bytes(b"MZ")
    absolute = str(tmp_path / "bin" / tool)
    seen: list[list[str]] = []

    def fake_run(cmd, **kw):
        seen.append(list(cmd))
        assert kw.get("stdin") is subprocess.DEVNULL
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(vsh.subprocess, "run", fake_run)
    vsh._inspect_dynamic_deps(target, [], [], which=lambda name: absolute if name == tool else None)
    assert [c[0] for c in seen] == [absolute], seen


def test_t1_ship_hygiene_git_ownership_never_from_the_repo(tmp_path: Path) -> None:
    repo, tools, marker = _planted_repo(tmp_path)
    old_path = os.environ.get("PATH", "")
    os.environ["PATH"] = os.pathsep.join([str(tools), str(repo)])
    try:
        files, note = vsh._git_tracked_files(repo)
    finally:
        os.environ["PATH"] = old_path
    assert files is None and "TOOL_IN_REPO_IGNORED" in note, note
    assert _ran(marker) == []


def test_t1_lfs_scan_runs_no_git_from_the_repo(tmp_path: Path) -> None:
    repo, tools, marker = _planted_repo(tmp_path)
    (repo / "lib.dll").write_bytes(b"MZ" + b"\x00" * 64)
    out = tmp_path / "lfs.json"
    env = _minimal_env(".", str(tools))
    if not WIN:
        # /usr/bin holds the system git on Linux/macOS: the case "git only inside the repository" needs a PATH
        # without it (the interpreter is called by its full path, nothing else is looked up)
        env["PATH"] = os.pathsep.join(e for e in env["PATH"].split(os.pathsep)
                                      if e in (".", str(tools)) or not os.path.exists(os.path.join(e, "git")))
    proc = _run("scan_lfs_and_staging.py", "--repo-root", repo, "--out", out, cwd=repo, env=env)
    assert _ran(marker) == [], (_ran(marker), proc.stdout[-1500:], proc.stderr[-1500:])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "TOOL_IN_REPO_IGNORED: 'git'" in proc.stderr, proc.stderr[-2000:]


_FOREIGN_BARE_TOOL_CALLS: set[str] = set()  # bootstrap_tools.py (tar) stellt der Hauptchat am 30.11. um; keine Ausnahme mehr


def test_t1_no_kit_script_finds_or_starts_a_tool_by_bare_name() -> None:
    """Quell-Waechter ueber ALLE Kit-Skripte: kein shutil.which, kein subprocess mit Programmnamen-Literal."""
    hits: dict[str, list[str]] = {}
    scripts = sorted(SCRIPTS_DIR.glob("*.py"))
    for path in scripts:
        code = path.read_text(encoding="utf-8")
        for m in re.finditer(r"shutil\.which\s*\(|subprocess\.\w+\(\s*\[\s*['\"]", code):
            line = code.count(LF, 0, m.start()) + 1
            hits.setdefault(path.name, []).append(f"{line}: {code.splitlines()[line - 1].strip()}")
    assert len(scripts) > 25, len(scripts)
    assert set(hits) <= _FOREIGN_BARE_TOOL_CALLS, hits


# ----------------------------------------------------------------------------------------------
# 2  Lizenzen und purls: eine Regel
# ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("text", "expected"), [
    ("MIT", {"license": {"id": "MIT"}}),
    ("Apache2", {"license": {"name": "Apache2"}}),
    ("LicenseRef-X", {"expression": "LicenseRef-X"}),
    ("MIT OR Apache-2.0", {"expression": "MIT OR Apache-2.0"}),
    (UNKNOWN_TO_CDX, {"expression": UNKNOWN_TO_CDX}),
    ("Proprietary license of Example Corp", {"license": {"name": "Proprietary license of Example Corp"}}),
])
def test_t2_license_entry_is_license_choice(text: str, expected: dict[str, Any]) -> None:
    assert sbom_common.license_entry(text) == expected == sgc.license_choice(text)


@pytest.mark.parametrize(("purl", "prefix"), [
    ("pkg:cargo/toml@0.9.12%2Bspec-1.1.0", "pkg:cargo/toml@0.9.12+spec-1.1.0"),
    ("pkg:cargo/toml@0.9.12+spec-1.1.0", "pkg:cargo/toml@0.9.12%2Bspec-1.1.0"),
    ("pkg:cargo/toml@0.9.12%2bspec-1.1.0", "pkg:cargo/toml@0.9.12+spec-1.1.0"),
    ("pkg:npm/%40angular/core@17.0.0", "pkg:npm/@angular/core"),
    ("pkg:npm/@angular/core@17.0.0", "pkg:npm/%40angular/"),
    ("pkg:npm/@angular/core@17.0.0", "pkg:npm/@angular"),
    ("pkg:generic/my%20tool@1.0", "pkg:generic/my tool@"),
])
def test_t2_purl_prefix_matches_in_both_spellings(purl: str, prefix: str) -> None:
    assert sbom_common.purl_matches_prefix(purl, prefix), (purl, prefix)
    assert sbom_common.purl_matches_prefix(purl.lower(), prefix.lower())


def test_t2_purl_prefix_still_respects_boundaries() -> None:
    assert not sbom_common.purl_matches_prefix("pkg:cargo/tomlx@1.0", "pkg:cargo/toml")
    assert not sbom_common.purl_matches_prefix("pkg:cargo/toml@1.0%2Bb", "pkg:cargo/toml@1.0%2Ba")
    assert not sbom_common.purl_matches_prefix("pkg:npm/%40angular/core@1", "pkg:npm/%40angularx")


def _vex(purl_prefix: str) -> dict[str, Any]:
    return {"cve": "CVE-2026-0001", "purl_prefix": purl_prefix, "status": "not_affected",
            "justification": "vulnerable_code_not_in_execute_path", "impact_statement": "test waiver",
            "ticket": "SEC-0001", "approver": "Example Approver", "expires_at": "2027-06-30"}


@pytest.mark.parametrize(("finding_purl", "waiver_prefix"), [
    ("pkg:cargo/toml@0.9.12%2Bspec", "pkg:cargo/toml@0.9.12+spec"),
    ("pkg:cargo/toml@0.9.12+spec", "pkg:cargo/toml@0.9.12%2Bspec"),
])
def test_t2_gate_waiver_covers_the_other_spelling(tmp_path: Path, finding_purl: str, waiver_prefix: str) -> None:
    grype = {"matches": [{"vulnerability": {"id": "CVE-2026-0001", "severity": "Critical",
                                            "fix": {"versions": ["1.0.1"], "state": "fixed"}},
                          "artifact": {"name": "toml", "version": "0.9.12+spec", "purl": finding_purl}}],
             "descriptor": {"name": "grype", "version": "0.104.0"}}
    man = i2._manifest()
    man["waivers"]["security_vex"] = [_vex(waiver_prefix)]
    report = i2._evaluate(tmp_path, grype=grype, manifest=man)
    assert report["summary"]["hard_breaches"] == 0 and report["summary"]["waived_findings"] == 1, report


def test_t2_xray_component_purl_uses_the_one_encoding() -> None:
    _name, _ver, purl = scanner_adapters._parse_xray_comp_id("gav://org.example:lib:1.0+build")
    assert purl == "pkg:maven/org.example/lib@1.0%2Bbuild", purl
    assert scanner_adapters._build_purl("npm", "@scope", "x", "1.0") == "pkg:npm/%40scope/x@1.0"


def test_t2_ingest_and_enrich_build_purls_with_build_purl(tmp_path: Path) -> None:
    import ingest_upstream_sboms

    assert ingest_upstream_sboms._build_default_purl("my tool", "1.0+meta") == "pkg:generic/my%20tool@1.0%2Bmeta"
    assert ingest_upstream_sboms._build_default_purl("pkg", "2.0", ".whl") == "pkg:pypi/pkg@2.0"
    sbom = hier._sbom([{"type": "library", "name": "my tool", "version": "1.0+meta", "bom-ref": "x"}])
    out = tmp_path / "o.json"
    proc = _run("enrich_sbom.py", "--in", _write(tmp_path / "in.json", sbom), "--manifest",
                _write(tmp_path / "m.json", hier._manifest()), "--out", out, "--version", "2.0.0")
    assert proc.returncode == 0, proc.stderr
    comp = next(c for c in _load(out)["components"] if c["name"] == "my tool")
    assert comp["purl"] == "pkg:generic/my%20tool@1.0%2Bmeta", comp["purl"]


_MY_WRITERS = ("enrich_sbom.py", "ingest_upstream_sboms.py", "scanner_adapters.py", "merge_sboms.py", "sbom_common.py")


def test_t2_no_writer_of_this_area_encodes_purls_or_builds_license_ids_by_hand() -> None:
    hits = []
    for name in _MY_WRITERS:
        for no, line in enumerate((SCRIPTS_DIR / name).read_text(encoding="utf-8").splitlines(), 1):
            if re.search(r"\bquote\(|_SPDX_TOKEN_RE|f\"pkg:[a-z]+/\{|\{\"license\": \{\"id\": (?!choice|lic_id)", line):
                hits.append(f"{name}:{no}: {line.strip()}")
    assert hits == [], hits


def _lic_comp(name: str, licenses: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
    comp = hier._comp(name, hashed=True)
    comp["licenses"] = licenses
    comp.update(extra)
    return comp


def _all_comps(bom: dict[str, Any]) -> list[dict[str, Any]]:
    return [s.item for s in sbom_common.walk_components(bom)[0]] + [bom["metadata"]["component"]]


def test_t2_merge_normalises_every_license_form_and_keeps_valid_ones(tmp_path: Path) -> None:
    part = hier._sbom([
        _lic_comp("a", [{"license": {"id": "Apache2"}}]),
        _lic_comp("b", [{"license": {"id": "LicenseRef-X"}}, {"license": {"id": "MIT"}}]),
        _lic_comp("c", [{"license": {"id": UNKNOWN_TO_CDX}}]),
        _lic_comp("d", [{"expression": "MIT"}]),
        _lic_comp("e", [{"license": {"id": "mit"}}]),
    ])
    out = tmp_path / "m.json"
    proc = _run("merge_sboms.py", "--inputs", _write(tmp_path / "p.json", part), "--out", out, "--product-name", "NestApp",
                "--product-version", "2.0.0")
    assert proc.returncode == 0, proc.stderr
    by = {c["name"]: c["licenses"] for c in _load(out)["components"]}
    assert by["a"] == [{"license": {"name": "Apache2"}}]
    assert by["b"] == [{"expression": "LicenseRef-X AND MIT"}]
    assert by["c"] == [{"expression": UNKNOWN_TO_CDX}]
    assert by["d"] == [{"expression": "MIT"}], "a schema-valid value stays as written"
    assert by["e"] == [{"license": {"id": "MIT"}}]
    assert "MERGE_LICENSE_FORMS_NORMALIZED: 4 " in proc.stdout, proc.stdout


@needs_cli
def test_t2_chain_merge_enrich_validate_verify_with_awkward_licenses(tmp_path: Path) -> None:
    """Kette mit 'Apache2', 'LicenseRef-X', 'MIT OR Apache-2.0', einer CycloneDX-1.6-fremden SPDX-ID und Freitext."""
    comps = [
        _lic_comp("a", [{"license": {"id": "Apache2"}}]),
        _lic_comp("b", [{"license": {"id": "LicenseRef-X"}}]),
        _lic_comp("c", [{"license": {"id": "MIT OR Apache-2.0"}}]),
        _lic_comp("d", [{"license": {"id": UNKNOWN_TO_CDX}}]),
        _lic_comp("e", [{"license": {"id": "Example Corp internal license"}}]),
        _lic_comp("f", [{"license": {"id": "LicenseRef-X"}}, {"license": {"name": "Example Corp internal license"}}]),
    ]
    other = [_lic_comp("e", [{"expression": "MIT"}], evidence={"licenses": [{"expression": "BSD-3-Clause"}]}),
             _lic_comp("a", [{"license": {"name": "Apache 2 text"}}],
                       evidence={"licenses": [{"license": {"name": "seen in header"}}]})]
    parts = [_write(tmp_path / "p1.json", hier._sbom(comps)), _write(tmp_path / "p2.json", hier._sbom(other))]
    merged = tmp_path / "merged.json"
    proc = _run("merge_sboms.py", "--inputs", *parts, "--out", merged, "--product-name", "NestApp", "--product-version",
                "2.0.0")
    assert proc.returncode == 0, proc.stderr
    product = tmp_path / "product.json"
    man = _write(tmp_path / "man.json", hier._manifest(lifecycle_phase="build"))
    enr = _run("enrich_sbom.py", "--in", merged, "--manifest", man, "--out", product, "--version", "2.0.0")
    assert enr.returncode == 0, enr.stderr
    val = subprocess.run([CDX_CLI, "validate", "--input-file", str(product), "--input-format", "json", "--fail-on-errors"],
                         capture_output=True, text=True, timeout=300)
    assert val.returncode == 0, val.stdout[-3000:]
    ver = _run("verify_sbom_compliance.py", "--sbom", product, "--manifest", man)
    assert ver.returncode == 0, ver.stdout[-3000:] + ver.stderr[-2000:]
    for comp in _all_comps(_load(product)):
        for key in ("licenses",):
            if comp.get(key):
                assert sbom_common.license_form_ok(comp[key]), (comp["name"], comp[key])
        ev = (comp.get("evidence") or {}).get("licenses")
        if ev:
            assert sbom_common.license_form_ok(ev), (comp["name"], ev)


def test_t2_verify_finds_a_license_id_cyclonedx_does_not_accept(tmp_path: Path) -> None:
    for bad in ("Apache2", UNKNOWN_TO_CDX, "mit"):
        proc = hier._verify(tmp_path, hier._sbom([_lic_comp("a", [{"license": {"id": bad}}])]))
        assert proc.returncode == 1, (bad, proc.stdout[-1500:])
        assert "is not an SPDX license id that CycloneDX 1.6 accepts" in proc.stdout + proc.stderr, bad
    ok = hier._verify(tmp_path, hier._sbom([_lic_comp("a", [{"license": {"id": "MIT"}}])]))
    assert ok.returncode == 0, ok.stdout[-1500:]


# ----------------------------------------------------------------------------------------------
# 3  Gate: zugelassene Schluessel-Ausnahmen sichtbar
# ----------------------------------------------------------------------------------------------


def _ship_with_keys(n: int, status: str = "pass") -> dict[str, Any]:
    waived = [{"file": f"k/test{i}.pem", "sha256": "ab" * 32, "evidence": ["PEM private key"], "ticket": "SEC-1",
               "approver": "security-lead", "justification": "test key", "created_at": "2026-11-01",
               "expires_at": "2027-02-01"} for i in range(n)]
    return {"status": status, "files_total": 1 + n, "files_checked": 1 + n, "files_unchecked": [],
            "allow_unchecked_containers": False, "unchecked_allowed": 0, "files_unchecked_allowed": [], "errors": [],
            "leaked_private_keys": [], "private_keys_waived": waived, "private_key_waiver_problems": [],
            "private_key_waivers_unused": []}


def test_t3_gate_names_waived_private_keys(tmp_path: Path, capsys) -> None:
    report = i2._evaluate(tmp_path, ship=_ship_with_keys(2))
    assert report["ship_check_private_keys_waived"] == 2, report
    notes = [a for a in report["advisory_warnings"] if a.get("reason") == "private_keys_waived"]
    assert len(notes) == 1 and notes[0]["category"] == "ship_hygiene"
    assert [f["file"] for f in notes[0]["detail"]["files"]] == ["k/test0.pem", "k/test1.pem"]
    assert report["summary"]["hard_breaches"] == 0 and report["scan_errors"] == []
    assert i2._enforce(tmp_path, report, "hard") == 0
    out = capsys.readouterr().out
    assert "SHIP_CHECK_PRIVATE_KEYS_WAIVED: 2 shipped private key(s)" in out and "SBOM_GATE_PASS" in out, out
    assert evaluate_gate.keys_waived_text(report).startswith("SHIP_CHECK_PRIVATE_KEYS_WAIVED: 2 ")
    assert "k/test0.pem (ticket SEC-1, expires 2027-02-01)" in evaluate_gate.keys_waived_text(report)


def test_t3_gate_without_waived_keys_has_zero_and_no_notice(tmp_path: Path) -> None:
    report = i2._evaluate(tmp_path, ship=_ship_with_keys(0))
    assert report["ship_check_private_keys_waived"] == 0
    assert not [a for a in report["advisory_warnings"] if a.get("reason") == "private_keys_waived"]
    assert i2._evaluate(tmp_path, ship=None)["ship_check_private_keys_waived"] is None
    legacy = _ship_with_keys(0)
    for key in ("private_keys_waived", "private_key_waiver_problems", "private_key_waivers_unused", "leaked_private_keys"):
        legacy.pop(key)
    assert i2._evaluate(tmp_path, ship=legacy)["ship_check_private_keys_waived"] == 0, "older writer: nothing waived"


@pytest.mark.parametrize(("mutate", "needle"), [
    (lambda s: s.__setitem__("private_keys_waived", "x"), "'private_keys_waived' must be an array"),
    (lambda s: s["private_keys_waived"][0].pop("ticket"), "lacks ticket"),
    (lambda s: s.__setitem__("leaked_private_keys", ["k/test0.pem"]), "both list"),
    (lambda s: s.__setitem__("private_key_waiver_problems", [{"file": "k/x.pem"}]), "status 'pass' but"),
])
def test_t3_gate_refuses_an_unusable_key_waiver_record(tmp_path: Path, mutate, needle: str) -> None:
    ship = _ship_with_keys(1)
    mutate(ship)
    report = i2._evaluate(tmp_path, ship=ship)
    assert report["scan_failed"] and any(needle in e for e in report["scan_errors"]), report["scan_errors"]


def _drop_key_notice(r: dict[str, Any]) -> None:
    r["advisory_warnings"] = [a for a in r["advisory_warnings"] if a.get("reason") != "private_keys_waived"]
    r["summary"]["advisory_warnings"] = len(r["advisory_warnings"])


def _shrink_key_files(r: dict[str, Any]) -> None:
    note = next(a for a in r["advisory_warnings"] if a.get("reason") == "private_keys_waived")
    note["detail"]["files"] = note["detail"]["files"][:1]


@pytest.mark.parametrize(("mutate", "needle"), [
    (lambda r: r.__setitem__("ship_check_private_keys_waived", 0), "ship_check_private_keys_waived"),
    (_drop_key_notice, "ship_check_private_keys_waived"),
    (lambda r: r.__setitem__("ship_check_private_keys_waived", 5), "ship_check_private_keys_waived"),
    (_shrink_key_files, "ship_check_private_keys_waived"),
    (lambda r: r.__setitem__("ship_check_private_keys_waived", "2"), "'ship_check_private_keys_waived' must be"),
    (lambda r: r.pop("ship_check_private_keys_waived"), "'ship_check_private_keys_waived' is missing"),
])
@pytest.mark.parametrize("mode", ["hard", "soft"])
def test_t3_enforce_refuses_a_contradicting_key_notice(tmp_path: Path, mutate, needle: str, mode: str, capsys) -> None:
    report = i2._evaluate(tmp_path, ship=_ship_with_keys(2))
    mutate(report)
    assert i2._enforce(tmp_path, report, mode) == 2
    err = capsys.readouterr().err
    assert "FATAL_GATE_REPORT_INVALID" in err and needle in err, err


def test_t3_reason_strings_and_required_field_are_bound() -> None:
    assert evaluate_gate.SHIP_KEYS_WAIVED_REASON == enforce_gate.SHIP_KEYS_WAIVED_REASON == "private_keys_waived"
    assert enforce_gate._REQUIRED_REPORT_FIELDS["ship_check_private_keys_waived"] == "count_or_null"


def test_t3_end_to_end_hygiene_with_a_waived_key_shows_up_in_the_gate(tmp_path: Path) -> None:
    """Naht Schreiber -> Gate: ein ausgelieferter Schluessel, der nur per Ausnahme durchgeht, steht im Gate-Bericht."""
    rel = "vendor/pkg/tests/test_key.pem"
    entry = {"path": rel, "sha256": hashlib.sha256(hyg.KEY).hexdigest(), "justification": "test key of a test suite",
             "ticket": "SEC-1", "approver": "security-lead", "created_at": "2026-11-01", "expires_at": "2027-02-01"}
    man = hyg._manifest(extra={"waivers": {"security_vex": [], "licenses": [], "operational_risks": [],
                                           "shipped_private_keys": [entry]}})
    repo = hyg._repo(tmp_path, man)
    (repo / "dist" / "vendor" / "pkg" / "tests").mkdir(parents=True)
    (repo / "dist" / rel).write_bytes(hyg.KEY)
    proc, _ = hyg._run(repo, "--today", "2026-11-30")
    assert proc.returncode == 0, hyg._all_text(proc)
    ship = repo.parent / "ship_check.json"
    gate_man = _write(tmp_path / "gate_manifest.json", i2._manifest())
    grype = _write(tmp_path / "grype.json", i2.GRYPE_CLEAN)
    ev = _run("evaluate_gate.py", "--manifest", gate_man, "--grype", grype, "--ship-check", ship, "--out-vex",
              tmp_path / "v.json", "--out-report", tmp_path / "r.json", "--today", "2026-11-30")
    assert ev.returncode == 0, ev.stderr
    assert "SHIP_CHECK_PRIVATE_KEYS_WAIVED: 1 shipped private key(s)" in ev.stdout and rel in ev.stdout, ev.stdout
    assert _load(tmp_path / "r.json")["ship_check_private_keys_waived"] == 1
    en = _run("enforce_gate.py", "--report", tmp_path / "r.json", "--mode", "hard")
    assert en.returncode == 0, en.stdout + en.stderr
    assert "SHIP_CHECK_PRIVATE_KEYS_WAIVED: 1" in en.stdout and "SBOM_GATE_PASS" in en.stdout, en.stdout


# ----------------------------------------------------------------------------------------------
# 4  Ordnerschreibweise: eine Lesart in Hygiene, compile_exclusions, generate_subsystem_sboms
# ----------------------------------------------------------------------------------------------

_DIR_FORMS = ["legacy", "legacy/", "old/sdk", "tools/**", "**/*.pdb", "docs/x?.md"]


def _entry(glob: str) -> dict[str, Any]:
    return {"glob": glob, "reason": "UNMAINTAINED_LEGACY_NOT_SHIPPED", "ticket": "T-1", "owner": "team",
            "review_date": "2099-01-01", "verify_not_shipped": True}


def test_t4_three_readers_expand_a_directory_glob_alike(tmp_path: Path) -> None:
    for glob in _DIR_FORMS:
        manifest = {"exclude_paths": [_entry(glob)]}
        hygiene = set(vsh.collect_legacy_globs(manifest))
        compiled = set(compile_exclusions.collect_merged_exclusions(manifest)) - set(
            sbom_common.collect_manifest_exclude_globs({}))
        man_path = _write(tmp_path / f"m{_DIR_FORMS.index(glob)}.json", manifest)
        dispatched = set(gss._collect_exclude_globs(man_path)) - set(sbom_common.collect_manifest_exclude_globs({}))
        assert hygiene == compiled == dispatched == set(sbom_common.expand_dir_glob(glob)), (glob, hygiene, compiled,
                                                                                            dispatched)
    assert sbom_common.expand_dir_glob("legacy") == ["legacy", "legacy/**"]
    assert sbom_common.expand_dir_glob("legacy/") == ["legacy/**"]
    assert sbom_common.expand_dir_glob("**/*.pdb") == ["**/*.pdb"]


@pytest.mark.parametrize("glob", ["legacy", "legacy/"])
def test_t4_directory_written_without_wildcard_is_excluded_from_generation(tmp_path: Path, glob: str) -> None:
    repo = tmp_path / "repo"
    (repo / "legacy" / "old_ui").mkdir(parents=True)
    (repo / "legacy" / "old_ui" / "pom.xml").write_text("<project/>", encoding="utf-8")
    (repo / "app").mkdir()
    (repo / "app" / "pom.xml").write_text("<project/>", encoding="utf-8")
    man = _write(tmp_path / "manifest.json", {"exclude_paths": [_entry(glob)]})
    summary = gss.dispatch_subsystems(repo, tmp_path / "cfg", tmp_path / "out", manifest_path=man, dry_run=True)
    roots = {j["rel_root"] for j in summary["jobs"] if j["role"] == "ecosystem_generator"}
    assert roots == {"app"}, roots
    out = tmp_path / "cfg2"
    compile_exclusions.compile_configs(_load(man), out, today=__import__("datetime").date(2026, 11, 30))
    syft = (out / "syft_exclude_globs.txt").read_text(encoding="utf-8").splitlines()
    assert "./legacy/**" in syft, syft


# ----------------------------------------------------------------------------------------------
# 5  Geheimnisse in Build-Parametern: gemeinsame Erkennung nach Name und Wert
# ----------------------------------------------------------------------------------------------

_VALUE_CANARIES = [
    "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",  # GitHub-Token-Form
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.ZmFrZS1zaWduYXR1cmU",  # JWT-Form
    "npm_" + "FAKEFAKEFAKEFAKEFAKEFAKE1234",
    "https://hooks.slack.com/services/TFAKE/BFAKE/fakefakefakefake",
    "Bearer fake.token.value-123",
    "-----BEGIN OPENSSH PRIVATE KEY-----TESTONLY-----END OPENSSH PRIVATE KEY-----",
]


@pytest.mark.parametrize("value", _VALUE_CANARIES)
def test_t5_allowed_parameter_value_in_secret_form_is_redacted(value: str) -> None:
    assert bom_api._sanitize_param_value("SOME_SETTING", value) == bom_api.PARAM_VALUE_REDACTED, value


@pytest.mark.parametrize("name", ["X_AUTH_HEADER", "DEPLOY_SIGNATURE", "REGISTRY_COOKIE", "MY_BEARER", "DB_PWD_FILE",
                                  "AuthTokenFile"])
def test_t5_secret_names_of_the_shared_rule_are_redacted(name: str) -> None:
    assert de.is_secret_name(name)
    assert bom_api._is_sensitive_param_key(name, "plain-value")


def test_t5_seam_params_json_to_sbom_with_name_and_value_canaries(tmp_path: Path) -> None:
    params = {"BUILD_TOKEN_FILE": "fake-name-canary-1", "X_AUTH_HEADER": "fake-name-canary-2",
              "NOTE": _VALUE_CANARIES[0], "WEBHOOK": _VALUE_CANARIES[3], "BRANCH": "main"}
    src = _write(tmp_path / "bom.json", {"project": "Alpha", "build_number": "100", "name": "Alpha", "version": "1.0.0",
                                         "dependencies": [{"name": "mid-lib", "version": "2.0.0"}]})
    pfile = _write(tmp_path / "params.json", params)
    out = tmp_path / "o.json"
    proc = _run("build_bom_api_to_cdx.py", "--in", src, "--out", out, "--params-json", pfile, "--param-allow", *params)
    assert proc.returncode == 0, proc.stderr
    text = out.read_text(encoding="utf-8")
    for secret in ("fake-name-canary-1", "fake-name-canary-2", _VALUE_CANARIES[0], "fakefakefakefake"):
        assert secret not in text, secret
    props = {p["name"]: p["value"] for p in _load(out)["metadata"]["properties"] if p["name"].startswith("ci:param:")}
    assert props["ci:param:BRANCH"] == "main"
    assert props["ci:param:NOTE"] == props["ci:param:WEBHOOK"] == bom_api.PARAM_VALUE_REDACTED


# ----------------------------------------------------------------------------------------------
# 6  SBOM_EXTRA_EXCLUDE_GLOBS beim Einzelaufruf sichtbar
# ----------------------------------------------------------------------------------------------


def _extra_env(globs: str) -> dict[str, str]:
    env = _minimal_env()
    env["SBOM_EXTRA_EXCLUDE_GLOBS"] = globs
    return env


def test_t6_lfs_scan_names_and_records_extra_globs(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "hidden").mkdir(parents=True)
    (repo / "hidden" / "a.dll").write_bytes(b"MZ" + b"\x00" * 64)
    (repo / "hidden" / "b.dll").write_bytes(b"MZ" + b"\x01" * 64)
    (repo / "kept.dll").write_bytes(b"MZ" + b"\x02" * 64)
    out = tmp_path / "lfs.json"
    proc = _run("scan_lfs_and_staging.py", "--repo-root", repo, "--out", out, env=_extra_env("hidden/**"))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    used = [ln for ln in proc.stderr.splitlines() if ln.startswith("SBOM_EXTRA_EXCLUDE_GLOBS_USED:")]
    excluded = [ln for ln in proc.stderr.splitlines() if ln.startswith("SBOM_EXTRA_EXCLUDE_GLOBS_EXCLUDED:")]
    assert len(used) == 1 and "'hidden/**'" in used[0] and "scan_lfs_and_staging.py" in used[0], proc.stderr
    assert len(excluded) == 1 and excluded[0].startswith("SBOM_EXTRA_EXCLUDE_GLOBS_EXCLUDED: 2 path(s)"), proc.stderr
    props = {p["name"]: p["value"] for p in _load(out)["metadata"]["properties"]}
    assert json.loads(props[sbom_common.EXTRA_EXCLUDE_PROPERTY]) == ["hidden/**"]
    assert props[sbom_common.EXTRA_EXCLUDE_PROPERTY + ":excluded"] == "2"
    # ohne Variable: keine Zeile, kein Property
    proc = _run("scan_lfs_and_staging.py", "--repo-root", repo, "--out", out, env=_extra_env(""))
    assert "SBOM_EXTRA_EXCLUDE_GLOBS_USED" not in proc.stderr
    assert sbom_common.EXTRA_EXCLUDE_PROPERTY not in {p["name"] for p in _load(out)["metadata"]["properties"]}


def test_t6_generator_hygiene_and_compile_record_extra_globs(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "hidden").mkdir(parents=True)
    (repo / "hidden" / "pom.xml").write_text("<project/>", encoding="utf-8")
    (repo / "pom.xml").write_text("<project/>", encoding="utf-8")
    env = _extra_env("hidden/**;other/**")
    proc = _run("generate_subsystem_sboms.py", "--repo-root", repo, "--config-dir", tmp_path / "cfg", "--out-dir",
                tmp_path / "out", "--dry-run", env=env)
    assert proc.returncode == 0, proc.stderr
    assert re.search(r"^SBOM_EXTRA_EXCLUDE_GLOBS_USED: 2 glob\(s\) .*'hidden/\*\*', 'other/\*\*'", proc.stderr, re.M), proc.stderr
    assert re.search(r"^SBOM_EXTRA_EXCLUDE_GLOBS_EXCLUDED: 1 path\(s\) ", proc.stderr, re.M), proc.stderr
    summary = _load(tmp_path / "out" / "dispatch_summary.json")
    assert summary["extra_exclude_globs"] == ["hidden/**", "other/**"] and summary["extra_excluded_marker_files"] == 1
    man = _write(tmp_path / "m.json", {"exclude_paths": []})
    comp = _run("compile_exclusions.py", "--manifest", man, "--out-dir", tmp_path / "cfg3", env=env)
    assert comp.returncode == 0 and "SBOM_EXTRA_EXCLUDE_GLOBS_USED: 2 glob(s)" in comp.stderr, comp.stderr
    assert "# SBOM_EXTRA_EXCLUDE_GLOBS (environment, not the manifest): hidden/**, other/**" in (
        tmp_path / "cfg3" / ".syft.yaml").read_text(encoding="utf-8")
    hrepo = hyg._repo(tmp_path / "h")
    out = tmp_path / "ship.json"
    hp = _run("verify_ship_hygiene.py", "--manifest", hrepo / ".sbom" / "manifest.json", "--dist-dir", hrepo / "dist",
              "--out", out, "--repo-root", hrepo, env=_extra_env("src/**"))
    assert "SBOM_EXTRA_EXCLUDE_GLOBS_USED: 1 glob(s)" in hp.stderr, hp.stderr
    assert _load(out)["extra_exclude_globs"] == ["src/**"]


# ----------------------------------------------------------------------------------------------
# 7  Nachtraege: evidence.licenses, Legacy-benannte Verzeichnisse, die der Build nutzt
# ----------------------------------------------------------------------------------------------


def test_t7_merge_never_mixes_evidence_license_forms() -> None:
    root = {"bom-ref": "R", "type": "application", "name": "s", "version": "1", "purl": "pkg:generic/s@1"}
    a = _lic_comp("lib", [{"license": {"id": "MIT"}}], evidence={"licenses": [{"license": {"name": "seen in header"}}]})
    b = _lic_comp("lib", [{"license": {"id": "MIT"}}], evidence={"licenses": [{"expression": "BSD-3-Clause OR MIT"}]})
    parts = [{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {"component": dict(root)},
              "components": [a]},
             {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
              "metadata": {"component": dict(root, **{"bom-ref": "R2"})}, "components": [b]}]
    merged = merge_sboms.merge_cyclonedx_boms(parts, product_name="GateApp", product_version="1")
    lib = next(x for x in merged["components"] if x["name"] == "lib")
    ev = lib["evidence"]["licenses"]
    assert sbom_common.license_form_ok(ev), ev
    names = json.dumps(ev)
    assert "seen in header" in names and "BSD-3-Clause OR MIT" in names, "nothing observed is lost"


def test_t7_merge_moves_names_into_valid_evidence_next_to_an_existing_expression() -> None:
    comp = {"name": "x", "licenses": [{"license": {"id": "LicenseRef-A"}}],
            "evidence": {"licenses": [{"expression": "MIT"}]}}
    moved = merge_sboms._merge_licenses(comp, [{"license": {"name": "some free text"}}])
    assert moved == 1 and comp["licenses"] == [{"expression": "LicenseRef-A"}]
    assert sbom_common.license_form_ok(comp["evidence"]["licenses"]), comp["evidence"]
    assert "some free text" in json.dumps(comp["evidence"]), "the moved name is kept, not dropped"


def test_t7_verify_checks_evidence_licenses(tmp_path: Path) -> None:
    bad = _lic_comp("a", [{"license": {"id": "MIT"}}],
                    evidence={"licenses": [{"license": {"name": "x"}}, {"expression": "MIT"}]})
    proc = hier._verify(tmp_path, hier._sbom([bad]))
    assert proc.returncode == 1, proc.stdout[-1500:]
    assert "evidence: licenses carries an expression next to license entries" in proc.stdout + proc.stderr
    ok = _lic_comp("a", [{"license": {"id": "MIT"}}], evidence={"licenses": [{"license": {"name": "x"}}]})
    assert hier._verify(tmp_path, hier._sbom([ok])).returncode == 0


def test_t7_build_referenced_legacy_directory_is_not_skipped_by_its_name(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "legacy" / "core").mkdir(parents=True)
    (repo / "legacy" / "core" / "CMakeLists.txt").write_text("add_library(core core.c)" + LF, encoding="utf-8")
    (repo / "legacy" / "core" / "conanfile.txt").write_text("[requires]" + LF + "zlib/1.3" + LF, encoding="utf-8")
    (repo / "archive" / "old").mkdir(parents=True)
    (repo / "archive" / "old" / "conanfile.txt").write_text("[requires]" + LF, encoding="utf-8")
    (repo / "CMakeLists.txt").write_text("add_subdirectory(legacy/core)" + LF, encoding="utf-8")
    caps = de.discover(repo)
    conan_files = caps["ecosystems"].get("cpp_conan", {}).get("files", [])
    assert "legacy/core/conanfile.txt" in conan_files, caps["ecosystems"]
    assert "archive/old/conanfile.txt" not in conan_files
    assert caps["skipped_legacy_named_files"] == ["archive/old/conanfile.txt"], caps["skipped_legacy_named_files"]
    # vendor/test names bleiben namensbasiert uebersprungen (Entscheidung), auch wenn der Build sie nennt
    assert de._is_non_primary_rel_path("tests/x/package.json", ["tests/x"]) is True
    assert de._is_non_primary_rel_path("legacy/core/package.json", ["legacy/core"]) is False
    assert de._is_non_primary_rel_path("legacy/core/package.json") is True


def test_t7_dispatcher_names_skipped_legacy_files(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "archive" / "old").mkdir(parents=True)
    (repo / "archive" / "old" / "pom.xml").write_text("<project/>", encoding="utf-8")
    (repo / "pom.xml").write_text("<project/>", encoding="utf-8")
    proc = _run("generate_subsystem_sboms.py", "--repo-root", repo, "--config-dir", tmp_path / "cfg", "--out-dir",
                tmp_path / "out", "--dry-run", env=_minimal_env())
    assert proc.returncode == 0, proc.stderr
    assert "ECOSYSTEM_FILES_SKIPPED: 1 ecosystem file(s) under legacy-named directories" in proc.stderr, proc.stderr
    assert "archive/old/pom.xml" in proc.stderr
    assert _load(tmp_path / "out" / "dispatch_summary.json")["skipped_legacy_named_files"] == ["archive/old/pom.xml"]


# ----------------------------------------------------------------------------------------------
# Zusatztests fuer die Mutationsprobe (Naehte, die die Szenarien oben nicht einzeln treffen)
# ----------------------------------------------------------------------------------------------


def test_m_generator_children_get_a_path_without_repo_entries(tmp_path: Path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    (repo / "tools").mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    monkeypatch.setenv("PATH", os.pathsep.join([str(repo / "tools"), ".", str(outside)]))
    monkeypatch.setattr(gss, "_UNTRUSTED_ROOTS", [str(repo)])
    env = gss._child_env()
    path_key = next(k for k in env if k.upper() == "PATH")
    assert env[path_key].split(os.pathsep) == [str(outside)], env[path_key]
    assert env["NoDefaultCurrentDirectoryInExePath"] == "1"


def test_m_ingest_normalises_supplier_license_forms() -> None:
    import ingest_upstream_sboms as ing

    assert ing._normalize_licenses([{"license": {"id": "Apache2", "url": "https://example.invalid/l"}}]) == [
        {"license": {"name": "Apache2", "url": "https://example.invalid/l"}}]
    assert ing._normalize_licenses([{"license": {"id": UNKNOWN_TO_CDX}}]) == [{"expression": UNKNOWN_TO_CDX}]
    assert ing._normalize_licenses([{"expression": "MIT"}, {"license": {"id": "BSD-3-Clause"}}]) == [
        {"license": {"id": "MIT"}}, {"license": {"id": "BSD-3-Clause"}}]
    assert ing._format_spdx_license("Apache2", None) == [{"license": {"name": "Apache2"}}]
    assert ing._format_spdx_license(UNKNOWN_TO_CDX, None) == [{"expression": UNKNOWN_TO_CDX}]
    assert ing._format_spdx_license("MIT", None) == [{"license": {"id": "MIT"}}]


def test_m_enrich_normalises_licenses_of_parts_that_bypassed_merge(tmp_path: Path) -> None:
    """cyclonedx-cli merge --hierarchical laesst merge_sboms.py aus: enrich bringt die Lizenzform selbst in Ordnung."""
    sbom = hier._sbom([_lic_comp("a", [{"license": {"id": "Apache2"}}]),
                       _lic_comp("b", [{"license": {"id": "LicenseRef-X"}}, {"license": {"id": "MIT"}}])])
    man = hier._manifest()
    man["waivers"]["licenses"] = [{"component": "c", "purl_prefix": "pkg:pypi/c", "concluded_license": "Apache2",
                                   "ticket": "LIC-1", "approver": "legal", "expires_at": "2099-01-01",
                                   "justification": "curated"}]
    sbom["components"].append(_lic_comp("c", [{"license": {"id": "MIT"}}]))
    out = tmp_path / "o.json"
    proc = _run("enrich_sbom.py", "--in", _write(tmp_path / "in.json", sbom), "--manifest", _write(tmp_path / "m.json", man),
                "--out", out, "--version", "2.0.0")
    assert proc.returncode == 0, proc.stderr
    by = {c["name"]: c["licenses"] for c in _load(out)["components"]}
    assert by["a"] == [{"license": {"name": "Apache2"}}]
    assert by["b"] == [{"expression": "LicenseRef-X AND MIT"}]
    assert by["c"] == [{"license": {"name": "Apache2"}}], "a curated 'Apache2' is a name, not an SPDX expression"


def test_m_gate_dedup_treats_both_spellings_as_one_finding() -> None:
    base = {"id": "CVE-2026-0002", "severity": "high", "component": "toml", "version": "1.0+b", "source": "grype"}
    out = evaluate_gate._deduplicate_vulns([dict(base, purl="pkg:cargo/toml@1.0+b"),
                                            dict(base, purl="pkg:cargo/toml@1.0%2Bb", source="trivy")])
    assert len(out) == 1, out


@pytest.mark.parametrize("reader", ["lfs", "vendored", "ingest"])
def test_m_sibling_readers_expand_a_directory_glob_too(reader: str) -> None:
    import detect_vendored_headers
    import ingest_upstream_sboms
    import scan_lfs_and_staging

    manifest = {"exclude_paths": [{"glob": "legacy"}],
                "excluded_dependencies": [{"name": "x", "path_globs": ["third/x/"]}]}
    globs = {"lfs": lambda: scan_lfs_and_staging._build_exclusion_rules(manifest)[0],
             "vendored": lambda: detect_vendored_headers._build_exclusion_rules(manifest)[0],
             "ingest": lambda: ingest_upstream_sboms._extract_exclusions_and_product(manifest)[0]}[reader]()
    assert {"legacy", "legacy/**", "third/x/**"} <= set(globs), globs
    assert sbom_common.matches_any_glob("legacy/sub/a.dll", globs)


def test_m_merge_evidence_union_itself_is_schema_valid() -> None:
    """Die Schlusskorrektur in merge_cyclonedx_boms darf den Fehler von _merge_evidence nicht verdecken."""
    existing = {"licenses": [{"license": {"name": "seen in header"}}], "copyright": [{"text": "(c) A"}]}
    merge_sboms._merge_evidence(existing, {"licenses": [{"expression": "BSD-3-Clause OR MIT"}],
                                           "copyright": [{"text": "(c) B"}]})
    assert sbom_common.license_form_ok(existing["licenses"]), existing["licenses"]
    assert "BSD-3-Clause OR MIT" in json.dumps(existing["licenses"]) and "seen in header" in json.dumps(existing)
    assert [c["text"] for c in existing["copyright"]] == ["(c) A", "(c) B"]
