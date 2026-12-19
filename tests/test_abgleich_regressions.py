"""Regressions found while comparing kit output with real project SBOMs (abgleich 2026-11-28)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import generate_subsystem_sboms as gss  # noqa: E402

_SYFT_ONLY = {
    "conan_graph_to_cdx.py": {"available": False, "path": None, "conan_exe": None, "conan_major": 0},
    "cdxgen": {"available": False, "path": None},
    "dotnet-cyclonedx": {"available": False, "path": None, "dotnet_exe": None},
    "cyclonedx-npm": {"available": False, "path": None, "via_npx": False},
    "cyclonedx-py": {"available": False, "path": None, "version": ""},
    "cyclonedx-gomod": {"available": False, "path": None},
    "cargo-cyclonedx": {"available": False, "path": None, "cargo_exe": None},
    "syft": {"available": True, "path": "syft"},
}


def _repo(tmp_path: Path) -> tuple[Path, Path, Path]:
    repo = tmp_path / "repo"
    (repo / "bridge").mkdir(parents=True)
    (repo / "requirements.txt").write_text("requests==2.32.0\n", encoding="utf-8")
    (repo / "bridge" / "go.mod").write_text("module example.com/b\ngo 1.23\n", encoding="utf-8")
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / ".syft.yaml").write_text("exclude: []\n", encoding="utf-8")
    return repo, cfg, tmp_path / "parts"


def _out_of(cmd: list[str]) -> Path:
    return Path(cmd[cmd.index("-o") + 1].split("=", 1)[1])


def test_generator_timeout_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SBOMKIT_GENERATOR_TIMEOUT", raising=False)
    assert gss._generator_timeout() == 1800
    monkeypatch.setenv("SBOMKIT_GENERATOR_TIMEOUT", "7")
    assert gss._generator_timeout() == 7
    monkeypatch.setenv("SBOMKIT_GENERATOR_TIMEOUT", "abc")
    assert gss._generator_timeout() == 1800


def test_execute_command_uses_configured_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict = {}

    def fake_run(cmd, **kw):
        seen.update(kw)
        raise gss.subprocess.TimeoutExpired(cmd, kw.get("timeout"))

    monkeypatch.setenv("SBOMKIT_GENERATOR_TIMEOUT", "4321")
    monkeypatch.setattr(gss.subprocess, "run", fake_run)
    res = gss._execute_command(["syft"], tmp_path)
    assert seen["timeout"] == 4321
    assert res["returncode"] == -1 and "4321" in res["stderr_tail"]


def test_root_syft_ecosystem_job_not_scanned_twice(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, cfg, parts = _repo(tmp_path)
    monkeypatch.setattr(gss, "_probe_generator_availability", lambda conan_graph=None: _SYFT_ONLY)
    scanned: list[str] = []

    def fake(cmd: list[str], cwd: Path) -> dict:
        scanned.append(cmd[2])
        # CR-E01: a part needs >= 1 component to count as "completed" (0 components = status "empty")
        _out_of(cmd).write_text('{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"requests"}]}', encoding="utf-8")
        return {"returncode": 0, "stdout_tail": "", "stderr_tail": ""}

    monkeypatch.setattr(gss, "_execute_command", fake)
    summary = gss.dispatch_subsystems(repo, cfg, parts, allow_syft_fallback=True)
    root_dir = f"dir:{repo.resolve()}"
    # exactly one Syft scan: the whole-repo fallback; no root duplicate, no subtree re-scan
    assert scanned == [root_dir], scanned
    by_eco = {j["ecosystem"]: j["status"] for j in summary["jobs"]}
    assert by_eco["python"] == "covered_by_fallback"
    assert by_eco["go"] == "covered_by_fallback"
    assert by_eco["fallback_dir_scan"] == "completed"
    assert not [j for j in summary["jobs"] if j["status"] == "failed"]


def test_native_generator_job_still_runs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, cfg, parts = _repo(tmp_path)
    avail = {k: dict(v) for k, v in _SYFT_ONLY.items()}
    avail["cyclonedx-gomod"] = {"available": True, "path": "cyclonedx-gomod"}
    monkeypatch.setattr(gss, "_probe_generator_availability", lambda conan_graph=None: avail)
    ran: list[str] = []

    def fake(cmd: list[str], cwd: Path) -> dict:
        ran.append(cmd[0])
        out = Path(cmd[cmd.index("-output") + 1]) if "-output" in cmd else _out_of(cmd)
        # CR-E01: a part needs >= 1 component to count as "completed"
        out.write_text('{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"x"}]}', encoding="utf-8")
        return {"returncode": 0, "stdout_tail": "", "stderr_tail": ""}

    monkeypatch.setattr(gss, "_execute_command", fake)
    summary = gss.dispatch_subsystems(repo, cfg, parts, allow_syft_fallback=True)
    by_eco = {j["ecosystem"]: j["status"] for j in summary["jobs"]}
    assert by_eco["go"] == "completed" and "cyclonedx-gomod" in ran


def test_enrich_turns_windows_syft_path_names_into_names(tmp_path: Path) -> None:
    import enrich_sbom
    import sbom_common

    manifest = sbom_common.load_manifest(KIT_ROOT / "examples" / "demo-polyglot-repo" / ".sbom" / "manifest.json")
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "root", "name": "x", "version": "1"}},
        "components": [
            # observed in modscraper (syft 1.45.1, pe-binary-package-cataloger, Windows dir: scan)
            {"type": "application", "bom-ref": "b1", "name": "\\go_sync_bridge\\go_sync_bridge", "version": "UNKNOWN",
             "properties": [{"name": "syft:location:0:path", "value": "\\go_sync_bridge\\go_sync_bridge.exe"}]},
            {"type": "library", "bom-ref": "pkg:npm/a@1", "name": "a", "version": "1", "purl": "pkg:npm/a@1"},
        ],
        "dependencies": [],
    }
    # CR-M04: the demo manifest's version_source does not exist under tmp_path; that is no longer a silent 0.0.0
    out = enrich_sbom.enrich_cyclonedx(bom, manifest, scan_root=tmp_path, version_override="1")
    b = next(c for c in out["components"] if c["bom-ref"] == "b1")
    assert b["name"] == "go_sync_bridge"
    assert "%5C" not in b["purl"] and "\\" not in b["purl"]
    props = {p["name"]: p["value"] for p in b["properties"]}
    assert props["bsi:component:filename"] == "go_sync_bridge/go_sync_bridge.exe"


def test_auto_manifest_never_excludes_a_virtualenv_of_any_name(tmp_path: Path) -> None:
    """Python project with two virtual environments (abgleich 2026-11-28): '.venv-mp1' was excluded as UNREFERENCED_SOURCE_DIR, '.venv' was not."""
    import analyze_ci_build

    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "setup.py").write_text("from setuptools import setup\nsetup(name='p', version='1.0')\n", encoding="utf-8")
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    venv = repo / ".venv-mp1"
    site = venv / "Lib" / "site-packages"
    # C sources + tests + 'legacy' inside the venv: each one used to become an exclusion
    (site / "pip" / "_internal" / "resolution" / "legacy").mkdir(parents=True)
    (site / "pip" / "_internal" / "resolution" / "legacy" / "resolver.py").write_text("", encoding="utf-8")
    (site / "certifi" / "tests").mkdir(parents=True)
    (site / "certifi" / "tests" / "test_x.py").write_text("", encoding="utf-8")
    (site / "msgpack" / "src").mkdir(parents=True)
    (site / "msgpack" / "src" / "unpack.h").write_text("/* c */\n", encoding="utf-8")
    (venv / "pyvenv.cfg").write_text("home = C:\\Python\n", encoding="utf-8")

    analysis = analyze_ci_build.analyze_repo(repo)
    manifest = analyze_ci_build.build_auto_manifest(analysis)
    globs = [e["glob"] for e in manifest["exclude_paths"]] + list(manifest.get("test_paths", []))
    assert not [g for g in globs if g.startswith(".venv-mp1")], globs


def test_version_source_is_never_taken_from_inside_a_virtualenv(tmp_path: Path) -> None:
    import analyze_ci_build

    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "main.py").write_text("print(1)\n", encoding="utf-8")
    venv = repo / "env-prod"
    (venv / "Lib" / "site-packages" / "nodeish").mkdir(parents=True)
    (venv / "Lib" / "site-packages" / "nodeish" / "package.json").write_text('{"name":"x","version":"9.9.9"}', encoding="utf-8")
    (venv / "pyvenv.cfg").write_text("home = C:\\Python\n", encoding="utf-8")
    src = analyze_ci_build.analyze_repo(repo).get("detected_version_source") or ""
    assert not src.startswith("env-prod"), src


def test_is_virtualenv_dir(tmp_path: Path) -> None:
    import sbom_common

    (tmp_path / "v").mkdir()
    assert not sbom_common.is_virtualenv_dir(tmp_path / "v")
    (tmp_path / "v" / "pyvenv.cfg").write_text("", encoding="utf-8")
    assert sbom_common.is_virtualenv_dir(tmp_path / "v")
    assert not sbom_common.is_virtualenv_dir(tmp_path / "missing")


def _unreal_repo(root: Path, assoc: str = "5.8") -> Path:
    import json as _json

    repo = root / "ue"
    (repo / "Source" / "Game").mkdir(parents=True)
    (repo / "Intermediate" / "Junk").mkdir(parents=True)
    (repo / "Game.uproject").write_text(_json.dumps({
        "FileVersion": 3, "EngineAssociation": assoc,
        "Modules": [{"Name": "Game", "Type": "Runtime", "AdditionalDependencies": ["Engine", "UMG"]}],
        "Plugins": [{"Name": "PythonScriptPlugin", "Enabled": True}, {"Name": "Off", "Enabled": False}],
    }), encoding="utf-8")
    (repo / "Source" / "Game" / "Game.Build.cs").write_text(
        'PublicDependencyModuleNames.AddRange(new string[] { "Core", "Engine", "GameShared" });\n'
        '// PrivateDependencyModuleNames.Add("Commented");\n'
        'PrivateDependencyModuleNames.Add("Slate");\n', encoding="utf-8")
    (repo / "Source" / "GameShared.Build.cs").write_text("// own module\n", encoding="utf-8")
    (repo / "Intermediate" / "Junk" / "X.Build.cs").write_text('PublicDependencyModuleNames.Add("Generated");', encoding="utf-8")
    return repo


def test_unreal_reader_declares_what_the_project_declares(tmp_path: Path) -> None:
    import unreal_project_to_cdx as ue

    info = ue.read_project(_unreal_repo(tmp_path))
    assert info["engine_version"] == "5.8", "patch level must not be invented"
    assert info["plugins"] == ["PythonScriptPlugin"]
    assert info["modules"] == ["Core", "Engine", "Slate", "UMG"]  # no own module, no comment, no Intermediate
    bom = ue.to_cyclonedx(info)
    refs = {c["bom-ref"] for c in bom["components"]}
    assert "pkg:generic/epicgames/unreal-engine@5.8" in refs
    assert "pkg:generic/unreal-plugin/PythonScriptPlugin@5.8" in refs
    assert len(refs) == len(bom["components"]) == 6
    assert ue.read_project(_unreal_repo(tmp_path / "g", assoc="{1A2B-GUID}"))["engine_version"] == "unknown"


def test_unreal_project_is_dispatched_to_the_builtin_reader(tmp_path: Path) -> None:
    import json as _json

    repo = _unreal_repo(tmp_path)
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / ".syft.yaml").write_text("exclude: []\n", encoding="utf-8")
    parts = tmp_path / "parts"
    summary = gss.dispatch_subsystems(repo, cfg, parts, allow_syft_fallback=True)
    job = next(j for j in summary["jobs"] if j["ecosystem"] == "unreal")
    assert job["status"] == "completed", job
    part = _json.loads((parts / "unreal.cdx.json").read_text(encoding="utf-8"))
    assert len(part["components"]) == 6


def test_cargo_relocation_merges_members_and_never_moves_project_files(tmp_path: Path) -> None:
    import json as _json

    ws = tmp_path / "ws"
    (ws / "crates" / "a").mkdir(parents=True)
    (ws / "target" / "x").mkdir(parents=True)
    stem = gss.CARGO_CDX_STEM

    def doc(root: str, comps: list[str]) -> str:
        return _json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5",
                            "metadata": {"component": {"bom-ref": root, "name": root, "version": "1"}},
                            "components": [{"bom-ref": c, "name": c, "purl": c} for c in comps],
                            "dependencies": [{"ref": root, "dependsOn": comps}]})

    (ws / f"{stem}.json").write_text(doc("ws-root", ["pkg:cargo/serde@1"]), encoding="utf-8")
    (ws / "crates" / "a" / f"{stem}.json").write_text(doc("crate-a", ["pkg:cargo/serde@1", "pkg:cargo/log@0.4"]), encoding="utf-8")
    (ws / "target" / "x" / f"{stem}.json").write_text(doc("junk", ["pkg:cargo/junk@9"]), encoding="utf-8")
    own = ws / "product.cdx.json"  # a project's own SBOM must stay where it is
    own.write_text("{}", encoding="utf-8")
    (ws / "bom.json").write_text("{}", encoding="utf-8")
    out = tmp_path / "parts" / "rust.cdx.json"
    gss._relocate_cargo_output(ws / "Cargo.toml", ws, out)
    merged = _json.loads(out.read_text(encoding="utf-8"))
    refs = sorted(c["bom-ref"] for c in merged["components"])
    assert refs == ["crate-a", "pkg:cargo/log@0.4", "pkg:cargo/serde@1"]
    assert own.is_file() and (ws / "bom.json").is_file()
    assert not (ws / f"{stem}.json").exists() and not (ws / "crates" / "a" / f"{stem}.json").exists()


def test_cargo_relocation_from_a_member_collects_the_whole_workspace(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    for m in ("a", "b"):
        (ws / "crates" / m).mkdir(parents=True)
        (ws / "crates" / m / "Cargo.toml").write_text(f'[package]\nname="{m}"\n', encoding="utf-8")
        (ws / "crates" / m / f"{gss.CARGO_CDX_STEM}.json").write_text(
            '{"bomFormat":"CycloneDX","metadata":{"component":{"bom-ref":"%s","name":"%s"}},"components":[]}' % (m, m),
            encoding="utf-8")
    (ws / "Cargo.toml").write_text('[workspace]\nmembers=["crates/a","crates/b"]\n', encoding="utf-8")
    out = tmp_path / "o.json"
    gss._relocate_cargo_output(ws / "crates" / "a" / "Cargo.toml", ws / "crates" / "a", out, stop_at=ws)
    assert not list(ws.rglob(f"{gss.CARGO_CDX_STEM}.json")), "sibling member output left behind"


def test_cargo_nested_workspace_is_its_own_root(tmp_path: Path) -> None:
    """Rust workspace project: manager/ is a separate workspace inside the repo workspace; it must not be 'covered'."""
    (tmp_path / "manager" / "core").mkdir(parents=True)
    (tmp_path / "Cargo.toml").write_text('[workspace]\nmembers=["crates/*"]\nexclude=["manager"]\n', encoding="utf-8")
    (tmp_path / "manager" / "Cargo.toml").write_text('[workspace]\nmembers=["core"]\n', encoding="utf-8")
    (tmp_path / "manager" / "core" / "Cargo.toml").write_text('[package]\nname="core"\n', encoding="utf-8")
    assert gss._cargo_workspace_root(tmp_path / "manager" / "Cargo.toml", tmp_path) == tmp_path / "manager"
    assert gss._cargo_workspace_root(tmp_path / "manager" / "core" / "Cargo.toml", tmp_path) == tmp_path / "manager"


def test_cargo_command_matches_real_cli(tmp_path: Path) -> None:
    avail = {"cargo-cyclonedx": {"available": True, "path": "cargo", "cargo_exe": "cargo", "spec_version": "1.5"}}
    cmd = gss._build_command(tool_id="cargo-cyclonedx", eco_id="rust", target_dir=tmp_path, marker_files=[],
                             config_dir=tmp_path, out_file=tmp_path / "o.json", availability=avail)
    assert "--output-pattern" not in cmd
    assert cmd[cmd.index("--spec-version") + 1] == "1.5"
    assert cmd[cmd.index("--override-filename") + 1] == gss.CARGO_CDX_STEM


def test_cargo_cyclonedx_real_tool_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Naht: the real cargo-cyclonedx must accept the kit's command line and yield a part."""
    import json as _json
    import shutil as _sh

    cargo = _sh.which("cargo")
    if not cargo or not gss._probe_version([cargo, "cyclonedx", "--version"]):
        pytest.skip("cargo-cyclonedx not installed")
    monkeypatch.setenv("CARGO_NET_OFFLINE", "true")
    repo = tmp_path / "r"
    (repo / "src").mkdir(parents=True)
    (repo / "Cargo.toml").write_text('[package]\nname = "kitprobe"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8")
    (repo / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    parts = tmp_path / "parts"
    summary = gss.dispatch_subsystems(repo, cfg, parts, allow_syft_fallback=False)
    job = next(j for j in summary["jobs"] if j["ecosystem"] == "rust")
    # The probe crate has no dependencies: 0 components. Its root (kitprobe 0.1.0 with a pkg:cargo purl, as the real
    # cargo-cyclonedx writes it) is a part root merge_sboms.py keeps as a component, so the part is not "empty"
    # (Gegenpruefung 2026-11-29 B3: dispatcher and merge count alike); count stays 0, the root is named.
    assert job["selected_tool"] == "cargo-cyclonedx" and job["status"] == "completed", job
    assert job["component_count"] == 0, job
    part = _json.loads((parts / "rust.cdx.json").read_text(encoding="utf-8"))
    root = part["metadata"]["component"]
    assert root["name"] == "kitprobe" and root["version"] == "0.1.0"
    assert str(root.get("purl", "")).startswith("pkg:cargo/kitprobe@0.1.0"), root
    assert job["part_root"]["name"] == "kitprobe" and job["part_root"]["version"] == "0.1.0", job
    assert gss._part_root_collapse_reason(root, "SomeProduct") is None
    assert not list(repo.rglob(f"{gss.CARGO_CDX_STEM}.json")), "kit output left behind in the repo"


def test_cargo_workspace_members_covered_and_nothing_left_behind(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Rust workspace project (abgleich 2026-11-28): member jobs re-ran cargo-cyclonedx and left 11 kit files in the repo."""
    import json as _json
    import shutil as _sh

    cargo = _sh.which("cargo")
    if not cargo or not gss._probe_version([cargo, "cyclonedx", "--version"]):
        pytest.skip("cargo-cyclonedx not installed")
    monkeypatch.setenv("CARGO_NET_OFFLINE", "true")
    repo = tmp_path / "w"
    for m in ("alpha", "beta"):
        (repo / "crates" / m / "src").mkdir(parents=True)
        (repo / "crates" / m / "Cargo.toml").write_text(
            f'[package]\nname = "{m}"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8")
        (repo / "crates" / m / "src" / "lib.rs").write_text("", encoding="utf-8")
    (repo / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/alpha", "crates/beta"]\nresolver = "2"\n', encoding="utf-8")
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    parts = tmp_path / "parts"
    summary = gss.dispatch_subsystems(repo, cfg, parts, allow_syft_fallback=False)
    status = {j["rel_root"]: j["status"] for j in summary["jobs"] if j["ecosystem"] == "rust"}
    assert status["."] == "completed", summary["jobs"]
    assert status["crates/alpha"] == status["crates/beta"] == "covered_by_workspace"
    assert not list(repo.rglob(f"{gss.CARGO_CDX_STEM}.json")), "kit output left behind in the repo"
    root_part = next(p for p in parts.glob("rust*.cdx.json"))
    names = {c.get("name") for c in _json.loads(root_part.read_text(encoding="utf-8"))["components"]}
    assert {"alpha", "beta"} <= names, names


def test_merge_same_crate_from_cargo_and_syft_once(tmp_path: Path) -> None:
    """Rust workspace project: workspace crates appeared twice (cargo ?download_url=file://.. vs. Syft plain purl)."""
    import json as _json

    import merge_sboms

    def part(name: str, comps: list[dict]) -> Path:
        p = tmp_path / name
        p.write_text(_json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                                  "metadata": {"component": {"bom-ref": name, "name": name, "version": "1"}},
                                  "components": comps, "dependencies": []}), encoding="utf-8")
        return p

    a = part("cargo.cdx.json", [
        {"type": "library", "bom-ref": "path+file:///C:/b/crates/x#0.1.0", "name": "x", "version": "0.1.0",
         "purl": "pkg:cargo/x@0.1.0?download_url=file://..%5Cx"},
        {"type": "library", "bom-ref": "q1", "name": "lib", "version": "1", "purl": "pkg:generic/lib@1?arch=x86"}])
    b = part("syft.cdx.json", [
        {"type": "library", "bom-ref": "pkg:cargo/x@0.1.0?package-id=ab", "name": "x", "version": "0.1.0",
         "purl": "pkg:cargo/x@0.1.0"},
        {"type": "library", "bom-ref": "q2", "name": "lib", "version": "1", "purl": "pkg:generic/lib@1?arch=arm64"}])
    out = tmp_path / "m.json"
    assert merge_sboms.main(["--inputs", str(a), str(b), "--out", str(out),
                             "--product-name", "P", "--product-version", "1"]) == 0
    comps = _json.loads(out.read_text(encoding="utf-8"))["components"]
    xs = [c for c in comps if c["name"] == "x"]
    assert len(xs) == 1, xs
    assert len([c for c in comps if c["name"] == "lib"]) == 2, "identity qualifiers (arch) must stay distinct"


def test_merge_treats_percent_encoded_purl_as_same(tmp_path: Path) -> None:
    """Rust CLI project: toml@0.9.12+spec-1.1.0 (cargo) vs toml@0.9.12%2Bspec-1.1.0 (Syft) appeared twice."""
    import json as _json

    import merge_sboms

    paths = []
    for i, purl in enumerate(("pkg:cargo/toml@0.9.12+spec-1.1.0", "pkg:cargo/toml@0.9.12%2Bspec-1.1.0")):
        p = tmp_path / f"p{i}.cdx.json"
        p.write_text(_json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                                  "metadata": {"component": {"bom-ref": f"r{i}", "name": f"r{i}", "version": "1"}},
                                  "components": [{"type": "library", "bom-ref": f"t{i}", "name": "toml",
                                                  "version": "0.9.12+spec-1.1.0", "purl": purl}]}), encoding="utf-8")
        paths.append(str(p))
    out = tmp_path / "m.json"
    assert merge_sboms.main(["--inputs", *paths, "--out", str(out), "--product-name", "P", "--product-version", "1"]) == 0
    assert len([c for c in _json.loads(out.read_text(encoding="utf-8"))["components"] if c["name"] == "toml"]) == 1


def test_enrich_neutralises_path_ref_of_the_root_and_subsystem_roots(tmp_path: Path) -> None:
    """Rust CLI project: the merged root and its subsystem root kept bom-ref path+file:///C:/Users/..."""
    import json as _json

    import enrich_sbom
    import sbom_common

    manifest = sbom_common.load_manifest(KIT_ROOT / "examples" / "demo-polyglot-repo" / ".sbom" / "manifest.json")
    leak = "path+file:///C:/Users/someone/ws#1.5.0"
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": leak, "name": "x", "version": "1",
                                   "components": [{"bom-ref": leak + "-sub", "name": "x", "version": "1.5.0",
                                                   "purl": "pkg:cargo/x@1.5.0"}]}},
        "components": [{"type": "library", "bom-ref": "pkg:cargo/a@1", "name": "a", "version": "1", "purl": "pkg:cargo/a@1"}],
        "dependencies": [{"ref": leak, "dependsOn": ["pkg:cargo/a@1", leak + "-sub"]}],
    }
    # CR-M04: the demo manifest's version_source does not exist under tmp_path; that is no longer a silent 0.0.0
    out = enrich_sbom.enrich_cyclonedx(bom, manifest, scan_root=tmp_path, version_override="1")
    assert "path+file" not in _json.dumps(out)


def test_enrich_replaces_build_path_bom_refs_and_keeps_graph(tmp_path: Path) -> None:
    """Rust workspace project: cargo-cyclonedx bom-refs 'path+file:///C:/Users/<user>/...' leaked the build host path."""
    import enrich_sbom
    import sbom_common

    manifest = sbom_common.load_manifest(KIT_ROOT / "examples" / "demo-polyglot-repo" / ".sbom" / "manifest.json")
    leak = "path+file:///C:/Users/someone/ws/crates/x#0.1.0"
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "root", "name": "r", "version": "1"}},
        "components": [
            {"type": "library", "bom-ref": leak, "name": "x", "version": "0.1.0", "purl": "pkg:cargo/x@0.1.0"},
            {"type": "library", "bom-ref": "pkg:cargo/serde@1", "name": "serde", "version": "1", "purl": "pkg:cargo/serde@1"},
        ],
        "dependencies": [{"ref": "root", "dependsOn": [leak]}, {"ref": leak, "dependsOn": ["pkg:cargo/serde@1"]}],
    }
    # CR-M04: the demo manifest's version_source does not exist under tmp_path; that is no longer a silent 0.0.0
    out = enrich_sbom.enrich_cyclonedx(bom, manifest, scan_root=tmp_path, version_override="1")
    text = __import__("json").dumps(out)
    assert "path+file" not in text and "C:/Users" not in text
    deps = {d["ref"]: d["dependsOn"] for d in out["dependencies"]}
    assert "pkg:cargo/serde@1" in deps["pkg:cargo/x@0.1.0"]
    refs = {c["bom-ref"] for c in out["components"]} | {"root", out["metadata"]["component"].get("bom-ref")}
    assert all(d["ref"] in refs and set(d["dependsOn"]) <= refs for d in out["dependencies"])


def _glue():
    import test_enterprise_ci_generalization as g  # same tests dir (pytest prepend import mode)

    return g


def _no_scan_preview(env: dict) -> dict:
    """Decision 2.2 (09.12.2026): the soft preview of 'generate' without any scanner report (SBOMKIT_SKIP_GRYPE=1 in
    _ci_env) ends with exit 2 unless allowed. These tests are about the distribution directory, not the scan: they give
    'generate' the opt-in like test_ci_glue_generate_gate_and_secret_hygiene; the gate step stays closed there."""
    assert env.get("SBOMKIT_SKIP_GRYPE") == "1", "the opt-in is only for a run that skips the scanner on purpose"
    return {**env, "SBOMKIT_ALLOW_NO_SCANS": "1"}


@pytest.mark.parametrize("runner", ["bash", "powershell"])
@pytest.mark.parametrize("dist_env", ["unset", "missing"])
def test_ci_glue_auto_mode_repo_without_dist(tmp_path: Path, runner: str, dist_env: str) -> None:
    """Python tool project (abgleich 2026-11-28): onboarding run on a repo without dist/ must not die in ship hygiene."""
    import json
    import subprocess

    g = _glue()
    exe = g._bash() if runner == "bash" else g._powershell()
    if not exe:
        pytest.skip(f"{runner} not available")
    fakebin = g._write_fake_syft(tmp_path)
    repo = g._make_repo(tmp_path, ["eta@7.0.0"])
    (repo / "dist" / "StaleGuardApp.txt").unlink()
    (repo / "dist").rmdir()
    (repo / ".sbom" / "manifest.json").unlink()  # -> auto mode
    out_dir = tmp_path / "out"
    cwd = tmp_path / "elsewhere"  # CI step CWD != repo root
    cwd.mkdir()
    extra = {"SBOMKIT_REPO_ROOT": str(repo), "SBOMKIT_MANIFEST": str(repo / ".sbom" / "manifest.json")}
    if dist_env == "missing":
        extra["SBOMKIT_DIST_DIR"] = str(repo / "dist")
    env = g._ci_env(fakebin, out_dir, **extra)
    env.pop("SBOMKIT_DIST_DIR", None) if dist_env == "unset" else None
    gen = subprocess.run(g._ci_cmd(runner, exe, "generate"), env=_no_scan_preview(env), cwd=cwd, capture_output=True,
                         text=True, timeout=600)
    assert gen.returncode == 0, f"{gen.stdout}\n{gen.stderr}"
    assert "SHIP_HYGIENE_PASS" in gen.stdout, gen.stdout
    assert "eta" in g._component_names(out_dir / "product.cdx.json")
    assert not (repo / "dist").exists(), "kit must not create directories inside the repository"
    ship = json.loads((out_dir / "ship_check.json").read_text(encoding="utf-8"))
    assert ship["status"] != "fail"


@pytest.mark.parametrize("runner", ["bash", "powershell"])
def test_ci_glue_unset_dist_resolves_against_repo_not_cwd(tmp_path: Path, runner: str) -> None:
    import subprocess

    g = _glue()
    exe = g._bash() if runner == "bash" else g._powershell()
    if not exe:
        pytest.skip(f"{runner} not available")
    fakebin = g._write_fake_syft(tmp_path)
    repo = g._make_repo(tmp_path, ["theta@8.0.0"])
    out_dir = tmp_path / "out"
    cwd = tmp_path / "elsewhere"
    cwd.mkdir()
    env = g._ci_env(fakebin, out_dir, SBOMKIT_REPO_ROOT=str(repo), SBOMKIT_MANIFEST=str(repo / ".sbom" / "manifest.json"))
    env.pop("SBOMKIT_DIST_DIR", None)
    gen = subprocess.run(g._ci_cmd(runner, exe, "generate"), env=_no_scan_preview(env), cwd=cwd, capture_output=True,
                         text=True, timeout=600)
    assert gen.returncode == 0, f"{gen.stdout}\n{gen.stderr}"
    summary = (out_dir / "sbom-run-summary.properties").read_text(encoding="utf-8")
    dist_line = next(line for line in summary.splitlines() if line.startswith("dist_dir="))
    assert Path(dist_line.split("=", 1)[1]).resolve() == (repo / "dist").resolve(), dist_line


@pytest.mark.parametrize("rc", [0, -1])
def test_empty_or_partial_part_is_removed_and_failed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rc: int) -> None:
    repo, cfg, parts = _repo(tmp_path)
    monkeypatch.setattr(gss, "_probe_generator_availability", lambda conan_graph=None: _SYFT_ONLY)

    def fake(cmd: list[str], cwd: Path) -> dict:
        out = _out_of(cmd)
        if out.name == "syft-fallback.cdx.json":
            out.write_bytes(b"" if rc == 0 else b'{"bomFormat":"Cyclone')  # 0 bytes / truncated
            return {"returncode": rc, "stdout_tail": "", "stderr_tail": "timed out" if rc else ""}
        out.write_text('{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}', encoding="utf-8")
        return {"returncode": 0, "stdout_tail": "", "stderr_tail": ""}

    monkeypatch.setattr(gss, "_execute_command", fake)
    summary = gss.dispatch_subsystems(repo, cfg, parts, allow_syft_fallback=True)
    fb = next(j for j in summary["jobs"] if j["ecosystem"] == "fallback_dir_scan")
    assert fb["status"] == "failed"
    assert not (parts / "syft-fallback.cdx.json").exists()


# --- Review 2026-11-28 (opus-architect): findings on F6/F7a/F8/F11 -------------------------------------


def test_merge_keeps_purl_subpath_and_identity_qualifiers_next_to_location_ones(tmp_path: Path) -> None:
    """R1 (F8): subpath is identity; a location qualifier must not glue identity qualifiers to the key."""
    import merge_sboms as ms

    ident = ms._identity_purl
    assert ident("pkg:golang/g.org/genproto@1#googleapis/api") != ident("pkg:golang/g.org/genproto@1#googleapis/rpc")
    assert ident("pkg:generic/lib@1?arch=x86&download_url=file://a") == ident("pkg:generic/lib@1?arch=x86")
    assert ident("pkg:generic/lib@1?os=linux&arch=x86") == ident("pkg:generic/lib@1?arch=x86&os=linux")
    assert ident("pkg:generic/lib@1?arch=x86") != ident("pkg:generic/lib@1?arch=arm64")
    assert ident("pkg:cargo/x@1?download_url=file://..") == ident("pkg:cargo/x@1")


def test_merge_keeps_the_dropped_purl_spelling_as_evidence() -> None:
    """R1 (F8): a git fork (vcs_url) merged into the plain Syft purl must not vanish silently."""
    import merge_sboms as ms

    fork = "pkg:cargo/serde@1.0.0?vcs_url=git%2Bhttps://example.invalid/fork/serde"
    a = {"metadata": {"component": {"bom-ref": "a", "name": "a"}},
         "components": [{"bom-ref": "s1", "name": "serde", "version": "1.0.0", "purl": "pkg:cargo/serde@1.0.0"}]}
    b = {"metadata": {"component": {"bom-ref": "b", "name": "b"}},
         "components": [{"bom-ref": "s2", "name": "serde", "version": "1.0.0", "purl": fork}]}
    comps = ms.merge_cyclonedx_boms([a, b], "P", "1")["components"]
    assert len(comps) == 1
    assert {"name": "sbomkit:alternate_purl", "value": fork} in comps[0].get("properties", [])


def test_enrich_subsystem_root_ref_never_duplicates_a_component_ref(tmp_path: Path) -> None:
    """R2 (F11): the neutralised subsystem root took the purl a component already used -> duplicate bom-ref."""
    import enrich_sbom
    import sbom_common

    manifest = sbom_common.load_manifest(KIT_ROOT / "examples" / "demo-polyglot-repo" / ".sbom" / "manifest.json")
    leak = "path+file:///C:/Users/someone/ws#x@1.5.0"
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "root", "name": "x", "version": "1",
                                   "components": [{"bom-ref": leak, "name": "x", "version": "1.5.0",
                                                   "purl": "pkg:cargo/x@1.5.0"}]}},
        "components": [{"type": "library", "bom-ref": "pkg:cargo/x@1.5.0", "name": "x", "version": "1.5.0",
                        "purl": "pkg:cargo/x@1.5.0"}],
        "dependencies": [{"ref": "root", "dependsOn": [leak, "pkg:cargo/x@1.5.0"]}],
    }
    # CR-M04: the demo manifest's version_source does not exist under tmp_path; that is no longer a silent 0.0.0
    out = enrich_sbom.enrich_cyclonedx(bom, manifest, scan_root=tmp_path, version_override="1")
    refs = [out["metadata"]["component"]["bom-ref"]]
    refs += [s["bom-ref"] for s in out["metadata"]["component"].get("components", [])]
    refs += [c["bom-ref"] for c in out["components"]]
    assert len(refs) == len(set(refs)), refs


def test_failed_cargo_run_leaves_no_kit_file_in_the_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """R3 (F7a): cargo-cyclonedx failing half-way left sbomkit-cargo-part.json inside the scanned repo."""
    repo = tmp_path / "r"
    (repo / "src").mkdir(parents=True)
    (repo / "Cargo.toml").write_text('[package]\nname = "p"\nversion = "0.1.0"\n', encoding="utf-8")
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    avail = dict(_SYFT_ONLY)
    avail["syft"] = {"available": False, "path": None}
    avail["cargo-cyclonedx"] = {"available": True, "path": "cargo", "cargo_exe": "cargo", "spec_version": "1.5"}
    monkeypatch.setattr(gss, "_probe_generator_availability", lambda conan_graph=None: avail)

    def fake(cmd: list[str], cwd: Path) -> dict:
        (repo / f"{gss.CARGO_CDX_STEM}.json").write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")
        return {"returncode": 101, "stdout_tail": "", "stderr_tail": "error: failed to resolve"}

    monkeypatch.setattr(gss, "_execute_command", fake)
    summary = gss.dispatch_subsystems(repo, cfg, tmp_path / "parts", allow_syft_fallback=False)
    job = next(j for j in summary["jobs"] if j["ecosystem"] == "rust")
    assert job["status"] != "completed"
    assert not list(repo.rglob(f"{gss.CARGO_CDX_STEM}.json")), "kit output left behind in the repo"
    assert not list((tmp_path / "parts").glob("rust*.cdx.json"))


def test_unreal_plugin_supplier_follows_its_origin(tmp_path: Path) -> None:
    """R5 (F6): every enabled plugin was labelled Epic Games / UE-EULA, also project and marketplace plugins."""
    import json as _json

    import unreal_project_to_cdx as ue

    repo = _unreal_repo(tmp_path)
    up = repo / "Game.uproject"
    d = _json.loads(up.read_text(encoding="utf-8"))
    d["Plugins"] += [{"Name": "MyTools", "Enabled": True},
                     {"Name": "ShopFx", "Enabled": True, "MarketplaceURL": "com.epicgames.launcher://ue/marketplace/x"}]
    up.write_text(_json.dumps(d), encoding="utf-8")
    (repo / "Plugins" / "MyTools").mkdir(parents=True)
    (repo / "Plugins" / "MyTools" / "MyTools.uplugin").write_text(
        _json.dumps({"VersionName": "2.1", "CreatedBy": "Studio X"}), encoding="utf-8")
    comps = {c["name"]: c for c in ue.to_cyclonedx(ue.read_project(repo))["components"]}
    mine, shop, eng = comps["UEPlugin:MyTools"], comps["UEPlugin:ShopFx"], comps["UEPlugin:PythonScriptPlugin"]
    assert mine["supplier"]["name"] == "Studio X" and mine["version"] == "2.1" and "licenses" not in mine
    assert shop["supplier"]["name"] == "unknown" and shop["version"] == "unknown" and "licenses" not in shop
    assert eng["supplier"]["name"] == "Epic Games" and eng["version"] == "5.8" and eng["licenses"]


@pytest.mark.skipif(sys.platform != "win32", reason="directory junctions are Windows-only")
def test_cargo_relocation_never_walks_through_a_junction(tmp_path: Path) -> None:
    """R4 (F7a): the relocation walk followed junctions (is_symlink() is False for them) out of the repo."""
    import subprocess as _sp

    outside = tmp_path / "outside"
    outside.mkdir()
    foreign = outside / f"{gss.CARGO_CDX_STEM}.json"
    foreign.write_text('{"bomFormat":"CycloneDX","components":[{"bom-ref":"foreign","name":"foreign"}]}', encoding="utf-8")
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "Cargo.toml").write_text('[package]\nname = "p"\nversion = "0.1.0"\n', encoding="utf-8")
    (ws / f"{gss.CARGO_CDX_STEM}.json").write_text(
        '{"bomFormat":"CycloneDX","metadata":{"component":{"bom-ref":"p","name":"p"}},"components":[]}', encoding="utf-8")
    rc = _sp.run(["cmd", "/c", "mklink", "/J", str(ws / "link"), str(outside)], capture_output=True).returncode
    if rc != 0:
        pytest.skip("mklink /J not possible here")
    out = tmp_path / "parts" / "rust.cdx.json"
    gss._relocate_cargo_output(ws / "Cargo.toml", ws, out)
    assert foreign.is_file(), "a file outside the repo was moved through a junction"
    assert "foreign" not in out.read_text(encoding="utf-8")


# --- Jenkins testbed proposals (VERBESSERUNGEN_jenkins.md) ---------------------------------------------


def _pin(repo: Path, *args: str):
    import shutil as _sh
    import subprocess as _sp

    if _sh.which("powershell") is None:
        pytest.skip("powershell not available")
    return _sp.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                    str(SCRIPTS_DIR / "Assert-ToolchainPin.ps1"), "-RepoRoot", str(repo),
                    "-AllowMissingVisualStudio", "-OrbitMode", "skip", *args],
                   capture_output=True, text=True, check=False)


def test_j1_demo_manifest_pins_the_toolchain_and_rejects_vs2026() -> None:
    """J-1: the demo manifest had no toolchain pin, so a VS 2026 override (14.50) passed the preflight."""
    demo = KIT_ROOT / "examples" / "demo-polyglot-repo"
    bad = _pin(demo, "-ManifestPath", str(demo / ".sbom" / "manifest.json"), "-VCToolsVersionOverride", "14.50.0")
    assert bad.returncode != 0 and "does not match manifest pin '14.44'" in bad.stdout, bad.stdout
    ok = _pin(demo, "-ManifestPath", str(demo / ".sbom" / "manifest.json"), "-VCToolsVersionOverride", "14.44.35207")
    assert ok.returncode == 0, ok.stdout + ok.stderr


def test_j1_override_without_manifest_pin_is_checked_against_expected_toolset(tmp_path: Path) -> None:
    """J-1: without a manifest pin the override counted as its own pin; v145 under -ExpectedToolset v143 passed."""
    repo = tmp_path / "r"
    repo.mkdir()
    bad = _pin(repo, "-ExpectedToolset", "v143", "-VCToolsVersionOverride", "14.50.0")
    assert bad.returncode != 0 and "VS 2026 (v145)" in bad.stdout, bad.stdout
    ok = _pin(repo, "-ExpectedToolset", "v143", "-VCToolsVersionOverride", "14.44.35207")
    assert ok.returncode == 0, ok.stdout + ok.stderr
    # nothing pinned: said so, and since S21 (CR-L07) exit 2 (nothing verified) instead of PREFLIGHT_PASS
    bare = _pin(repo, "-VCToolsVersionOverride", "14.50.0")
    assert bare.returncode == 2 and "nothing to compare against" in bare.stdout, bare.stdout + bare.stderr
    assert "TOOLCHAIN_PIN_NOTHING_PINNED" in bare.stderr and "PREFLIGHT_PASS" not in bare.stdout, bare.stderr


@pytest.mark.skipif(sys.platform != "win32", reason="orbit mock is for the native Windows testbed agent")
def test_j2_orbit_cli_mock_feeds_the_preflight_and_signs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """J-2: a testbed-only orbit.cmd so section 4.7 checks 1 (orbit --version) and 6 (orbit sign) run literally."""
    import hashlib
    import os
    import subprocess as _sp

    agent = KIT_ROOT / "testbed" / "jenkins" / "windows-agent"
    monkeypatch.setenv("PATH", f"{agent}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.delenv("ORBIT_VERSION", raising=False)
    repo = tmp_path / "r"
    repo.mkdir()

    def pin(*a: str):
        return _sp.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                        str(SCRIPTS_DIR / "Assert-ToolchainPin.ps1"), "-RepoRoot", str(repo), "-OrbitMode", "cli", *a],
                       capture_output=True, text=True, check=False)

    ok = pin("-ExpectedOrbitVersion", "1.43.0")
    assert ok.returncode == 0 and "matches pin '1.43.0'" in ok.stdout, ok.stdout + ok.stderr
    monkeypatch.setenv("ORBIT_MOCK_VERSION", "1.44.0")
    assert pin("-ExpectedOrbitVersion", "1.43.0").returncode != 0, "a wrong Orbit version must fail the pin"
    target = tmp_path / "payload.ps1"
    target.write_bytes(b"Write-Output 1\r\n")
    before = hashlib.sha256(target.read_bytes()).hexdigest()
    signed = _sp.run(["cmd", "/c", str(agent / "orbit.cmd"), "sign", str(target)], capture_output=True, text=True)
    assert signed.returncode == 0 and "ORBIT_SIGN_MOCK:" in signed.stdout, signed.stdout + signed.stderr
    assert hashlib.sha256(target.read_bytes()).hexdigest() != before, "orbit sign must change the binary"


def test_j4_vex_403_names_the_missing_dependency_track_permission(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                   capsys: pytest.CaptureFixture) -> None:
    """J-4: PUT /api/v1/vex answered 403 without saying that VULNERABILITY_ANALYSIS is missing."""
    import io
    import urllib.error

    import upload_dependency_track as dt

    def fake_urlopen(req, timeout=0):
        if req.full_url.endswith("/api/v1/vex"):
            raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, io.BytesIO(b""))

        class R:
            status = 200
            headers = {"Content-Type": "application/json"}

            def read(self):
                if "/api/v1/bom/token/" in req.full_url:
                    # s21 (CR-M14): with a VEX the BOM is awaited before the VEX upload (token poll)
                    return b'{"processing":false}'
                # CR-M02: an upload counts only with a UUID token (Dependency-Track's BomUploadResponse)
                return b'{"token":"00000000-0000-4000-8000-000000000001"}'

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        return R()

    # CR-M02: the script no longer uses urllib.request.urlopen (it follows redirects); _open is its only network call
    monkeypatch.setattr(dt, "_open", fake_urlopen)
    monkeypatch.setenv("DT_API_KEY", "dummy")
    sbom = tmp_path / "s.json"
    # s21 (CR-M12): an SBOM without components is never uploaded: one component
    sbom.write_text('{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"c","version":"1"}]}',
                    encoding="utf-8")
    vex = tmp_path / "v.json"
    vex.write_text('{"bomFormat":"CycloneDX","specVersion":"1.6","vulnerabilities":[]}', encoding="utf-8")
    rc = dt.main(["--sbom", str(sbom), "--vex", str(vex), "--project-name", "P", "--project-version", "1",
                  "--dt-url", "https://dt.example.invalid", "--api-key-env", "DT_API_KEY"])
    err = capsys.readouterr().err
    assert rc == 2  # CR-M02: nothing confirmed = exit 2 (FATAL_DT_HTTP_ERROR), was 1
    assert "HTTP 403" in err and "VULNERABILITY_ANALYSIS" in err, err
