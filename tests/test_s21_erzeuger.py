"""Runde 3, Welle 2, Paket 3 (Erzeuger), 30.11.2026: Befunde CR-E02 bis CR-E14 des Reviews vom 28.11.

CR-E02  generate_subsystem_sboms.py: 'cyclonedx-py environment' ohne Interpreter beschrieb die Umgebung von
        cyclonedx-py selbst; der pipenv-Zweig war nie erreichbar. Jetzt: ohne poetry.lock/requirements.txt/
        Pipfile.lock laeuft cyclonedx-py fuer die Python-Wurzel nicht (PYTHON_NO_LOCK_INPUT).
CR-E03  unreal_project_to_cdx.py: Projekt-Plugin unter Plugins/ ohne .uproject-Eintrag fehlte, sein Modul wurde als
        eigenes abgezogen.
CR-E05  Dispatcher: ein --conan-graph fuer mehrere Conan-Wurzeln = rc 2 (CONAN_GRAPH_AMBIGUOUS), nichts laeuft.
CR-E06  (schon behoben) licenses[]: nie Ausdruck und Lizenzobjekt gemischt - Regressionstest.
CR-E08  sbom_common: Produktversion nie aus einer Abhaengigkeit (pom ${revision}, kaputtes JSON).
CR-E09  Conan-purl mit user/channel als Qualifier (purl-spec types/conan-definition.json).
CR-E10  rpm-/deb-purl nach purl-spec: Namensraum = Hersteller, distro/epoch als Qualifier, kein "linux".
CR-E11  rpm-CSV: ueberzaehlige Felder (unquotiertes Komma) = rc 2.
CR-E12  BOM-API: nur Hash-Algorithmen aus CycloneDX 1.6, kanonisch geschrieben; andere fallen benannt weg.
CR-E13  Keine purl mit '@unknown'.
CR-E14  offen (Anwenderfrage): ohne Wurzelversion lehnt verify_sbom_compliance ein eigenstaendiges Teil-SBOM ab.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import build_bom_api_to_cdx  # noqa: E402
import conan_graph_to_cdx  # noqa: E402
import generate_subsystem_sboms as gss  # noqa: E402
import merge_sboms  # noqa: E402
import rpm_list_to_cdx  # noqa: E402
import sbom_common  # noqa: E402
import unreal_project_to_cdx  # noqa: E402

FATAL = "FATAL_NOTHING_VERIFIED"


def _run(script: str, *args: object) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / script), *map(str, args)],
                          capture_output=True, text=True, timeout=300)


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _prop(item: dict, name: str):
    for p in item.get("properties", []) or []:
        if p.get("name") == name:
            return p.get("value")
    return None


_OFF = {
    "unreal_project_to_cdx.py": {"available": False, "path": None},
    "conan_graph_to_cdx.py": {"available": False, "path": None, "conan_exe": None, "conan_major": 0},
    "cdxgen": {"available": False, "path": None},
    "dotnet-cyclonedx": {"available": False, "path": None, "dotnet_exe": None},
    "cyclonedx-npm": {"available": False, "path": None, "via_npx": False},
    "cyclonedx-py": {"available": False, "path": None, "version": ""},
    "cyclonedx-gomod": {"available": False, "path": None},
    "cargo-cyclonedx": {"available": False, "path": None, "cargo_exe": None},
    "syft": {"available": False, "path": None},
}


def _avail(**on: dict) -> dict:
    a = copy.deepcopy(_OFF)
    for key, val in on.items():
        a[key.replace("_", "-") if key.startswith("cyclonedx") else key] = val
    return a


def _dirs(tmp_path: Path) -> tuple[Path, Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / ".syft.yaml").write_text("exclude: []\n", encoding="utf-8")
    return repo, cfg, tmp_path / "parts"


def _args(repo: Path, cfg: Path, parts: Path, *extra: str) -> list[str]:
    return ["--repo-root", str(repo), "--config-dir", str(cfg), "--out-dir", str(parts), *extra]


# ============================================================================================ CR-E02

PY_CDX = {"available": True, "path": "C:/tools/cyclonedx-py.exe", "version": "cyclonedx-py 4.6.0"}


def test_e02_no_environment_command_is_ever_built(tmp_path: Path) -> None:
    root = tmp_path / "r"
    root.mkdir()
    avail = _avail(cyclonedx_py=PY_CDX)
    out = tmp_path / "p.cdx.json"
    py = [_write(root / "pyproject.toml", "[project]\nname='x'\n")]
    assert gss._build_command("cyclonedx-py", "python", root, py, tmp_path, out, avail) == []
    reason = gss._not_applicable_tools("python", root, py)["cyclonedx-py"]
    assert reason.startswith(gss.PYTHON_NO_LOCK_INPUT + ": no poetry.lock, requirements.txt, Pipfile.lock"), reason
    req = _write(root / "requirements.txt", "requests==2.32.0\n")
    cmd = gss._build_command("cyclonedx-py", "python", root, py + [req], tmp_path, out, avail)
    assert cmd[:3] == [PY_CDX["path"], "requirements", str(req)], cmd
    assert gss._not_applicable_tools("python", root, py + [req]) == {}


def test_e02_pipenv_branch_is_reachable(tmp_path: Path) -> None:
    """Pipfile.lock is no discover marker; it counts when it lies in the Python root (before: dead branch)."""
    root = tmp_path / "r"
    py = [_write(root / "pyproject.toml", "[tool.black]\n")]
    _write(root / "Pipfile.lock", "{}")
    cmd = gss._build_command("cyclonedx-py", "python", root, py, tmp_path, tmp_path / "p.cdx.json",
                             _avail(cyclonedx_py=PY_CDX))
    assert cmd[1:3] == ["pipenv", str(root)], cmd
    poetry = _write(root / "poetry.lock", "")
    cmd = gss._build_command("cyclonedx-py", "python", root, py + [poetry], tmp_path, tmp_path / "p.cdx.json",
                             _avail(cyclonedx_py=PY_CDX))
    assert cmd[1:3] == ["poetry", str(root)], cmd


def test_e02_dispatch_does_not_run_cyclonedx_py_without_lock_input(tmp_path, monkeypatch, capsys) -> None:
    repo, cfg, parts = _dirs(tmp_path)
    _write(repo / "pyproject.toml", "[project]\nname = 'app'\nversion = '1.0'\n")
    monkeypatch.setattr(gss, "_probe_generator_availability",
                        lambda conan_graph=None: _avail(cyclonedx_py=PY_CDX))
    ran: list[list[str]] = []
    monkeypatch.setattr(gss, "_execute_command",
                        lambda cmd, cwd: ran.append(cmd) or {"returncode": 1, "stdout_tail": "", "stderr_tail": ""})
    rc = gss.main(_args(repo, cfg, parts))
    cap = capsys.readouterr()
    assert ran == [], ran
    summary = json.loads((parts / "dispatch_summary.json").read_text(encoding="utf-8"))
    job = next(j for j in summary["jobs"] if j["ecosystem"] == "python")
    assert job["status"] == "tool_unavailable" and job["unavailable_reason"].startswith(gss.PYTHON_NO_LOCK_INPUT), job
    assert f"WARNING: {gss.PYTHON_NO_LOCK_INPUT}: " in cap.err and "python root '.'" in cap.err, cap.err
    assert rc == 2 and "0 of 2 subsystem SBOM job(s) produced a part" in cap.err, (rc, cap.err)


def test_e02_with_syft_fallback_the_root_is_covered_by_the_directory_scan(tmp_path, monkeypatch, capsys) -> None:
    repo, cfg, parts = _dirs(tmp_path)
    _write(repo / "pyproject.toml", "[project]\nname = 'app'\n")
    monkeypatch.setattr(gss, "_probe_generator_availability", lambda conan_graph=None: _avail(
        cyclonedx_py=PY_CDX, syft={"available": True, "path": "C:/tools/syft.exe"}))
    ran: list[list[str]] = []

    def fake(cmd, cwd):
        ran.append(cmd)
        out = Path(cmd[-1].split("=", 1)[1])
        out.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                                   "components": [{"type": "library", "name": "a", "version": "1"}]}),
                       encoding="utf-8")
        return {"returncode": 0, "stdout_tail": "", "stderr_tail": ""}

    monkeypatch.setattr(gss, "_execute_command", fake)
    rc = gss.main(_args(repo, cfg, parts, "--allow-syft-fallback"))
    cap = capsys.readouterr()
    assert rc == 0, cap.err
    assert [c[0] for c in ran] == ["C:/tools/syft.exe"], ran
    jobs = {j["ecosystem"]: j for j in json.loads((parts / "dispatch_summary.json").read_text("utf-8"))["jobs"]}
    assert jobs["python"]["status"] == "covered_by_fallback", jobs["python"]


def test_e02_with_requirements_cyclonedx_py_still_runs(tmp_path, monkeypatch, capsys) -> None:
    """Gegenprobe: the guard takes nothing away where cyclonedx-py has an input."""
    repo, cfg, parts = _dirs(tmp_path)
    _write(repo / "requirements.txt", "requests==2.32.0\n")
    monkeypatch.setattr(gss, "_probe_generator_availability",
                        lambda conan_graph=None: _avail(cyclonedx_py=PY_CDX))
    ran: list[list[str]] = []
    monkeypatch.setattr(gss, "_execute_command",
                        lambda cmd, cwd: ran.append(cmd) or {"returncode": 1, "stdout_tail": "", "stderr_tail": ""})
    gss.main(_args(repo, cfg, parts))
    capsys.readouterr()
    assert [c[1] for c in ran] == ["requirements"], ran


# ============================================================================================ CR-E03


def _ue_project(tmp_path: Path, uproject: dict, uplugin: dict | str | None = None) -> Path:
    d = tmp_path / "ue"
    _write(d / "Game.uproject", json.dumps(uproject))
    _write(d / "Source" / "Game" / "Game.Build.cs",
           'PublicDependencyModuleNames.AddRange(new string[] { "Core", "MyPlug" });\n')
    if uplugin is not None:
        _write(d / "Plugins" / "Vendor" / "MyPlug" / "MyPlug.uplugin",
               uplugin if isinstance(uplugin, str) else json.dumps(uplugin))
        _write(d / "Plugins" / "Vendor" / "MyPlug" / "Source" / "MyPlug" / "MyPlug.Build.cs",
               'PrivateDependencyModuleNames.Add("OpenSSL");\n')
    return d


def test_e03_project_plugin_without_uproject_entry_is_a_component(tmp_path: Path) -> None:
    d = _ue_project(tmp_path, {"EngineAssociation": "5.3"}, {"CreatedBy": "Acme", "VersionName": "2.1"})
    bom = unreal_project_to_cdx.to_cyclonedx(unreal_project_to_cdx.read_project(d))
    plug = [c for c in bom["components"] if c["name"] == "UEPlugin:MyPlug"]
    assert len(plug) == 1, [c["name"] for c in bom["components"]]
    assert plug[0]["version"] == "2.1" and plug[0]["supplier"] == {"name": "Acme"}, plug
    assert _prop(plug[0], "unreal:plugin_source") == "project"
    assert _prop(plug[0], "unreal:plugin_enabled_by") == "project_default"
    names = {c["name"] for c in bom["components"]}
    assert "UEModule:OpenSSL" in names and "UEModule:MyPlug" not in names, names  # plugin code has its component


@pytest.mark.parametrize(("uproject", "uplugin"), [
    ({"EngineAssociation": "5.3"}, {"EnabledByDefault": False}),
    ({"EngineAssociation": "5.3", "Plugins": [{"Name": "MyPlug", "Enabled": False}]}, {}),
], ids=["descriptor-disabled", "uproject-disabled"])
def test_e03_disabled_project_plugin_stays_out(tmp_path: Path, uproject: dict, uplugin: dict) -> None:
    d = _ue_project(tmp_path, uproject, uplugin)
    info = unreal_project_to_cdx.read_project(d)
    assert info["plugins"] == [], info["plugins"]


def test_e03_uproject_entry_still_counts_and_is_named(tmp_path: Path) -> None:
    d = _ue_project(tmp_path, {"EngineAssociation": "5.3", "Plugins": [{"Name": "MyPlug", "Enabled": True}]},
                    {"EnabledByDefault": False, "VersionName": "3"})
    plug = [c for c in unreal_project_to_cdx.to_cyclonedx(unreal_project_to_cdx.read_project(d))["components"]
            if c["name"] == "UEPlugin:MyPlug"]
    assert plug and _prop(plug[0], "unreal:plugin_enabled_by") == "uproject", plug


def test_e03_broken_descriptor_of_a_default_enabled_project_plugin_is_exit2(tmp_path: Path) -> None:
    d = _ue_project(tmp_path, {"EngineAssociation": "5.3"}, "{not json")
    p = _run("unreal_project_to_cdx.py", "--project-dir", d, "--out", tmp_path / "o.json")
    assert p.returncode == 2 and FATAL in p.stderr and "'MyPlug' is unusable" in p.stderr, p.stderr


def test_e03_cli_names_the_default_enabled_plugins(tmp_path: Path) -> None:
    d = _ue_project(tmp_path, {"EngineAssociation": "5.3"}, {"VersionName": "1"})
    p = _run("unreal_project_to_cdx.py", "--project-dir", d, "--out", tmp_path / "o.json")
    assert p.returncode == 0, p.stderr
    assert "project_plugins_enabled_by_default=1" in p.stdout
    assert "UNREAL_PROJECT_PLUGINS_ENABLED_BY_DEFAULT: MyPlug" in p.stdout, p.stdout


# ============================================================================================ CR-E05

CONAN_ON = {"available": True, "path": str(SCRIPTS_DIR / "conan_graph_to_cdx.py"), "conan_exe": None,
            "conan_major": 0}


def test_e05_one_conan_graph_for_two_roots_is_exit2_and_runs_nothing(tmp_path, monkeypatch, capsys) -> None:
    repo, cfg, parts = _dirs(tmp_path)
    _write(repo / "a" / "conanfile.txt", "[requires]\nzlib/1.3\n")
    _write(repo / "b" / "conanfile.txt", "[requires]\nfmt/10.0\n")
    graph = _write(tmp_path / "graph.json", json.dumps({"graph": {"nodes": {}}}))
    monkeypatch.setattr(gss, "_probe_generator_availability",
                        lambda conan_graph=None: _avail(**{"conan_graph_to_cdx.py": CONAN_ON}))
    monkeypatch.setattr(gss, "_execute_command", lambda cmd, cwd: pytest.fail(f"ran {cmd}"))
    for extra in ((), ("--dry-run",)):
        rc = gss.main(_args(repo, cfg, parts, "--conan-graph", str(graph), *extra))
        cap = capsys.readouterr()
        assert rc == 2, (extra, cap.err)
        assert f"{FATAL}: {gss.CONAN_GRAPH_AMBIGUOUS}: --conan-graph names one graph" in cap.err, cap.err
        assert "2 Conan roots (a, b)" in cap.err, cap.err


def test_e05_one_root_keeps_the_graph(tmp_path, monkeypatch, capsys) -> None:
    repo, cfg, parts = _dirs(tmp_path)
    _write(repo / "a" / "conanfile.txt", "[requires]\nzlib/1.3\n")
    graph = _write(tmp_path / "graph.json", json.dumps({"graph": {"nodes": {}}}))
    monkeypatch.setattr(gss, "_probe_generator_availability",
                        lambda conan_graph=None: _avail(**{"conan_graph_to_cdx.py": CONAN_ON}))
    rc = gss.main(_args(repo, cfg, parts, "--conan-graph", str(graph), "--dry-run"))
    capsys.readouterr()
    assert rc == 0
    job = next(j for j in json.loads((parts / "dispatch_summary.json").read_text("utf-8"))["jobs"]
               if j["ecosystem"] == "cpp_conan")
    assert str(graph.resolve()) in job["command"], job["command"]


# ============================================================================================ CR-E06 (b)


def test_e06_licenses_never_mix_expression_and_license_objects() -> None:
    """Schon behoben (G2-hygiene-13, _one_license_choice / conan _format_licenses); hier gegen Rueckfall gehalten."""
    def ok(entries: list) -> bool:
        kinds = {"expression" if "expression" in e else "license" for e in entries}
        return bool(entries) and (kinds == {"license"} or (kinds == {"expression"} and len(entries) == 1))

    cases = [
        build_bom_api_to_cdx._format_licenses([{"expression": "MIT OR Apache-2.0"}, {"license": {"name": "Foo"}}]),
        build_bom_api_to_cdx._format_licenses([{"expression": "LicenseRef-a"}, {"license": {"id": "MIT"}}]),
        build_bom_api_to_cdx._format_licenses([{"license": {"id": "LicenseRef-x"}}, {"license": {"id": "MIT"}}]),
        conan_graph_to_cdx._format_licenses(["Apache2", "LicenseRef-x"]),
        conan_graph_to_cdx._format_licenses(["MIT", "LicenseRef-x"]),
        rpm_list_to_cdx._format_licenses("GPLv2+ AND LicenseRef-x"),
    ]
    bad = [c for c in cases if not ok(c)]
    assert bad == [], bad


# ============================================================================================ CR-E08


@pytest.mark.parametrize(("text", "want"), [
    ("<project><version>${revision}</version><dependencies><dependency><artifactId>junit</artifactId>"
     "<version>4.13.2</version></dependency></dependencies></project>", None),
    ("<project><properties><revision>2.0.0</revision></properties><version>${revision}</version>"
     "<dependencies><dependency><version>4.13.2</version></dependency></dependencies></project>", "2.0.0"),
    ("<project><parent><version>7.1</version></parent><dependencies><dependency><version>4.13.2</version>"
     "</dependency></dependencies></project>", "7.1"),
    ("<project><parent><version>7.1</version></parent><version>${revision}</version></project>", None),
    ("<project><version>3.4.5</version></project>", "3.4.5"),
    ("<project><version>1.0<dependency><version>4.13.2</version></project>", None),
    ("<project><dependencies><dependency><version>4.13.2</version></dependency></dependencies></project>", None),
], ids=["revision-unresolved", "revision-from-properties", "inherited-parent", "placeholder-not-parent", "plain",
        "broken-xml", "no-own-no-parent"])
def test_e08_pom_version_never_from_a_dependency(tmp_path: Path, text: str, want) -> None:
    assert sbom_common.resolve_version_from_file(_write(tmp_path / "pom.xml", text)) == want


def test_e08_broken_json_gives_no_version(tmp_path: Path) -> None:
    broken = '{"name": "app", "dependencies": {"lodash": {"version": "4.17.21"}}, oops'
    assert sbom_common.resolve_version_from_file(_write(tmp_path / "package.json", broken)) is None
    good = '{"name": "app", "version": "1.2.3", "dependencies": {"lodash": {"version": "4.17.21"}}}'
    assert sbom_common.resolve_version_from_file(_write(tmp_path / "package.json", good)) == "1.2.3"
    jsonc = '{\n  // comment\n  "version": "5.6.7",\n}\n'
    assert sbom_common.resolve_version_from_file(_write(tmp_path / "v.jsonc", jsonc)) == "5.6.7"


# ============================================================================================ CR-E09


def _conan_graph(tmp_path: Path, nodes: dict) -> Path:
    return _write(tmp_path / "graph.json", json.dumps({"graph": {"nodes": nodes}}))


def test_e09_conan_purl_carries_user_and_channel(tmp_path: Path) -> None:
    assert conan_graph_to_cdx._build_conan_purl("openssl", "3.0.3", "bincrafters/stable") == \
        "pkg:conan/openssl@3.0.3?channel=stable&user=bincrafters"  # purl-spec example, qualifiers sorted
    assert conan_graph_to_cdx._build_conan_purl("zlib", "1.3", "_/_") == "pkg:conan/zlib@1.3"
    assert conan_graph_to_cdx._build_conan_purl("zlib", "1.3", "acme/_") == "pkg:conan/zlib@1.3?user=acme"
    g = _conan_graph(tmp_path, {
        "0": {"ref": "conanfile", "dependencies": {"1": {}, "2": {}}},
        "1": {"ref": "zlib/1.3@acme/stable#abc", "name": "zlib", "version": "1.3", "license": "Zlib"},
        "2": {"ref": "fmt/10.0", "name": "fmt", "version": "10.0", "user": "acme", "channel": "testing"},
    })
    comps = {c["name"]: c for c in conan_graph_to_cdx.convert_conan_graph(g)["components"]}
    assert comps["zlib"]["purl"] == "pkg:conan/zlib@1.3?channel=stable&user=acme", comps["zlib"]
    assert comps["fmt"]["purl"] == "pkg:conan/fmt@10.0?channel=testing&user=acme", comps["fmt"]


def test_e09_fork_and_conancenter_stay_two_components_in_the_merge(tmp_path: Path) -> None:
    """The seam: before, both parts had pkg:conan/zlib@1.3 and the merge folded the patched fork away."""
    fork = conan_graph_to_cdx.convert_conan_graph(_conan_graph(tmp_path / "a", {
        "0": {"ref": "conanfile", "dependencies": {"1": {}}},
        "1": {"ref": "zlib/1.3@acme/stable", "name": "zlib", "version": "1.3"}}))
    center = conan_graph_to_cdx.convert_conan_graph(_conan_graph(tmp_path / "b", {
        "0": {"ref": "conanfile", "dependencies": {"1": {}}},
        "1": {"ref": "zlib/1.3", "name": "zlib", "version": "1.3"}}))
    merged = merge_sboms.merge_cyclonedx_boms([fork, center], product_name="P", product_version="1")
    purls = sorted(c.get("purl") for c in merged["components"] if c.get("name") == "zlib")
    assert purls == ["pkg:conan/zlib@1.3", "pkg:conan/zlib@1.3?channel=stable&user=acme"], purls


# ============================================================================================ CR-E10 / CR-E11


def test_e10_rpm_purl_follows_the_spec_examples() -> None:
    ver, purl = rpm_list_to_cdx._build_package_purl("rpm", "fedora-25", "curl", "7.50.3", "1.fc25", "i386",
                                                    vendor="Fedora")
    assert purl == sbom_common.canonical_purl("pkg:rpm/fedora/curl@7.50.3-1.fc25?arch=i386&distro=fedora-25"), purl
    ver, purl = rpm_list_to_cdx._build_package_purl("rpm", "fedora-25", "centerim", "4.22.10", "1.el6", "i686",
                                                    epoch="1", vendor="fedora")
    assert purl == sbom_common.canonical_purl(
        "pkg:rpm/fedora/centerim@4.22.10-1.el6?arch=i686&epoch=1&distro=fedora-25"), purl
    assert ver == "1:4.22.10-1.el6"  # the component version keeps epoch:version-release
    _v, purl = rpm_list_to_cdx._build_package_purl("deb", "", "attr", "2.4.47", "2", "source", epoch="1",
                                                   vendor="debian")
    assert purl == "pkg:deb/debian/attr@1:2.4.47-2?arch=source", purl  # deb keeps the epoch in the version


def test_e10_no_invented_namespace_and_the_cli_names_the_missing_vendor(tmp_path: Path) -> None:
    src = _write(tmp_path / "p.csv", "name,epoch,version,release,arch\nbash,1,5.1.8,9.el9,x86_64\n")
    out = tmp_path / "o.json"
    p = _run("rpm_list_to_cdx.py", "--in", src, "--out", out)
    assert p.returncode == 0, p.stderr
    comp = json.loads(out.read_text(encoding="utf-8"))["components"][0]
    assert comp["purl"] == "pkg:rpm/bash@5.1.8-9.el9?arch=x86_64&epoch=1", comp["purl"]
    assert "linux" not in out.read_text(encoding="utf-8")
    assert "WARNING: PURL_VENDOR_MISSING: no --vendor given" in p.stderr, p.stderr
    p = _run("rpm_list_to_cdx.py", "--in", src, "--out", out, "--distro", "rhel-9")  # the distro is no vendor
    comp = json.loads(out.read_text(encoding="utf-8"))["components"][0]
    assert comp["purl"] == "pkg:rpm/bash@5.1.8-9.el9?arch=x86_64&distro=rhel-9&epoch=1", comp["purl"]
    assert "PURL_VENDOR_MISSING" in p.stderr
    p = _run("rpm_list_to_cdx.py", "--in", src, "--out", out, "--vendor", "RedHat", "--distro", "rhel-9")
    comp = json.loads(out.read_text(encoding="utf-8"))["components"][0]
    assert comp["purl"] == "pkg:rpm/redhat/bash@5.1.8-9.el9?arch=x86_64&distro=rhel-9&epoch=1", comp["purl"]
    assert "PURL_VENDOR_MISSING" not in p.stderr


def test_e11_unquoted_delimiter_is_exit2(tmp_path: Path) -> None:
    src = _write(tmp_path / "p.csv", "name,version,license,vendor\nbash,5.1,GPLv2, BSD,Red Hat\n")
    out = tmp_path / "o.json"
    p = _run("rpm_list_to_cdx.py", "--in", src, "--out", out)
    assert p.returncode == 2 and FATAL in p.stderr and "Row 2" in p.stderr and "5 fields, the header 4" in p.stderr
    assert not out.exists()
    ok = _write(tmp_path / "q.csv", 'name,version,license,vendor\nbash,5.1,"GPLv2, BSD",Red Hat\n')
    assert _run("rpm_list_to_cdx.py", "--in", ok, "--out", out).returncode == 0
    assert json.loads(out.read_text(encoding="utf-8"))["components"][0]["supplier"] == {"name": "Red Hat"}


# ============================================================================================ CR-E12


def test_e12_only_cyclonedx_hash_algorithms(capsys) -> None:
    got = build_bom_api_to_cdx._extract_hashes({"hashes": [
        {"alg": "blake2b-256", "content": "ab" * 32},
        {"alg": "BLAKE2B-512", "content": "cd" * 64},
        {"alg": "sha3-256", "content": "EF" * 32},
        {"alg": "CRC32", "content": "deadbeef"},
        {"alg": "sha256", "content": "12" * 32},
    ]})
    err = capsys.readouterr().err
    assert got == [{"alg": "BLAKE2b-256", "content": "ab" * 32}, {"alg": "BLAKE2b-512", "content": "cd" * 64},
                   {"alg": "SHA3-256", "content": "ef" * 32}, {"alg": "SHA-256", "content": "12" * 32}], got
    assert "BOM_API_HASH_DROPPED: hash algorithm 'CRC32'" in err, err
    allowed = {"MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384", "SHA3-512", "BLAKE2b-256",
               "BLAKE2b-384", "BLAKE2b-512", "BLAKE3"}  # bom-1.6.schema.json "hash-alg"
    assert {v[0] for v in build_bom_api_to_cdx._HASH_ALG_MAP.values()} == allowed


# ============================================================================================ CR-E13


def test_e13_no_purl_with_unknown_version(tmp_path: Path) -> None:
    d = tmp_path / "ue"
    _write(d / "G.uproject", json.dumps({"EngineAssociation": "{GUID-OF-SOURCE-BUILD}",
                                         "Plugins": [{"Name": "P", "Enabled": True}]}))
    bom = unreal_project_to_cdx.to_cyclonedx(unreal_project_to_cdx.read_project(d))
    purls = [c["purl"] for c in bom["components"]]
    assert purls == ["pkg:generic/epicgames/unreal-engine", "pkg:generic/unreal-plugin/P"], purls
    assert all(c["version"] == "unknown" for c in bom["components"])
    assert conan_graph_to_cdx._build_conan_purl("weird", "unknown") == "pkg:conan/weird"
    assert build_bom_api_to_cdx._build_purl("Prod", "x", "unknown") == "pkg:generic/Prod/x"
    assert build_bom_api_to_cdx._build_purl("", "x", "1.0") == "pkg:generic/x@1.0"


# ============================================================================================ CR-E10 (Wurzel)


def test_e10_collection_root_name_has_no_invented_distro(tmp_path: Path) -> None:
    """The collection root was 'linux-rpm-packages' without --distro. Its version stays 1.0.0: CR-E14 is open (d)."""
    rpm = rpm_list_to_cdx.convert_package_csv(_write(tmp_path / "p.csv", "name,version\nbash,5.1\n"))
    assert rpm["metadata"]["component"]["name"] == "rpm-packages", rpm["metadata"]["component"]
    rpm = rpm_list_to_cdx.convert_package_csv(tmp_path / "p.csv", distro="rhel-9")
    assert rpm["metadata"]["component"]["name"] == "rhel-9-rpm-packages"
