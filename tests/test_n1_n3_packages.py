"""N1-N3 and O1 (auto runs of 03.12.2026, Windows C/C++ projects with NuGet packages.config and a restored packages
folder; a large project with an embedded foreign package).

N1  'packages/<id>-32_64.3.5.0.0' became name '<id>-32', version '64.3.5.0.0'. A package description in the folder
    wins (*.nuspec in the folder or in its *.nupkg, package.json, *.dist-info/METADATA, pom.properties in a .jar);
    without one the folder name is split only where unambiguous, else name = whole name, version unknown, named
    (PACKAGE_VERSION_AMBIGUOUS). Property sbomkit:package:identity_source = package-metadata | directory-name.
N2  packages.config / <PackageReference> were in no part without dotnet-cyclonedx: read statically (nuget_static,
    sbomkit:source=nuget-static), one component per id/version with every location; a development dependency gets
    scope 'excluded'; $(Var) gives version unknown (named); a file with a DTD is refused (named). The same id/version
    as a package folder (N1) is ONE component after the merge.
N3  the auto manifest wrote a version_source without a version (Directory.Build.props): only resolvable sources.
O1  the product version came from '<dir>/<sub>/<foreign>-1.12.1/package.json': only files at the repository root.
Fixtures are artificial.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
for _p in (str(SCRIPTS_DIR), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

NL = chr(10)


def _w(path: Path, data: str | bytes = "x") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data, encoding="utf-8")
    return path


def _run(script: str, *args: object, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / script), *map(str, args)], capture_output=True,
                          text=True, timeout=300, encoding="utf-8", errors="replace", env=env)


def _nuspec(pid: str, ver: str, authors: str = "Acme Widgets GmbH", lic: str = "MIT", extra: str = "") -> str:
    return (f'<?xml version="1.0" encoding="utf-8"?>{extra}<package xmlns="http://schemas.microsoft.com/packaging/2013/'
            f'05/nuspec.xsd"><metadata><id>{pid}</id><version>{ver}</version><authors>{authors}</authors>'
            f'<license type="expression">{lic}</license><projectUrl>https://example.org/{pid}</projectUrl>'
            "</metadata></package>")


def _nupkg(nuspec_name: str, nuspec: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(nuspec_name, nuspec)
        zf.writestr("lib/net48/x.dll", b"MZ")
    return buf.getvalue()


_MANIFEST = {"schema_version": "1.0", "product": {"name": "SampleApp", "supplier": "Acme Widgets GmbH",
                                                  "author": "Example PSIRT", "lifecycle_phase": "build",
                                                  "cra_class": "default", "component_type": "application"},
             "exclude_paths": [], "excluded_dependencies": [], "policy": {"fail_on_severities": ["critical", "high"]},
             "waivers": {"security_vex": [], "licenses": [], "operational_risks": []}}


def _package_repo(repo: Path) -> Path:
    pk = repo / "src" / "packages"
    _w(pk / "Acme.Widget-32_64.3.5.0.0" / "Acme.Widget-32_64.nuspec", _nuspec("Acme.Widget-32_64", "3.5.0.0"))
    _w(pk / "Acme.Widget-32_64.3.5.0.0" / "lib" / "native" / "w.lib", b"!<arch>\n")
    _w(pk / "Beta.Lib.2.1.0" / "Beta.Lib.2.1.0.nupkg", _nupkg("Beta.Lib.nuspec", _nuspec("Beta.Lib", "2.1.0")))
    _w(pk / "gamma-32_64.1.2.3.4" / "readme.txt", "gamma")
    _w(pk / "delta.1.2.3.4.5" / "readme.txt", "delta")
    _w(pk / "Evil.Pkg.1.0.0" / "Evil.Pkg.nuspec",
       _nuspec("Evil.Other", "9.9.9", extra='<!DOCTYPE p [<!ENTITY x SYSTEM "file:///c:/windows/win.ini">]>'))
    _w(repo / "third_party" / "node-thing" / "package.json",
       json.dumps({"name": "@acme/node-thing", "version": "4.5.6", "author": {"name": "Acme Node Team"},
                   "license": "Apache-2.0", "homepage": "https://example.org/node-thing"}))
    return repo


def _props(comp: dict) -> dict[str, str]:
    return {p["name"]: p["value"] for p in comp.get("properties") or []}


def _ingest(tmp_path: Path, repo: Path) -> tuple[subprocess.CompletedProcess, dict]:
    mpath = _w(tmp_path / "man.json", json.dumps(_MANIFEST))
    cp = _run("ingest_upstream_sboms.py", "--sdk-root", repo, "--manifest", mpath, "--out", tmp_path / "u.json",
              "--out-report", tmp_path / "r.json", "--product-name", "SampleApp", "--product-version", "1.0.7",
              "--allow-empty")
    assert cp.returncode == 0, cp.stdout + cp.stderr
    return cp, json.loads((tmp_path / "u.json").read_text(encoding="utf-8"))


def test_n1_package_description_wins_over_the_folder_name(tmp_path: Path) -> None:
    repo = _package_repo(tmp_path / "repo")
    cp, bom = _ingest(tmp_path, repo)
    comps = {c["name"]: c for c in bom["components"]}
    assert set(comps) == {"Acme.Widget-32_64", "Beta.Lib", "gamma-32_64", "delta.1.2.3.4.5", "Evil.Pkg",
                          "@acme/node-thing"}, sorted(comps)
    acme = comps["Acme.Widget-32_64"]
    assert acme["version"] == "3.5.0.0" and acme["purl"] == "pkg:nuget/Acme.Widget-32_64@3.5.0.0", acme
    assert acme["supplier"] == {"name": "Acme Widgets GmbH"}, acme
    pa = _props(acme)
    assert pa["sbomkit:package:identity_source"] == "package-metadata", pa
    assert pa["sbomkit:package:metadata_file"] == "Acme.Widget-32_64.nuspec", pa
    assert pa["sbomkit:package:supplier_source"].startswith("from package metadata"), pa
    assert pa["sbom:upstream_sbom:status"] == "missing", pa
    assert any(r.get("url") == "https://example.org/Acme.Widget-32_64" for r in acme.get("externalReferences", []))
    beta = comps["Beta.Lib"]
    assert beta["version"] == "2.1.0" and beta["purl"] == "pkg:nuget/Beta.Lib@2.1.0", beta
    assert _props(beta)["sbomkit:package:metadata_file"] == "Beta.Lib.2.1.0.nupkg!/Beta.Lib.nuspec", _props(beta)
    gamma = comps["gamma-32_64"]
    assert gamma["version"] == "1.2.3.4" and _props(gamma)["sbomkit:package:identity_source"] == "directory-name"
    delta = comps["delta.1.2.3.4.5"]
    assert delta["version"] == "unknown", delta
    assert "PACKAGE_VERSION_AMBIGUOUS: src/packages/delta.1.2.3.4.5 ('delta.1.2.3.4.5')" in cp.stderr, cp.stderr
    # a description with a DTD is refused, never parsed: the folder name stands
    evil = comps["Evil.Pkg"]
    assert evil["version"] == "1.0.0" and _props(evil)["sbomkit:package:identity_source"] == "directory-name", evil
    node = comps["@acme/node-thing"]
    assert node["purl"] == "pkg:npm/%40acme/node-thing@4.5.6" and node["version"] == "4.5.6", node
    assert node["supplier"] == {"name": "Acme Node Team"}, node


def test_n1_split_rule_table() -> None:
    import ingest_upstream_sboms as ing  # noqa: PLC0415

    table = {
        "Foo.Bar-32_64.3.5.0.0": ("Foo.Bar-32_64", "3.5.0.0", False),
        "boost_atomic-vc140.1.77.0.0": ("boost_atomic-vc140", "1.77.0.0", False),
        "zlib-1.3.2": ("zlib", "1.3.2", False),
        "foo-1.2.3-rc.1": ("foo", "1.2.3-rc.1", False),
        "Newtonsoft.Json.13.0.1": ("Newtonsoft.Json", "13.0.1", False),
        "foo-v1.2": ("foo", "1.2", False),
        "name.1.2.3.4.5": ("name.1.2.3.4.5", "unknown", True),
        "foo-2": ("foo-2", "unknown", False),
    }
    for stem, want in table.items():
        assert ing._split_name_version(stem) == want, (stem, ing._split_name_version(stem))


_PACKAGES_CONFIG_A = (
    '<?xml version="1.0" encoding="utf-8"?>' + NL + "<packages>" + NL
    + '  <package id="Acme.Json" version="13.0.1" targetFramework="net48" />' + NL
    + '  <package id="Acme.Analyzers" version="1.1.0" targetFramework="net48" developmentDependency="true" />' + NL
    + "</packages>" + NL)
_PACKAGES_CONFIG_B = (
    "<packages>" + NL + '  <package id="Acme.Json" version="13.0.1" targetFramework="net472" />' + NL
    + '  <package id="Beta.Lib" version="2.1.0" />' + NL + "</packages>" + NL)
_CSPROJ = (
    '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>'
    '<PackageReference Include="Gamma.Core" Version="3.0.0" />'
    '<PackageReference Include="Delta.Var" Version="$(DeltaVersion)" />'
    '<PackageReference Include="Eps.Child"><Version>5.1.0</Version></PackageReference>'
    '<PackageReference Include="Zeta.Central" />'
    '<PackageReference Include="Tool.Only" Version="1.0.0" PrivateAssets="all" />'
    "</ItemGroup></Project>")
_CENTRAL = '<Project><ItemGroup><PackageVersion Include="Zeta.Central" Version="7.0.2" /></ItemGroup></Project>'


def _nuget_repo(repo: Path) -> list[Path]:
    files = [_w(repo / "App" / "packages.config", _PACKAGES_CONFIG_A),
             _w(repo / "Lib" / "packages.config", _PACKAGES_CONFIG_B),
             _w(repo / "Svc" / "Svc.csproj", _CSPROJ),
             _w(repo / "Bad" / "packages.config",
                '<!DOCTYPE packages [<!ENTITY e "x">]><packages><package id="&e;" version="1.0"/></packages>')]
    _w(repo / "Directory.Packages.props", _CENTRAL)
    return files


def test_n2_packages_config_and_package_reference_read_statically(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    files = _nuget_repo(repo)
    args = ["--kind", "nuget", "--repo-root", repo, "--out", tmp_path / "nuget.cdx.json", "--report",
            tmp_path / "rep.json", "--product-name", "SampleApp"]
    for f in files:
        args += ["--file", f]
    cp = _run("recipe_static_to_cdx.py", *args)
    assert cp.returncode == 0, cp.stdout + cp.stderr
    bom = json.loads((tmp_path / "nuget.cdx.json").read_text(encoding="utf-8"))
    comps = {c["name"]: c for c in bom["components"]}
    assert set(comps) == {"Acme.Json", "Acme.Analyzers", "Beta.Lib", "Gamma.Core", "Delta.Var", "Eps.Child",
                          "Zeta.Central", "Tool.Only"}, sorted(comps)
    j = comps["Acme.Json"]
    assert j["purl"] == "pkg:nuget/Acme.Json@13.0.1" and j["version"] == "13.0.1", j
    assert [o["location"] for o in j["evidence"]["occurrences"]] == ["App/packages.config", "Lib/packages.config"], j
    pj = _props(j)
    assert pj["sbomkit:source"] == "nuget-static" and pj["sbom:upstream_sbom:status"] == "missing", pj
    assert pj["sbomkit:declaration:resolution"].startswith("not-resolved"), pj
    assert comps["Acme.Analyzers"]["scope"] == "excluded", comps["Acme.Analyzers"]
    assert comps["Tool.Only"]["scope"] == "excluded", comps["Tool.Only"]
    assert "scope" not in j, j
    assert comps["Delta.Var"]["version"] == "unknown" and comps["Delta.Var"]["purl"] == "pkg:nuget/Delta.Var", \
        comps["Delta.Var"]
    assert _props(comps["Delta.Var"])["sbomkit:nuget:version_unknown"] == "MSBuild property $(DeltaVersion)"
    assert comps["Eps.Child"]["version"] == "5.1.0" and comps["Zeta.Central"]["version"] == "7.0.2", comps
    out = cp.stdout
    assert "NUGET_DECLARED_STATIC: App/packages.config: 2 of 2 NuGet package declaration(s) read statically; " \
           "1 development dependenc(y/ies) (scope excluded): Acme.Analyzers" in out, out
    assert "NUGET_DECLARED_STATIC: Bad/packages.config: not readable (contains a DTD" in out, out
    assert "1 with version unknown: Delta.Var (MSBuild property $(DeltaVersion))" in out, out


def test_n2_dispatcher_uses_the_static_reader_without_dotnet(tmp_path: Path) -> None:
    import generate_subsystem_sboms as gen  # noqa: PLC0415

    assert gen.ECOSYSTEM_CHAINS["dotnet"] == ("dotnet-cyclonedx", gen.NUGET_STATIC_TOOL, "syft")
    assert gen.ECOSYSTEM_CHAINS["cpp_msbuild"] == ("cdxgen", gen.NUGET_STATIC_TOOL, "syft")
    assert gen.STATIC_READER_TOOLS[gen.NUGET_STATIC_TOOL] == "nuget"


def test_n2_n1_same_package_is_one_component_after_the_merge(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _w(repo / "App" / "packages.config", "<packages><package id=\"Beta.Lib\" version=\"2.1.0\" /></packages>")
    _w(repo / "packages" / "Beta.Lib.2.1.0" / "Beta.Lib.2.1.0.nupkg",
       _nupkg("Beta.Lib.nuspec", _nuspec("Beta.Lib", "2.1.0")))
    cp = _run("recipe_static_to_cdx.py", "--kind", "nuget", "--file", repo / "App" / "packages.config",
              "--repo-root", repo, "--out", tmp_path / "parts" / "nuget.cdx.json", "--product-name", "SampleApp")
    assert cp.returncode == 0, cp.stderr
    _cp, _bom = _ingest(tmp_path, repo)
    (tmp_path / "parts" / "upstream_packages.cdx.json").write_text((tmp_path / "u.json").read_text(encoding="utf-8"),
                                                                    encoding="utf-8")
    mcp = _run("merge_sboms.py", "--inputs", tmp_path / "parts" / "nuget.cdx.json",
               tmp_path / "parts" / "upstream_packages.cdx.json", "--out", tmp_path / "merged.json",
               "--product-name", "SampleApp", "--product-version", "1.0.7")
    assert mcp.returncode == 0, mcp.stdout + mcp.stderr
    merged = json.loads((tmp_path / "merged.json").read_text(encoding="utf-8"))
    beta = [c for c in merged["components"] if c.get("purl", "").startswith("pkg:nuget/Beta.Lib@")]
    assert len(beta) == 1, beta


def _analyze(tmp_path: Path, repo: Path) -> tuple[subprocess.CompletedProcess, dict]:
    out = tmp_path / "out"
    cp = _run("analyze_ci_build.py", "--repo-root", repo, "--out-json", out / "a.json", "--out-manifest",
              out / "auto-manifest.json")
    assert cp.returncode == 0, cp.stdout + cp.stderr
    return cp, json.loads((out / "auto-manifest.json").read_text(encoding="utf-8"))


def test_n3_a_version_source_without_a_version_is_never_written(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _w(repo / "Directory.Build.props", "<Project><PropertyGroup><LangVersion>latest</LangVersion></PropertyGroup>"
                                       "</Project>")
    _w(repo / "build.ps1", "msbuild App.sln" + NL)
    cp, man = _analyze(tmp_path, repo)
    assert "version_source" not in man["product"], man["product"]
    assert "AUTO_VERSION_SOURCE_SUGGESTION: none - no version file" in cp.stdout, cp.stdout


def test_o1_a_foreign_package_in_a_subfolder_is_never_the_product_version(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _w(repo / "build.ps1", "msbuild App.sln" + NL)
    _w(repo / "web" / "static" / "widgetlib-1.12.1" / "package.json", json.dumps({"name": "widgetlib",
                                                                                  "version": "1.12.1"}))
    cp, man = _analyze(tmp_path, repo)
    assert "version_source" not in man["product"], man["product"]
    assert ("AUTO_VERSION_SOURCE_SUGGESTION: web/static/widgetlib-1.12.1/package.json gives '1.12.1' (inside the "
            "versioned folder 'widgetlib-1.12.1'); NOT used") in cp.stdout, cp.stdout
    # counter-check: the root's own package.json is the source
    _w(repo / "package.json", json.dumps({"name": "sampleapp", "version": "2.3.4"}))
    _cp2, man2 = _analyze(tmp_path / "second", repo)
    assert man2["product"].get("version_source") == "package.json", man2["product"]


def test_n2_dispatcher_writes_the_nuget_part_without_dotnet(tmp_path: Path) -> None:
    """The seam: generate_subsystem_sboms.py on a .NET root without dotnet-cyclonedx writes the static part."""
    import test_pilot_k1_k3_k4_k6 as k  # noqa: PLC0415  (fake tools, PATH without the generators)

    repo = tmp_path / "repo"
    _w(repo / "App" / "packages.config", _PACKAGES_CONFIG_A)
    syft = k._tool(tmp_path / "tools", "fakesyft", k._SYFT_BODY)
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    cp = _run("generate_subsystem_sboms.py", "--repo-root", repo, "--config-dir", cfg, "--out-dir", tmp_path / "parts",
              "--syft-bin", syft, env=k._env())
    assert cp.returncode == 0, cp.stdout + cp.stderr
    summary = json.loads((tmp_path / "parts" / "dispatch_summary.json").read_text(encoding="utf-8"))
    job = next(j for j in summary["jobs"] if j["ecosystem"] == "dotnet")
    assert job["status"] == "completed" and job["selected_tool"] == "nuget_static", job
    part = json.loads(Path(job["output_file"]).read_text(encoding="utf-8"))
    assert sorted(c["name"] for c in part["components"]) == ["Acme.Analyzers", "Acme.Json"], part["components"]
    assert "NUGET_DECLARED_STATIC: App/packages.config: 2 of 2" in cp.stdout + cp.stderr, cp.stdout + cp.stderr
