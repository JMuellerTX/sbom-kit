"""L3 (auto run of 03.12.2026, Windows C/C++ project): a bought SDK in '<a>/<b>/dependencies/<sdk>/' (lib/*.lib,
include/, samples) was not found - the SDK container search looked at the top two levels only; the SBOM did not hold
the SDK at all ('SDK_PACKAGES: 0 ...'), a silent loss under E6.

Bound here:
* sbom_common.sdk_container_search finds containers at any depth (one walk); the top two levels as before; below
  them test, build output, kit and excluded folders are not entered; a found SDK's own folders are not searched again;
  both limits print SDK_CONTAINER_SEARCH_LIMIT;
* ingest_upstream_sboms.py --sdk-root (the consumer side, the same search): the deep SDK becomes a component marked
  sbom:upstream_sbom:status=missing with its repository-relative reference, and its static/import libraries are named
  (sbomkit:sdk:static_libraries, ...:names) - no component is guessed from them;
* analyze_ci_build.py: the auto manifest prepares a declared_components entry for it (suggestions).
Fixtures are artificial.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
for _p in (str(SCRIPTS_DIR), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import sbom_common  # noqa: E402

NL = chr(10)


def _w(path: Path, data: str | bytes = "x") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data, encoding="utf-8")
    return path


def _repo(repo: Path) -> Path:
    sdk = repo / "Product" / "Native" / "dependencies" / "AcmeWidgetSdk"
    _w(sdk / "lib" / "x64" / "acmewidget.lib", b"!<arch>\n")
    _w(sdk / "lib" / "x64" / "acmewidget_imp.lib", b"!<arch>\n")
    _w(sdk / "lib" / "x86" / "libacme.a", b"!<arch>\n")
    _w(sdk / "include" / "acmewidget.h", "int acme;" + NL)
    _w(sdk / "samples" / "demo.cpp", "int main(){}" + NL)
    _w(sdk / "vendor" / "inner" / "x.h", "int inner;" + NL)              # inside the SDK: never searched again
    _w(repo / "dependencies" / "TopSdk" / "top.h", "int top;" + NL)        # top level, as before
    _w(repo / "Product" / "tests" / "third_party" / "gtestlike" / "g.h", "int g;" + NL)   # test folder (level 2)
    _w(repo / "Product" / "Native" / "bin" / "vendor" / "copied" / "c.dll", b"MZ")      # build output (level 3)
    deep = repo.joinpath(*[f"d{i}" for i in range(1, 9)]) / "dependencies" / "TooDeep"
    _w(deep / "x.h", "int deep;" + NL)                                    # a container 9 levels down
    return repo


def test_container_search_any_depth_with_named_limits(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    res = sbom_common.sdk_container_search(repo)
    assert res["containers"] == ["dependencies", "Product/Native/dependencies"], res
    assert res["not_entered_rule"] >= 2, res                      # Product/tests, Product/Native/bin
    assert res["not_entered_depth"] == ["d1/d2/d3/d4/d5/d6/d7/d8"], res
    lines = sbom_common.sdk_container_search_lines(res)
    assert len(lines) == 1 and lines[0].startswith("SDK_CONTAINER_SEARCH_LIMIT: depth limit 8 reached: 1 folder(s)"), lines
    # the folder limit stops the walk and says so
    cut = sbom_common.sdk_container_search(repo, max_dirs=2)
    assert cut["dir_limit_hit"] is True and cut["dirs_entered"] == 2, cut
    assert any("folder limit 2 reached" in ln for ln in sbom_common.sdk_container_search_lines(cut, max_dirs=2))
    # excluded folders below the top two levels are not entered
    excl = sbom_common.sdk_container_search(repo, exclude_globs=["Product/Native/**"])
    assert excl["containers"] == ["dependencies"], excl
    # the old call keeps its answer for the top two levels and adds the deep one
    assert sbom_common.discover_sdk_containers(repo) == res["containers"]


def test_ingest_marks_the_deep_sdk_and_names_its_libraries(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    man = {"schema_version": "1.0", "product": {"name": "SampleApp", "supplier": "Acme Widgets GmbH",
                                               "author": "Example PSIRT", "lifecycle_phase": "build",
                                               "cra_class": "default", "component_type": "application"},
           "exclude_paths": [], "excluded_dependencies": [], "policy": {"fail_on_severities": ["critical", "high"]},
           "waivers": {"security_vex": [], "licenses": [], "operational_risks": []}}
    mpath = _w(tmp_path / "man.json", json.dumps(man))
    cp = subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / "ingest_upstream_sboms.py"), "--sdk-root", str(repo),
                         "--manifest", str(mpath), "--out", str(tmp_path / "u.json"), "--out-report",
                         str(tmp_path / "r.json"), "--product-name", "SampleApp", "--product-version", "1.0.7",
                         "--allow-empty"], capture_output=True, text=True, timeout=300, encoding="utf-8",
                        errors="replace")
    assert cp.returncode == 0, cp.stdout + cp.stderr
    line = next(ln for ln in cp.stdout.splitlines() if ln.startswith("SDK_PACKAGES:"))
    assert "in 2 container(s) (dependencies, Product/Native/dependencies)" in line and "at any depth" in line, line
    assert "SDK_CONTAINER_SEARCH_LIMIT: depth limit 8 reached" in cp.stderr, cp.stderr
    bom = json.loads((tmp_path / "u.json").read_text(encoding="utf-8"))
    comps = {c["name"]: c for c in bom["components"]}
    assert set(comps) == {"TopSdk", "AcmeWidgetSdk"}, sorted(comps)
    props = {p["name"]: p["value"] for p in comps["AcmeWidgetSdk"]["properties"]}
    assert props["sbom:upstream_sbom:status"] == "missing", props
    assert props["sbom:upstream_sbom:reference"] == "Product/Native/dependencies/AcmeWidgetSdk", props
    assert props["sbomkit:sdk:static_libraries"] == "3", props
    assert props["sbomkit:sdk:static_libraries:names"] == \
        "lib/x64/acmewidget.lib; lib/x64/acmewidget_imp.lib; lib/x86/libacme.a", props
    top = {p["name"]: p["value"] for p in comps["TopSdk"]["properties"]}
    assert top["sbomkit:sdk:static_libraries"] == "0" and "sbomkit:sdk:static_libraries:names" not in top, top
    report = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert report["sdk_container_search"]["not_entered_depth"] == ["d1/d2/d3/d4/d5/d6/d7/d8"], report


def test_auto_manifest_prepares_the_deep_sdk(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    _w(repo / "build.ps1", "msbuild Product.sln" + NL)
    out = tmp_path / "out"
    cp = subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / "analyze_ci_build.py"), "--repo-root", str(repo),
                         "--out-json", str(out / "a.json"), "--out-manifest", str(out / "auto-manifest.json")],
                        capture_output=True, text=True, timeout=300, encoding="utf-8", errors="replace")
    assert cp.returncode == 0, cp.stdout + cp.stderr
    man = json.loads((out / "auto-manifest.json").read_text(encoding="utf-8"))
    dirs = man["suggestions"]["declared_components_dirs"]
    assert "Product/Native/dependencies/AcmeWidgetSdk" in dirs and "dependencies/TopSdk" in dirs, dirs
    assert "AUTO_SDK_DIRS_PREPARED: 2 SDK/package folder(s)" in cp.stdout, cp.stdout
