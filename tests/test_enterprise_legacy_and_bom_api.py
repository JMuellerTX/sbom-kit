"""Self-contained tests for legacy enterprise CI patterns, BOM API, LFS/staging, headers, upstream SBOMs & findings."""

from __future__ import annotations

import datetime
import io
import json
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import analyze_ci_build  # noqa: E402
import audit_build_findings  # noqa: E402
import build_bom_api_to_cdx  # noqa: E402
import detect_vendored_headers  # noqa: E402
import ingest_upstream_sboms  # noqa: E402
import sbom_common  # noqa: E402
import scan_lfs_and_staging  # noqa: E402
import verify_sbom_compliance  # noqa: E402


def _example_manifest() -> dict:
    return sbom_common.load_manifest(KIT_ROOT / "templates" / "manifest.example.json")


def test_loads_tolerant_json_handles_jsonc_and_urls() -> None:
    raw = """
    {
      // Leading comment
      "url": "https://mirror.example.invalid/repo//path",
      "items": [
        "one", /* block comment */
        "two",
      ],
    }
    """
    parsed = sbom_common.loads_tolerant_json(raw)
    assert parsed["url"] == "https://mirror.example.invalid/repo//path"
    assert parsed["items"] == ["one", "two"]


def test_analyze_ci_build_detects_implicit_groovy_buildnode_kpis_ant_lfs_and_jsonc(tmp_path: Path) -> None:
    repo = tmp_path / "suite"
    (repo / "src").mkdir(parents=True)
    (repo / "old_module").mkdir(parents=True)
    (repo / "ext").mkdir(parents=True)
    (repo / "buildscripts").mkdir(parents=True)

    (repo / "src" / "main.cpp").write_text("int main(){return 0;}\n", encoding="utf-8")
    (repo / "old_module" / "unused.cpp").write_text("// unused\n", encoding="utf-8")
    (repo / "App.sln").write_text(
        'Project("{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}") = "App", "src\\App.vcxproj", "{111}"\nEndProject\n',
        encoding="utf-8",
    )
    (repo / "ext" / "build.xml").write_text("<project name='ext'/>\n", encoding="utf-8")
    (repo / "packages.config").write_text(
        '<?xml version="1.0"?><packages><package id="DotNetZip" version="1.9.8"/></packages>\n',
        encoding="utf-8",
    )
    (repo / ".gitattributes").write_text("*.dll filter=lfs diff=lfs merge=lfs -text\n", encoding="utf-8")
    (repo / "buildscripts" / "common_config.json").write_text(
        '{\n  // trailing comma\n  "core": {"version": "1.2.3",},\n}\n',
        encoding="utf-8",
    )
    (repo / "buildscripts" / "suite.groovy").write_text(
        "buildProfile = new org.example.orbitbuild()\n"
        "properties([parameters([choice(name: 'buildNodeLabel', choices: ['win-vs2022', 'win-legacy'].join('\\n'))])])\n"
        "buildnode(params.buildNodeLabel) {\n"
        "  prebuild {\n"
        "    buildProfile.addOrbitPackage([project: 'CORE', component: 'SDK', componentVersion: '1.0'])\n"
        "    buildProfile.addArtifactory(root: 'ext-local/pkg/', files: ['sdk.zip'], target: 'zips')\n"
        "    buildProfile.addGIT(project: '/org/3rdpartybin.git', branch: 'master', target: 'sdks')\n"
        "    downloadFile('https://files.example.invalid/Object.zip', 'obj.zip')\n"
        "  }\n"
        "  compile { buildKPIs([enableCoverity: true, enableBullseye: 'Auto']) }\n"
        "  delivery { buildProfile.uploadToArtifactory(); buildProfile.publishBuildInfo() }\n"
        "}\n"
        "def bomUrl = 'https://portal.example.invalid/v1/api/Bom/BuildDependencyTable?BuildRecordID=42'\n",
        encoding="utf-8",
    )

    analysis = analyze_ci_build.analyze_repo(repo)
    assert analysis["shared_library_warning"] is True
    assert "org.example.orbitbuild" in analysis["implicit_framework_classes"]
    assert "win-vs2022" in analysis["agent_labels"]
    assert {"Coverity", "Bullseye"}.issubset(set(analysis["scanner_calls"]))
    assert {"addOrbitPackage", "addArtifactory", "addGIT"}.issubset(set(analysis["orbit_dependency_calls"]))
    assert analysis["direct_downloads"]
    assert analysis["bom_api_queries"]
    assert analysis["git_lfs_detected"] is True
    assert analysis["java_ant_detected"] is True
    assert analysis["offline_nuget_detected"] is True
    assert "buildscripts/common_config.json" in analysis["non_strict_json_configs"]


def test_build_bom_api_to_cdx_multi_level_compliant(tmp_path: Path) -> None:
    manifest = _example_manifest()
    top_export = tmp_path / "top.json"
    sub_export = tmp_path / "sub.json"
    params_file = tmp_path / "params.json"

    sbom_common.write_json_no_bom(
        top_export,
        {
            "BuildRecordID": 100,
            "ComponentName": "SuiteInstaller",
            "ComponentVersion": "26.8.0",
            "BuildNumber": "500.1",
            "UpstreamOrbitDependencies": [
                {
                    "ProductLongName": "Platform",
                    "ComponentLongName": "CorePlatform",
                    "ComponentVersion": "26.8.0",
                    "BuildNumber": "410",
                    "PackageNumber": "2",
                    "Type": "OrbitPackage",
                }
            ],
        },
    )
    sbom_common.write_json_no_bom(
        sub_export,
        {
            "BuildRecordID": 101,
            "ComponentName": "CorePlatform",
            "ComponentVersion": "26.8.0",
            "BuildNumber": "410",
            "UpstreamOrbitDependencies": [
                {
                    "ProductLongName": "Crypto",
                    "ComponentLongName": "CryptoSDK",
                    "ComponentVersion": "3.2.1",
                    "BuildNumber": "99",
                    "PackageNumber": "1",
                    "Type": "Orbit",
                }
            ],
        },
    )
    params_file.write_text('{\n  // overrides\n  "CORE_TO_CONSUME": "26.8.0.410.2",\n}\n', encoding="utf-8")

    out_bom = tmp_path / "bom-api.cdx.json"
    cdx = build_bom_api_to_cdx.convert_bom_api_exports(
        input_paths=[top_export, sub_export],
        output_path=out_bom,
        params_path=params_file,
        manifest=manifest,
        product_name="SuiteInstaller",
        product_version="26.8.0",
    )
    assert len(cdx["components"]) == 2
    assert verify_sbom_compliance.audit_sbom(out_bom, manifest) == []


def test_scan_lfs_and_staging_compliant(tmp_path: Path) -> None:
    manifest = _example_manifest()
    repo = tmp_path / "repo"
    (repo / "libs").mkdir(parents=True)
    (repo / "zips").mkdir(parents=True)
    (repo / "node_modules" / "tiny-util").mkdir(parents=True)

    sha_hex = "ab" * 32
    (repo / "libs" / "ext-lib.jar").write_text(
        f"version https://git-lfs.github.com/spec/v1\noid sha256:{sha_hex}\nsize 4096\n",
        encoding="utf-8",
    )
    (repo / "packages.config").write_text(
        '<?xml version="1.0"?><packages><package id="DotNetZip" version="1.9.8"/></packages>\n',
        encoding="utf-8",
    )
    (repo / "node_modules" / "tiny-util" / "package.json").write_text(
        '{"name": "tiny-util", "version": "0.4.2", "license": "MIT"}\n',
        encoding="utf-8",
    )
    sdk_zip = repo / "zips" / "VendorSDK-2.1.0.zip"
    with zipfile.ZipFile(sdk_zip, "w") as zf:
        zf.writestr("include/sdk.h", "#define SDK 1\n")

    checkouts = tmp_path / "checkouts.json"
    sbom_common.write_json_no_bom(
        checkouts,
        [{"name": "3rdpartybin", "repo": "https://git.example.invalid/org/3rdpartybin.git", "branch": "master", "sha": "deadbeef" * 5}],
    )

    out_bom = tmp_path / "lfs-staging.cdx.json"
    cdx = scan_lfs_and_staging.scan_to_cdx(
        repo_root=repo,
        staging_dirs=[repo / "zips"],
        git_checkouts_path=checkouts,
        manifest=manifest,
        output_path=out_bom,
        product_name="Suite",
        product_version="1.0.0",
    )
    names = {c["name"] for c in cdx["components"]}
    assert {"ext-lib", "DotNetZip", "tiny-util"}.issubset(names)
    assert any("VendorSDK" in c["name"] for c in cdx["components"])
    assert verify_sbom_compliance.audit_sbom(out_bom, manifest) == []


def test_detect_vendored_headers_sqlite_folder_mismatch_and_cdx(tmp_path: Path) -> None:
    manifest = _example_manifest()
    repo = tmp_path / "repo"
    (repo / "3rdParty" / "SQLlite" / "sqlite-3.6.18").mkdir(parents=True)
    (repo / "3rdparty" / "zlib").mkdir(parents=True)
    (repo / "tests" / "googletest").mkdir(parents=True)

    (repo / "3rdParty" / "SQLlite" / "sqlite-3.6.18" / "sqlite3.c").write_text(
        '#define SQLITE_VERSION "3.53.2"\n',
        encoding="utf-8",
    )
    (repo / "3rdparty" / "zlib" / "zlib.h").write_text('#define ZLIB_VERSION "1.3.2"\n', encoding="utf-8")
    (repo / "tests" / "googletest" / "gtest.h").write_text("// test framework\n", encoding="utf-8")

    scan = detect_vendored_headers.scan_vendored_headers(repo, manifest=manifest)
    assert any(w["header_version"] == "3.53.2" and "3.6.18" in w["folder_version"] for w in scan["version_mismatch_warnings"])

    out_cdx = tmp_path / "vendored.cdx.json"
    cdx = detect_vendored_headers.to_cyclonedx(scan, manifest=manifest)
    sbom_common.write_json_no_bom(out_cdx, cdx)
    sqlite_comp = next(c for c in cdx["components"] if c["name"] == "sqlite")
    assert sqlite_comp["version"] == "3.53.2"
    assert verify_sbom_compliance.audit_sbom(out_cdx, manifest) == []


def test_ingest_upstream_sboms_cdx_spdx_and_missing_ref(tmp_path: Path) -> None:
    manifest = _example_manifest()
    staging = tmp_path / "zips"
    staging.mkdir()

    # 1. Loaded package with embedded CycloneDX BOM
    pkg1 = staging / "AlphaSDK-1.4.0.zip"
    with zipfile.ZipFile(pkg1, "w") as zf:
        zf.writestr(
            "sbom/alpha.cdx.json",
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.6",
                    "components": [
                        {
                            "bom-ref": "child-openssl",
                            "type": "library",
                            "name": "openssl",
                            "version": "3.0.15",
                            "purl": "pkg:generic/openssl@3.0.15",
                            "licenses": [{"license": {"id": "Apache-2.0"}}],
                        }
                    ],
                }
            ),
        )

    # 2. Loaded package with embedded SPDX 2.3 JSON
    pkg2 = staging / "BetaTools-2.0.0.tar.gz"
    spdx_bytes = json.dumps(
        {
            "spdxVersion": "SPDX-2.3",
            "packages": [
                {
                    "SPDXID": "SPDXRef-expat",
                    "name": "expat",
                    "versionInfo": "2.6.2",
                    "licenseConcluded": "MIT",
                    "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:generic/expat@2.6.2"}],
                }
            ],
        }
    ).encode("utf-8")
    with tarfile.open(pkg2, "w:gz") as tf:
        ti = tarfile.TarInfo("beta.spdx.json")
        ti.size = len(spdx_bytes)
        tf.addfile(ti, io.BytesIO(spdx_bytes))

    # 3. Loaded package with NO SBOM -> explicit incomplete composition + missing reference
    pkg3 = staging / "OpaqueDriverSDK-9.1.0.zip"
    with zipfile.ZipFile(pkg3, "w") as zf:
        zf.writestr("driver.sys", b"MZ-driver")

    out_bom = tmp_path / "upstream.cdx.json"
    out_report = tmp_path / "upstream_report.json"
    cdx, report = ingest_upstream_sboms.ingest_packages(
        staging_dirs=[staging],
        manifest=manifest,
        product_name="Suite",
        product_version="1.0.0",
    )
    sbom_common.write_json_no_bom(out_bom, cdx)
    sbom_common.write_json_no_bom(out_report, report)

    names = {c["name"] for c in cdx["components"]}
    assert {"openssl", "expat"}.issubset(names)
    assert len(report["ingested_sboms"]) == 2
    assert len(report["missing_sbom_references"]) == 1
    assert "OpaqueDriverSDK" in report["missing_sbom_references"][0]["package"]
    assert any(comp.get("aggregate") == "incomplete" for comp in cdx.get("compositions", []))
    assert verify_sbom_compliance.audit_sbom(out_bom, manifest) == []


def test_audit_build_findings_all_rules_and_redaction(tmp_path: Path) -> None:
    manifest = _example_manifest()
    repo = tmp_path / "dirty_repo"
    (repo / "3rdParty" / "sqlite-3.6.18").mkdir(parents=True)
    (repo / "legacy_dead").mkdir(parents=True)
    (repo / "zips").mkdir(parents=True)

    (repo / "3rdParty" / "sqlite-3.6.18" / "sqlite3.c").write_text('#define SQLITE_VERSION "3.53.2"\n', encoding="utf-8")
    (repo / "legacy_dead" / "dead.cpp").write_text("// unused\n", encoding="utf-8")
    (repo / "bad_cfg.json").write_text('{"a": 1,}\n', encoding="utf-8")
    with zipfile.ZipFile(repo / "zips" / "OpaquePkg.zip", "w") as zf:
        zf.writestr("lib.dll", b"MZ")

    secret_val = "SuperSecretTokenValue12345"
    (repo / "Jenkinsfile").write_text(
        f"// build contact: alice.builder@contoso.org\n"
        f"def sha = buildProfile.addGIT(project: '/org/3rdparty.git', branch: 'master')\n"
        f"downloadFile('https://files.example.invalid/Object.zip', 'obj.zip')\n"
        f"def status = utils.silentCmdWithStatus('pkg.cmd')\n"
        f"if (status != 0) {{ log.error('failed non-fatal') }}\n"
        f"def cmd = \"git ls-remote https://{secret_val}@git.example.invalid/org/repo.git\"\n"
        f"log.info(cmd)\n"
        f"bat 'curl -H \"Authorization: Bearer SECRET\" https://api.example.invalid/v1'\n"
        f"buildProfile.stashForUpload([includes: 'BuildResults/**'])\n",
        encoding="utf-8",
    )

    report = audit_build_findings.audit_repository(
        repo_root=repo,
        manifest=manifest,
        staging_dirs=[repo / "zips"],
    )
    rule_ids = {f["rule_id"] for f in report["findings"]}
    assert {
        "FIND-001",
        "FIND-002",
        "FIND-003",
        "FIND-004",
        "FIND-005",
        "FIND-006",
        "FIND-007",
        "FIND-008",
        "FIND-009",
        "FIND-010",
    }.issubset(rule_ids)
    md = audit_build_findings.render_markdown(report)
    assert "alice.builder@contoso.org" not in json.dumps(report)
    assert "alice.builder@contoso.org" not in md
    assert secret_val not in json.dumps(report)


@pytest.mark.skipif(shutil.which("powershell") is None, reason="powershell not available")
def test_assert_toolchain_pin_allows_legacy_toolsets_and_blocks_v145(tmp_path: Path) -> None:
    repo_ok = tmp_path / "legacy_ok"
    repo_ok.mkdir()
    (repo_ok / "LegacyDriver.vcxproj").write_text(
        "<Project><PropertyGroup><PlatformToolset>WindowsKernelModeDriver10.0</PlatformToolset></PropertyGroup>"
        "<PropertyGroup><PlatformToolset>v142</PlatformToolset></PropertyGroup></Project>\n",
        encoding="utf-8",
    )
    proc_ok = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-File",
            str(SCRIPTS_DIR / "Assert-ToolchainPin.ps1"),
            "-RepoRoot",
            str(repo_ok),
            "-OrbitMode",
            "groovy-library",
            "-VCToolsVersionOverride",
            "14.42.34433",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == 0, f"STDOUT:\n{proc_ok.stdout}\nSTDERR:\n{proc_ok.stderr}"

    repo_bad = tmp_path / "vs2026_bad"
    repo_bad.mkdir()
    (repo_bad / "Modern.vcxproj").write_text(
        "<Project><PropertyGroup><PlatformToolset>v145</PlatformToolset></PropertyGroup></Project>\n",
        encoding="utf-8",
    )
    proc_bad = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-File",
            str(SCRIPTS_DIR / "Assert-ToolchainPin.ps1"),
            "-RepoRoot",
            str(repo_bad),
            "-OrbitMode",
            "groovy-library",
            "-VCToolsVersionOverride",
            "14.42.34433",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    # CR-T08: a finding (rc 1) for exactly the two v145 violations, not any crash with a non-zero code
    bad_out = proc_bad.stdout + proc_bad.stderr
    assert proc_bad.returncode == 1, bad_out
    assert "PREFLIGHT_FAIL: Unsupported PlatformToolset 'v145'" in proc_bad.stdout, bad_out
    assert "PREFLIGHT_FAIL (2 violation(s))" in bad_out and "PREFLIGHT_PASS" not in bad_out, bad_out
