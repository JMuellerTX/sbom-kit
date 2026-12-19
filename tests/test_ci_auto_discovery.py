"""Automated tests for Jenkinsfile/build-script auto-discovery and Windows Zero-Config pipeline."""

from __future__ import annotations

import datetime
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import analyze_ci_build  # noqa: E402
import sbom_common  # noqa: E402
import validate_manifest  # noqa: E402


def _build_synthetic_jenkins_repo(repo: Path) -> None:
    (repo / "src").mkdir(parents=True)
    (repo / "tests" / "googletest").mkdir(parents=True)
    (repo / "old_engine").mkdir(parents=True)
    (repo / "build").mkdir(parents=True)
    (repo / "dist").mkdir(parents=True)

    (repo / "build" / "version.txt").write_text("3.5.1\n", encoding="utf-8")
    (repo / "dist" / "sample.exe").write_bytes(b"MZ-release-binary")
    (repo / "src" / "core.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")
    (repo / "tests" / "googletest" / "gtest.h").write_text("// test framework header\n", encoding="utf-8")
    (repo / "old_engine" / "dead.cpp").write_text("// unreferenced legacy file\n", encoding="utf-8")
    (repo / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.24)\n"
        "project(SampleApp LANGUAGES CXX)\n"
        "add_executable(SampleApp src/core.cpp)\n",
        encoding="utf-8",
    )
    (repo / "App.sln").write_text(
        'Project("{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}") = "SampleApp", "src\\SampleApp.vcxproj", "{11111111-1111-1111-1111-111111111111}"\n'
        "EndProject\n",
        encoding="utf-8",
    )
    (repo / "Jenkinsfile").write_text(
        "@Library('enterprise-ci') _\n"
        "pipeline {\n"
        "  agent { label 'win-vs2022-v143' }\n"
        "  stages {\n"
        "    stage('Build') {\n"
        "      when { tag 'v*' }\n"
        "      steps {\n"
        "        withCredentials([string(credentialsId: 'jf-token', variable: 'JF_TOKEN')]) {\n"
        "          powershell '''\n"
        "            call VsDevCmd.bat\n"
        "            conan install . -pr:h vs2022_v143\n"
        "            msbuild App.sln /p:PlatformToolset=v143\n"
        "            jf rt u dist/* repo-local/\n"
        "          '''\n"
        "        }\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "  post {\n"
        "    always { archiveArtifacts artifacts: 'dist/**', allowEmptyArchive: false }\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "Jenkinsfile.release").write_text(
        "node('linux-builder') {\n"
        "  stage('Publish') {\n"
        "    sh 'echo release'\n"
        "    buildProfile.uploadToArtifactory()\n"
        "    signing()\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )


def test_analyze_ci_build_detects_jenkins_toolchains_unreferenced_dirs_and_valid_manifest(tmp_path: Path) -> None:
    repo = tmp_path / "enterprise_app"
    _build_synthetic_jenkins_repo(repo)

    analysis = analyze_ci_build.analyze_repo(repo)
    kinds = {f["path"]: f["kind"] for f in analysis["ci_files"]}
    assert kinds["Jenkinsfile"] == "jenkins_declarative"
    assert kinds["Jenkinsfile.release"] == "jenkins_scripted"

    assert analysis["shared_library_warning"] is True
    assert "enterprise-ci" in analysis["shared_libraries"]

    dec = next(f for f in analysis["ci_files"] if f["path"] == "Jenkinsfile")
    assert "win-vs2022-v143" in dec["agent_labels"]
    assert "powershell" in dec["shells"]
    assert "jf-token" in dec["credentials_ids"]
    assert any("archiveArtifacts" in p or "jf rt u" in p for p in dec["publish_calls"])

    rel = next(f for f in analysis["ci_files"] if f["path"] == "Jenkinsfile.release")
    assert "linux-builder" in rel["agent_labels"]
    assert "sh" in rel["shells"]
    assert rel["signing_hooks"]

    assert "dist" in analysis["detected_output_dirs"]
    assert analysis["detected_version_source"] == "build/version.txt"
    assert "old_engine" in analysis["unreferenced_source_dirs"]
    assert "src" not in analysis["unreferenced_source_dirs"]

    manifest = analyze_ci_build.build_auto_manifest(analysis, today=datetime.date(2026, 11, 27))
    assert validate_manifest.validate_manifest_data(manifest) == []
    excl_globs = {e["glob"] for e in manifest["exclude_paths"]}
    assert "old_engine/**" in excl_globs
    excl_dep_names = {d["name"] for d in manifest["excluded_dependencies"]}
    assert "googletest" in excl_dep_names

    snippet = analyze_ci_build.render_jenkins_snippet(analysis)
    assert "Invoke-SbomPipeline.ps1" in snippet
    assert "-Auto" in snippet

    md = analyze_ci_build.render_analysis_markdown(analysis)
    # CR-T08: the warning block itself; "Shared Library" is in every report (section title) and "@Library" in the input
    assert "> **External Shared Library Detected:** Detected Jenkins @Library(enterprise-ci)" in md, md


@pytest.mark.skipif(shutil.which("powershell") is None, reason="powershell not available")
def test_invoke_sbom_pipeline_ps1_auto_mode_end_to_end(tmp_path: Path) -> None:
    repo = tmp_path / "win_auto_repo"
    _build_synthetic_jenkins_repo(repo)
    out_dir = repo / "build_sbom"
    # G2-pipeline-03 (2026-11-30): a part lying in <out>/parts without a run marker is no longer taken over (the
    # default output directory lies inside the checkout); the upstream part is handed over with -InputPartsDir
    parts_dir = tmp_path / "handoff_parts"
    parts_dir.mkdir(parents=True)

    sbom_common.write_json_no_bom(
        parts_dir / "sub.cdx.json",
        {
            "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": "urn:uuid:11111111-2222-4333-8444-555555555599",
            "version": 1,
            "metadata": {
                "component": {
                    "bom-ref": "sample-sub-root",
                    "type": "application",
                    "name": "SampleApp",
                    "version": "3.5.1",
                    "purl": "pkg:generic/SampleApp@3.5.1",
                }
            },
            "components": [
                {
                    "bom-ref": "pkg:conan/zlib@1.3.1",
                    "type": "library",
                    "name": "zlib",
                    "version": "1.3.1",
                    "purl": "pkg:conan/zlib@1.3.1",
                    "supplier": {"name": "Zlib Maintainers"},
                    "licenses": [{"license": {"id": "Zlib"}}],
                    "properties": [{"name": "bsi:component:filename", "value": "dist/sample.exe"}],
                }
            ],
            "dependencies": [
                {"ref": "sample-sub-root", "dependsOn": ["pkg:conan/zlib@1.3.1"]},
                {"ref": "pkg:conan/zlib@1.3.1", "dependsOn": []},
            ],
        },
    )

    proc = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-File",
            str(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"),
            "-RepoRoot",
            str(repo),
            "-OutDir",
            str(out_dir),
            "-CI",
            "jenkins",
            "-Auto",
            "-SkipSign",
            "-SkipGrype",
            "-AllowNoScans",
            "-SkipToolchainPin",
            "-InputPartsDir",
            str(parts_dir),
            "-PythonExe",
            sys.executable,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert (out_dir / "auto-manifest.json").is_file()
    assert (out_dir / "ci_analysis.json").is_file()
    assert (out_dir / "jenkins_sbom_stage.groovy").is_file()
    assert (out_dir / "product.cdx.json").is_file()

    product_bom = json.loads((out_dir / "product.cdx.json").read_text(encoding="utf-8"))
    assert product_bom["bomFormat"] == "CycloneDX"
    assert product_bom["specVersion"] == "1.6"
    assert product_bom["metadata"]["component"]["version"] == "3.5.1"
