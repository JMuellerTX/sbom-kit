"""Portability and regression tests verifying C1-C8 and multi-CI hardening."""

from __future__ import annotations

import datetime
import io
import json
import os
import shutil
import subprocess
import sys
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
import discover_environment  # noqa: E402
import enforce_gate  # noqa: E402
import enrich_sbom  # noqa: E402
import evaluate_gate  # noqa: E402
import ingest_upstream_sboms  # noqa: E402
import sbom_common  # noqa: E402
import scan_lfs_and_staging  # noqa: E402
import scanner_adapters  # noqa: E402
from py39_compat import write_text_nl  # Path.write_text(newline=) needs Python 3.10


def _create_zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _create_clean_multi_lang_gha_repo(repo: Path) -> None:
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / "internal" / "engine").mkdir(parents=True)
    (repo / "api").mkdir(parents=True)
    (repo / "components").mkdir(parents=True)

    (repo / "pyproject.toml").write_text(
        '[project]\nname = "portable-service"\nversion = "2.4.6"\ndependencies = ["requests>=2.31.0"]\n',
        encoding="utf-8",
    )
    (repo / "go.mod").write_text("module example.org/portable-service\n\ngo 1.22\n", encoding="utf-8")
    (repo / "package.json").write_text(
        json.dumps({"name": "portable-ui", "version": "2.4.6"}, indent=2),
        encoding="utf-8",
    )
    (repo / "internal" / "engine" / "core.go").write_text("package engine\n", encoding="utf-8")
    (repo / "api" / "server.py").write_text("def handle():\n    return 200\n", encoding="utf-8")
    (repo / "components" / "App.ts").write_text("export const v = '2.4.6';\n", encoding="utf-8")
    (repo / ".github" / "workflows" / "ci.yml").write_text(
        "name: CI\n"
        "on: [push, pull_request]\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11\n"
        "      - run: curl -fsSL https://localhost:8080/health || true\n"
        "      - run: go test ./...\n",
        encoding="utf-8",
    )


def test_analyze_ci_build_multi_ci_and_no_false_exclusions(tmp_path: Path) -> None:
    repo = tmp_path / "portable_repo"
    _create_clean_multi_lang_gha_repo(repo)

    analysis = analyze_ci_build.analyze_repo(repo)
    assert "github_actions" in analysis.get("ci_providers", [])
    assert analysis["unreferenced_source_dirs"] == []

    manifest = analyze_ci_build.build_auto_manifest(analysis)
    assert sbom_common.resolve_version_from_file(repo / manifest["product"]["version_source"]) == "2.4.6"

    assert analyze_ci_build._prefers_windows_shell({"ci_files": [{"agent_labels": ["darwin-arm64"]}]}) is False
    assert analyze_ci_build._prefers_windows_shell({"ci_files": [{"agent_labels": ["macos-14"]}]}) is False
    assert analyze_ci_build._prefers_windows_shell({"ci_files": [{"agent_labels": ["win-x64"]}]}) is True

    audit = audit_build_findings.audit_repository(repo)
    assert audit["summary"]["by_severity"]["HIGH"] == 0


def test_c1_trivy_raw_vs_pre_normalized_passthrough(tmp_path: Path) -> None:
    raw_trivy = {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": "app/requirements.txt",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-99999",
                        "PkgName": "urllib3",
                        "InstalledVersion": "1.26.5",
                        "FixedVersion": "2.2.0",
                        "Severity": "CRITICAL",
                        "CVSS": {"nvd": {"V3Score": 9.8}},
                    }
                ],
            }
        ],
    }
    raw_path = tmp_path / "trivy_raw.json"
    norm_path = tmp_path / "trivy_norm.json"
    raw_path.write_text(json.dumps(raw_trivy), encoding="utf-8")

    canon = scanner_adapters.normalize_report(raw_trivy, fmt="auto")
    assert len(canon["vulnerabilities"]) == 1
    assert canon["vulnerabilities"][0]["cve"] == "CVE-2024-99999"
    assert canon["vulnerabilities"][0]["severity"] == "critical"
    norm_path.write_text(json.dumps(canon), encoding="utf-8")

    re_norm = scanner_adapters.normalize_report(canon, fmt="trivy")
    assert len(re_norm["vulnerabilities"]) == 1
    assert re_norm["vulnerabilities"][0]["cve"] == "CVE-2024-99999"

    findings_payload = {
        "schema": "sbom-scanner-canonical-v1",
        "scanner": "trivy",
        "findings": [
            {
                "id": "CVE-2024-88888",
                "package": "openssl",
                "version": "1.1.1k",
                "severity": "HIGH",
                "cvss": 8.1,
                "fixed_version": "3.0.13",
            }
        ],
    }
    norm_findings = scanner_adapters.normalize_report(findings_payload, fmt="trivy")
    assert len(norm_findings["vulnerabilities"]) == 1
    assert norm_findings["vulnerabilities"][0]["cve"] == "CVE-2024-88888"

    manifest = {
        "schema_version": "1.0",
        "product": {"name": "demo", "version": "1.0.0", "supplier": "Example", "author": "Example"},
        "policy": {"fail_on_severities": ["critical", "high"], "only_fixed_for_hard_gate": True},
    }
    today = datetime.date(2026, 11, 27)
    report_raw, _ = evaluate_gate.evaluate(manifest=manifest, today=today, trivy_path=str(raw_path))
    report_pre, _ = evaluate_gate.evaluate(manifest=manifest, today=today, trivy_path=str(norm_path))
    assert report_raw["summary"]["hard_breaches"] >= 1
    assert report_pre["summary"]["hard_breaches"] == report_raw["summary"]["hard_breaches"]


def _build_auto_pipeline_python_repo(repo: Path) -> None:
    (repo / "src").mkdir(parents=True)
    (repo / "vendor" / "zlib").mkdir(parents=True)
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "auto-demo"\nversion = "1.9.0"\ndependencies = []\n',
        encoding="utf-8",
    )
    (repo / "requirements.txt").write_text("requests==2.32.3\n", encoding="utf-8")
    (repo / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
    (repo / "vendor" / "zlib" / "zlib.h").write_text('#define ZLIB_VERSION "1.3.1"\n', encoding="utf-8")


def test_c2_c3_c4_bash_and_ps1_auto_pipeline_resilience(tmp_path: Path) -> None:
    repo = tmp_path / "py_auto_repo"
    _build_auto_pipeline_python_repo(repo)

    raw_trivy = tmp_path / "trivy_empty.json"
    raw_trivy.write_text(json.dumps({"SchemaVersion": 2, "Results": []}), encoding="utf-8")

    # Provide a local fake syft executable (both POSIX sh + Windows cmd) so we prove C2 does NOT short-circuit ecosystem generation
    fakebin = tmp_path / "fakebin"
    fakebin.mkdir()
    syft_stub_py = tmp_path / "fake_syft.py"
    syft_stub_py.write_text(
        "import json, pathlib, sys\n"
        "args = sys.argv[1:]\n"
        "if args and args[0] == 'version':\n"
        "    print('syft 1.18.0')\n"
        "    raise SystemExit(0)\n"
        "out_path = None\n"
        "for i, a in enumerate(args):\n"
        "    if a == '-o' and i + 1 < len(args) and '=' in args[i + 1]:\n"
        "        out_path = pathlib.Path(args[i + 1].split('=', 1)[1])\n"
        "if out_path:\n"
        "    out_path.parent.mkdir(parents=True, exist_ok=True)\n"
        "    out_path.write_text(json.dumps({\n"
        "        'bomFormat': 'CycloneDX',\n"
        "        'specVersion': '1.6',\n"
        "        'components': [{'type': 'library', 'bom-ref': 'pkg:pypi/flask@3.0.0', 'name': 'flask', 'version': '3.0.0', 'purl': 'pkg:pypi/flask@3.0.0'}]\n"
        "    }), encoding='utf-8')\n",
        encoding="utf-8",
    )
    syft_sh = fakebin / "syft"
    write_text_nl(syft_sh, f'#!/bin/sh\n"{sys.executable.replace(chr(92), "/")}" "{syft_stub_py.as_posix()}" "$@"\n', encoding="utf-8", newline="\n")
    # Linux-R5: without the execute bit the kit's PATH lookup (resolve_tool, like `command -v`) rightly skips the
    # stub and takes the next syft on PATH (a real Syft in the Linux image: no flask) -> the stub must be executable
    syft_sh.chmod(0o755)
    syft_cmd = fakebin / "syft.cmd"
    syft_cmd.write_text(f'@echo off\r\n"{sys.executable}" "{syft_stub_py}" %*\r\n', encoding="utf-8")

    # Bash runner (C2: auxiliary vendored_headers part exists, ecosystem gen still runs; C3: no dist/; C4: empty arrays; auto-skip signing)
    bash_exe = Path(r"C:\Program Files\Git\bin\bash.exe")
    if os.name != "nt":  # CR-T05: off Windows the Git Bash path never exists; the bash leg ran nowhere
        bash_exe = Path(shutil.which("bash") or "/nonexistent/bash")
    not_tested: list[str] = []  # CR-T05: a missing runner is a named skip at the end, never a silent pass
    if not bash_exe.exists():
        not_tested.append("bash (run_sbom_pipeline.sh)")
    if bash_exe.exists():
        out_sh = tmp_path / "out_sh"
        parts_sh = out_sh / "parts"
        parts_sh.mkdir(parents=True)
        (parts_sh / "vendored_headers.cdx.json").write_text(
            json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}),
            encoding="utf-8",
        )
        env = {k: v for k, v in os.environ.items() if k != "COSIGN_KEY"}
        env["PYTHON_BIN"] = sys.executable
        env["PATH"] = str(fakebin) + os.pathsep + env.get("PATH", "")
        proc = subprocess.run(
            [
                str(bash_exe),
                str(KIT_ROOT / "scripts" / "run_sbom_pipeline.sh"),
                "--repo-root",
                str(repo),
                "--auto",
                "--skip-grype",
                "--allow-no-scans",
                "--trivy-json",
                str(raw_trivy),
                "--out-dir",
                str(out_sh),
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert proc.returncode == 0, f"Bash pipeline failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        # Linux-R5: name it when the stub is not the syft the dispatcher took (flask comes only from the stub)
        syft_seen = json.loads((parts_sh / "dispatch_summary.json").read_text(encoding="utf-8"))["tool_availability"]["syft"]
        assert syft_seen.get("path") and os.path.normcase(os.path.dirname(syft_seen["path"])) == os.path.normcase(str(fakebin)), syft_seen
        cdx = json.loads((out_sh / "product.cdx.json").read_text(encoding="utf-8"))
        assert cdx["metadata"]["component"]["version"] == "1.9.0"
        assert any(c.get("name") == "flask" for c in cdx.get("components", []))
        part_names = {p.name for p in parts_sh.glob("*.cdx.json")}
        assert any(name not in {"vendored_headers.cdx.json", "upstream_packages.cdx.json"} for name in part_names)

    # PowerShell runner (C5: toolchain pin not enforced by default; auto-skip signing; C2 auxiliary part safety)
    ps_exe = shutil.which("powershell") or shutil.which("pwsh")
    if ps_exe:
        out_ps = tmp_path / "out_ps"
        parts_ps = out_ps / "parts"
        parts_ps.mkdir(parents=True)
        (parts_ps / "upstream_packages.cdx.json").write_text(
            json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}),
            encoding="utf-8",
        )
        env = {k: v for k, v in os.environ.items() if k != "COSIGN_KEY"}
        env["PATH"] = str(fakebin) + os.pathsep + env.get("PATH", "")
        proc = subprocess.run(
            [
                ps_exe,
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(KIT_ROOT / "scripts" / "Invoke-SbomPipeline.ps1"),
                "-RepoRoot",
                str(repo),
                "-Auto",
                "-SkipGrype",
                "-AllowNoScans",
                "-TrivyJson",
                str(raw_trivy),
                "-OutDir",
                str(out_ps),
                "-PythonExe",
                sys.executable,
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert proc.returncode == 0, f"PS pipeline failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        cdx_ps = json.loads((out_ps / "product.cdx.json").read_text(encoding="utf-8"))
        assert cdx_ps["metadata"]["component"]["version"] == "1.9.0"
        assert any(c.get("name") == "flask" for c in cdx_ps.get("components", []))
        part_names_ps = {p.name for p in parts_ps.glob("*.cdx.json")}
        assert any(name not in {"vendored_headers.cdx.json", "upstream_packages.cdx.json"} for name in part_names_ps)
    else:
        not_tested.append("PowerShell (Invoke-SbomPipeline.ps1)")
    if not_tested:
        pytest.skip("SKIP_RUNNER_MISSING: NOT tested: " + ", ".join(not_tested))


def test_c6_c7_and_auditor_false_positives(tmp_path: Path) -> None:
    lines = [
        "curl -H 'Authorization: Basic dXNlcjpzZWNyZXQ=' https://ci.example/api",
        "curl -H 'Authorization: Token tok-999' https://ci.example/api",
        "curl -H 'X-Api-Key: secret-api-key-123' https://ci.example/api",
        "curl -H 'PRIVATE-TOKEN: glpat-123456789' https://ci.example/api",
        "curl -u alice:hunter2 https://ci.example/upload",
        "wget 'https://ci.example/dl?token=abc123&api_key=xyz789'",
        "git clone https://svc:topsecret@git.example.org/org/repo.git",
        '{"password": "pw-value", "apiKey": "ak-value"}',
    ]
    for line in lines:
        redacted = audit_build_findings._redact_line_secrets(line)
        for leaked in ("dXNlcjpzZWNyZXQ=", "tok-999", "secret-api-key-123", "glpat-123456789", "hunter2", "abc123", "xyz789", "topsecret", "pw-value", "ak-value"):
            assert leaked not in redacted, f"Secret '{leaked}' leaked in redacted output: {redacted}"

    # C6: FIND-010 uses real package/reference fields
    staging = tmp_path / "staging"
    staging.mkdir()
    (staging / "mysterylib-2.1.0.zip").write_bytes(_create_zip_bytes({"lib/a.dll": b"MZ"}))
    _, up_report = ingest_upstream_sboms.ingest_packages(staging_dirs=[staging])
    up_report_path = tmp_path / "upstream_report.json"
    up_report_path.write_text(json.dumps(up_report), encoding="utf-8")

    # Benign repo scripts that must NOT trigger false positives on FIND-004/005/006/009
    repo = tmp_path / "clean_audit_repo"
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / "scripts").mkdir(parents=True)
    (repo / ".github" / "workflows" / "ci.yml").write_text(
        "name: CI\n"
        "on: push\n"
        "jobs:\n"
        "  check:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: org/floating-action@main\n"
        "      - run: curl -fsSL https://localhost:8080/health\n"
        "      - run: curl -fsSL https://example.com\n"
        "      - run: tar -czf bundle.tar.gz build/*\n",
        encoding="utf-8",
    )
    (repo / "scripts" / "check.ps1").write_text(
        "$items = @('a')\n"
        "if ($items.Count -ne 0) {\n"
        "  Write-Host 'https://artifacts.example.org:8443/repo'\n"
        "}\n",
        encoding="utf-8",
    )

    report = audit_build_findings.audit_repository(repo, upstream_report_path=up_report_path)
    by_rule: dict[str, list[dict]] = {}
    for f in report["findings"]:
        by_rule.setdefault(f["rule_id"], []).append(f)

    assert len(by_rule.get("FIND-010", [])) == 1
    assert "mysterylib" in by_rule["FIND-010"][0]["message"]
    assert "unknown" not in by_rule["FIND-010"][0]["message"].lower()

    assert "FIND-003" in by_rule
    assert "FIND-009" in by_rule
    assert "FIND-004" not in by_rule
    assert "FIND-005" not in by_rule
    assert "FIND-006" not in by_rule


def test_c8_corrupt_and_encrypted_archives_do_not_crash(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    (staging / "corrupt-1.0.0.zip").write_bytes(b"definitely not a valid zip archive")

    # Create a zip entry with encrypted bit set (flag_bits |= 0x1)
    good_bytes = bytearray(_create_zip_bytes({"secret.txt": b"locked"}))
    # Set bit 0 of general purpose flag in local header (offset 6) and central directory
    good_bytes[6] |= 0x01
    cd_idx = good_bytes.find(b"PK\x01\x02")
    if cd_idx != -1:
        good_bytes[cd_idx + 8] |= 0x01
    (staging / "encrypted-1.0.0.zip").write_bytes(bytes(good_bytes))
    (staging / "healthy-2.0.0.zip").write_bytes(_create_zip_bytes({"readme.txt": b"hello"}))

    lfs_bom = scan_lfs_and_staging.scan_to_cdx(staging_dirs=[staging])
    names = {c["name"] for c in lfs_bom["components"]}
    assert "healthy" in names
    assert any(p.get("name") == "corrupt_or_encrypted_archive" for p in lfs_bom["metadata"]["properties"])

    up_bom, up_report = ingest_upstream_sboms.ingest_packages(staging_dirs=[staging])
    # CR-T08: the corrupt archive itself is named (the placeholder warnings alone satisfied ">= 1")
    assert any("Failed inspecting ZIP archive 'corrupt-1.0.0.zip'" in w for w in up_report["warnings"]), up_report
    assert up_report["counts"]["warnings"] == len(up_report["warnings"])
    assert any(c["name"] == "healthy" for c in up_bom["components"])


def test_vendored_headers_ancestor_isolation_and_extractors(tmp_path: Path) -> None:
    repo = tmp_path / "v26.8"
    (repo / "vendor" / "sqlite").mkdir(parents=True)
    (repo / "vendor" / "sqlite-3.6.18").mkdir(parents=True)
    (repo / "vendor" / "openssl" / "include" / "openssl").mkdir(parents=True)
    (repo / "vendor" / "windivert").mkdir(parents=True)
    (repo / "vendor" / "detours").mkdir(parents=True)
    (repo / "vendor" / "protobuf" / "stubs").mkdir(parents=True)

    (repo / "vendor" / "sqlite" / "sqlite3.h").write_text(
        '#define SQLITE_VERSION "3.46.1"\n', encoding="utf-8"
    )
    (repo / "vendor" / "sqlite-3.6.18" / "sqlite3.h").write_text(
        '#define SQLITE_VERSION "3.46.1"\n', encoding="utf-8"
    )
    (repo / "vendor" / "openssl" / "include" / "openssl" / "opensslv.h").write_text(
        '#define OPENSSL_VERSION_NUMBER 0x101010cfL\n#define OPENSSL_VERSION_TEXT "OpenSSL FIPS 3.1.2"\n',
        encoding="utf-8",
    )
    (repo / "vendor" / "windivert" / "windivert.h").write_text(
        "#define WINDIVERT_VERSION_MAJOR 2\n#define WINDIVERT_VERSION_MINOR 2\n",
        encoding="utf-8",
    )
    (repo / "vendor" / "detours" / "detours.h").write_text(
        "#define DETOURS_VERSION 0x4c0c1\n", encoding="utf-8"
    )
    (repo / "vendor" / "protobuf" / "stubs" / "common.h").write_text(
        "#define GOOGLE_PROTOBUF_VERSION 3021012\n", encoding="utf-8"
    )

    res = detect_vendored_headers.scan_vendored_headers(repo)
    unversioned_sqlite = next(
        d for d in res["detections"] if d["library"] == "sqlite" and d["path"].endswith("vendor/sqlite/sqlite3.h")
    )
    assert unversioned_sqlite["folder_version"] is None
    assert unversioned_sqlite["folder_version_mismatch"] is False

    mismatched_sqlite = next(
        d for d in res["detections"] if d["library"] == "sqlite" and "sqlite-3.6.18" in d["path"]
    )
    assert mismatched_sqlite["folder_version"] == "3.6.18"
    assert mismatched_sqlite["folder_version_mismatch"] is True

    by_lib = {d["library"]: d["version"] for d in res["detections"] if d["library"] != "sqlite"}
    assert "windivert" in by_lib and by_lib["windivert"].startswith("2.2")
    assert by_lib.get("detours") == "4.0.1"
    assert by_lib.get("protobuf") == "3.21.12"
    assert "openssl" in by_lib


def test_ingest_strict_name_version_match_and_base_sbom_merge(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    up_dir = tmp_path / "upstream_sboms"
    staging.mkdir()
    up_dir.mkdir()

    (staging / "foo-1.2.0.zip").write_bytes(_create_zip_bytes({"foo.dll": b"bin"}))

    # False candidates that must NOT match foo-1.2.0
    (up_dir / "foobar-1.2.0.cdx.json").write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {"component": {"name": "foobar", "version": "1.2.0"}},
                "components": [{"type": "library", "bom-ref": "foobar-child", "name": "wrong-child", "version": "9.9.9"}],
            }
        ),
        encoding="utf-8",
    )
    (up_dir / "foo-2.0.0.cdx.json").write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {"component": {"name": "foo", "version": "2.0.0"}},
                "components": [{"type": "library", "bom-ref": "foo2-child", "name": "wrong-v2-child", "version": "2.0.0"}],
            }
        ),
        encoding="utf-8",
    )

    _, rep_nomatch = ingest_upstream_sboms.ingest_packages(staging_dirs=[staging], upstream_sbom_dirs=[up_dir])
    assert rep_nomatch["counts"]["ingested_packages"] == 0
    assert rep_nomatch["counts"]["missing_sboms"] == 1

    # Add exact version match
    (up_dir / "foo-1.2.0.cdx.json").write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {"component": {"name": "foo", "version": "1.2.0"}},
                "components": [{"type": "library", "bom-ref": "foo12-child", "name": "exact-child", "version": "1.0.0"}],
            }
        ),
        encoding="utf-8",
    )

    (staging / "nosbom-0.5.0.zip").write_bytes(_create_zip_bytes({"nosbom.dll": b"bin"}))
    base_sbom_path = tmp_path / "base.cdx.json"
    base_sbom_path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {"component": {"type": "application", "bom-ref": "root-app", "name": "MyApp", "version": "1.0.0"}},
                "components": [{"type": "library", "bom-ref": "base-lib", "name": "base-lib", "version": "0.1.0"}],
                "dependencies": [{"ref": "root-app", "dependsOn": ["base-lib"]}],
                "compositions": [{"aggregate": "complete", "assemblies": ["base-lib"]}],
            }
        ),
        encoding="utf-8",
    )

    merged, rep_match = ingest_upstream_sboms.ingest_packages(
        staging_dirs=[staging],
        upstream_sbom_dirs=[up_dir],
        base_sbom_path=base_sbom_path,
    )
    assert rep_match["counts"]["ingested_packages"] == 1
    assert rep_match["counts"]["missing_sboms"] == 1
    comp_names = {c["name"] for c in merged["components"]}
    assert "exact-child" in comp_names
    assert "wrong-child" not in comp_names
    assert "wrong-v2-child" not in comp_names
    assert "base-lib" in comp_names

    dep_map = {d["ref"]: set(d.get("dependsOn", [])) for d in merged.get("dependencies", [])}
    root_ref = merged["metadata"]["component"]["bom-ref"]
    assert "base-lib" in dep_map.get(root_ref, set())

    missing_comp = next(c for c in merged["components"] if c["name"] == "nosbom")
    assert any("NOASSERTION" in str(er.get("comment", "")) for er in missing_comp.get("externalReferences", []))
    assert any(c.get("aggregate") == "incomplete" for c in merged.get("compositions", []))


def test_bom_api_scoping_nested_deps_and_param_redaction(tmp_path: Path) -> None:
    payload = [
        {
            "project": "Alpha",
            "build_number": "100",
            "name": "Alpha",
            "version": "1.0.0",
            "dependencies": [
                {
                    "name": "mid-lib",
                    "version": "2.0.0",
                    "dependencies": [{"name": "leaf-lib", "version": "3.0.0"}],
                }
            ],
        },
        {
            "project": "Beta",
            "build_number": "200",
            "name": "Beta",
            "version": "9.0.0",
            "dependencies": [{"name": "beta-only-lib", "version": "9.9.9"}],
        },
    ]
    in_file = tmp_path / "bom.json"
    in_file.write_text(json.dumps(payload), encoding="utf-8")

    params_file = tmp_path / "params.json"
    params_file.write_text(
        json.dumps(
            {
                "BRANCH": "main",
                "API_TOKEN": "super-secret-token",
                "DB_PASSWORD": "db-password-123",
                "REPO_URL": "https://ci:pass999@repo.example.org/pkg",
            }
        ),
        encoding="utf-8",
    )

    bom = build_bom_api_to_cdx.convert_bom_api_exports(
        input_paths=[in_file],
        params_path=params_file,
        project="Alpha",
        build="100",
    )
    comp_names = {c["name"] for c in bom["components"]}
    assert {"mid-lib", "leaf-lib"}.issubset(comp_names)
    assert "beta-only-lib" not in comp_names

    dep_map = {d["ref"]: d.get("dependsOn", []) for d in bom.get("dependencies", [])}
    mid_ref = next(c["bom-ref"] for c in bom["components"] if c["name"] == "mid-lib")
    leaf_ref = next(c["bom-ref"] for c in bom["components"] if c["name"] == "leaf-lib")
    assert leaf_ref in dep_map.get(mid_ref, [])

    props_text = json.dumps(bom["metadata"]["properties"])
    for secret in ("super-secret-token", "db-password-123", "pass999"):
        assert secret not in props_text


def test_discover_environment_and_enforce_gate_multi_ci(tmp_path: Path) -> None:
    assert discover_environment._is_non_primary_rel_path("src/test_harness_app/main.py") is False
    assert discover_environment._is_non_primary_rel_path("services/my_examples_service/app.py") is False
    assert discover_environment._is_non_primary_rel_path("tests/unit/test_a.py") is True
    assert discover_environment._is_non_primary_rel_path("vendor/lib/x.c") is True

    py_probe = discover_environment._probe_python("python")
    assert py_probe["available"] is True

    ver_toml = tmp_path / "pyproject.toml"
    ver_toml.write_text('[project]\nname = "x"\nversion = "4.5.6"\n', encoding="utf-8")
    assert sbom_common.resolve_version_from_file(ver_toml) == "4.5.6"

    ver_props = tmp_path / "Directory.Build.props"
    ver_props.write_text("<Project><PropertyGroup><Version>7.8.9</Version></PropertyGroup></Project>", encoding="utf-8")
    assert sbom_common.resolve_version_from_file(ver_props) == "7.8.9"

    assert enrich_sbom._resolve_version({"product": {"version_source": "pyproject.toml"}}, None, scan_root=tmp_path) == "4.5.6"

    # CR-T02: a PASS needs a report that names its basis (evaluate_gate.py writes loaded_scans etc.);
    # the same report without that basis must not pass the hard gate on any CI system.
    gate_report_path = tmp_path / "gate_report.json"
    gate_report_path.write_text(
        json.dumps(
            {
                # Gegenpruefung G2: a report with loaded_scans carries every field evaluate_gate.py writes
                "evaluated_at": "2026-11-29T10:00:00Z",
                "evaluation_date": "2026-11-29",
                "loaded_scans": 1,
                "scanners_loaded": ["grype"],
                "sbom_component_count": 3,
                "allow_no_scans": False,
                "allow_scanner_ignores": False,  # CR-G03 (test_offen_scanner.py)
                "scan_failed": False,
                "scan_errors": [],
                "expired_waivers": [],
                "ship_check_unchecked_allowed": None,  # I2-5 (test_offen_integration2.py)
                "ship_check_private_keys_waived": None,  # int3b (test_nach2_int3b.py)
                "advisory_no_fix_findings": 0,  # I2-7 (test_offen_integration2.py)
                "summary": {"hard_breaches": 0, "advisory_warnings": 0, "waived_findings": 0,
                            "scanner_suppressed_findings": 0},
                "hard_breaches": [],
                "advisory_warnings": [],
                "waived_findings": [],
                "scanner_suppressed_findings": [],
            }
        ),
        encoding="utf-8",
    )
    legacy_report_path = tmp_path / "gate_report_legacy.json"
    legacy_report_path.write_text(
        json.dumps({"scan_failed": False, "hard_breaches": [], "advisory_warnings": [], "waived_findings": []}),
        encoding="utf-8",
    )
    for ci_name in ("github", "gitlab", "azure", "circleci", "bitbucket", "teamcity", "jenkins", "generic"):
        assert enforce_gate.enforce(gate_report_path, "hard", ci=ci_name) == 0
        assert enforce_gate.enforce(legacy_report_path, "hard", ci=ci_name) == 2
