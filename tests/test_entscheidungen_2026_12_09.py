"""User decisions of 09.12.2026 that change kit behaviour (2.2 to 2.5; 2.1 confirmed what the kit already does).

* 2.2 Soft gate, failed scan: the pipeline call ends with exit 2 as well (before: 0 with SOFT_WARN_SCAN_FAILED, while
  the CI gate step already mapped the line to 2). enforce_gate.py answers 2 in soft mode, the line keeps its name.
* 2.3 SHA-256 of removed file entries goes to the one remaining component with the same location.
* 2.4 Coverage report folders are never entered by the SDK container search.
* 2.5 'UNKNOWN' (Syft) and 'unknown' (kit) are one spelling, counted.
"""

from __future__ import annotations

import datetime
import json
import sys
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
DEMO_REPO = KIT_ROOT / "examples" / "demo-polyglot-repo"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import enforce_gate  # noqa: E402
import enrich_sbom  # noqa: E402
import evaluate_gate  # noqa: E402
import sbom_common  # noqa: E402
import sbom_run_state  # noqa: E402

SHA_A = "a" * 64
SHA_B = "b" * 64


def _enrich(components: list, tmp_path: Path) -> tuple[dict, list]:
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:55555555-5555-4555-8555-555555555555",
           "version": 1, "metadata": {"component": {"type": "application", "bom-ref": "app", "name": "app",
                                                    "version": "1.0.0"}},
           "components": components, "dependencies": []}
    manifest = sbom_common.load_manifest(DEMO_REPO / ".sbom" / "manifest.json")
    notes: list = []
    out = enrich_sbom.enrich_cyclonedx(bom, manifest, scan_root=tmp_path, version_override="1.0.0", notes=notes)
    return out, notes



# --------------------------------------------------------------------------------------------------------- 2.2


def _gate_report(tmp_path: Path, scan_failed: bool) -> Path:
    sbom = tmp_path / "product.cdx.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                                "components": [{"name": "alpha", "version": "1.0.0"}]}), encoding="utf-8")
    grype = tmp_path / "grype.json"
    grype.write_text(json.dumps({"matches": [], **({"scan_failed": True} if scan_failed else {})}), encoding="utf-8")
    manifest = sbom_common.load_manifest(DEMO_REPO / ".sbom" / "manifest.json")
    report, _ = evaluate_gate.evaluate(manifest=manifest, today=datetime.date(2026, 12, 9), sbom_path=str(sbom),
                                       grype_path=str(grype))
    path = tmp_path / "gate-report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    return path


@pytest.mark.parametrize("ci", ["generic", "azure", "github", "teamcity"])
def test_2_2_soft_gate_failed_scan_is_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str], ci: str) -> None:
    report = _gate_report(tmp_path, scan_failed=True)
    assert json.loads(report.read_text(encoding="utf-8"))["scan_failed"] is True
    assert enforce_gate.enforce(report, mode="soft", ci=ci) == 2
    out = capsys.readouterr().out
    line = next(ln for ln in out.splitlines() if ln.startswith("SOFT_WARN_SCAN_FAILED: "))
    assert "exit 2" in line, line
    assert "SucceededWithIssues" not in out, out  # Azure: no 'succeeded' next to an exit 2
    assert enforce_gate.enforce(report, mode="hard", ci=ci) == 2  # unchanged


def test_2_2_counter_check_clean_soft_gate_stays_0(tmp_path: Path) -> None:
    assert enforce_gate.enforce(_gate_report(tmp_path, scan_failed=False), mode="soft") == 0


def test_2_2_ci_verdict_and_pipeline_call_agree(tmp_path: Path) -> None:
    """The CI gate step's verdict (sbom_run_state.gate_verdict, as the wrappers) and the pipeline's Stage 3 (the exit
    code of enforce_gate.py, passed on unchanged by both orchestrators) give the same exit 2."""
    report = _gate_report(tmp_path, scan_failed=True)
    rc_ci, reason = sbom_run_state.gate_verdict(report, gate_hard=False, allow_scanner_ignores=True)
    assert rc_ci == 2 and reason.startswith("SOFT_WARN_SCAN_FAILED:"), (rc_ci, reason)
    assert enforce_gate.enforce(report, mode="soft") == rc_ci
    ps = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8")
    sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    assert "if ($gateExitCode -ne 0) { exit $gateExitCode }" in ps
    assert 'if [[ "$STAGE3_RC" -ne 0 ]]; then exit "$STAGE3_RC"; fi' in sh


# --------------------------------------------------------------------------------------------------------- 2.3


def _file_entry(path: str, sha256: str | None) -> dict:
    entry = {"type": "file", "bom-ref": f"file:{path}", "name": path}
    if sha256:
        entry["hashes"] = [{"alg": "SHA-1", "content": "c" * 40}, {"alg": "SHA-256", "content": sha256}]
    return entry


def _located(name: str, path: str, **extra) -> dict:
    comp = {"type": "library", "bom-ref": f"pkg:generic/{name}@1.0", "name": name, "version": "1.0",
            "purl": f"pkg:generic/{name}@1.0", "properties": [{"name": "syft:location:0:path", "value": path}]}
    comp.update(extra)
    return comp


def _sha256(comp: dict) -> list:
    return [h["content"] for h in comp.get("hashes") or [] if h.get("alg") == "SHA-256"]


def test_2_3_sha256_of_removed_file_entries_goes_to_the_component_at_that_location(tmp_path: Path) -> None:
    comps = [
        _located("tool", "/bin/tool.dll"),                                   # one component there -> transferred
        _file_entry("/bin/tool.dll", SHA_A),
        _located("x", "/lib/shared.dll"), _located("y", "/lib/shared.dll"),  # two components -> not transferred
        _file_entry("/lib/shared.dll", SHA_A),
        _located("npmpkg", "/package-lock.json"),                            # lockfile location -> never
        _file_entry("/package-lock.json", SHA_A),
        _located("own", "/bin/own.dll", hashes=[{"alg": "SHA-256", "content": SHA_B}]),  # conflict -> kept
        _file_entry("/bin/own.dll", SHA_A),
        _file_entry("/nowhere/file.txt", SHA_A),                             # no component there
        _file_entry("/bin/nohash.dll", None),                                # no SHA-256 -> not counted
    ]
    out, notes = _enrich(comps, tmp_path)
    by_name = {c["name"]: c for c in out["components"]}
    assert _sha256(by_name["tool"]) == [SHA_A]
    assert _sha256(by_name["x"]) == [] and _sha256(by_name["y"]) == []
    assert _sha256(by_name["npmpkg"]) == []
    assert _sha256(by_name["own"]) == [SHA_B]
    assert not [c for c in out["components"] if c.get("type") == "file"], "file entries are still removed"
    props = {p["name"]: p["value"] for p in out["metadata"]["properties"]}
    assert props["sbomkit:enrich:file_entry_hashes_transferred"] == "1/5", props
    line = next(n for n in notes if n.startswith("FILE_ENTRY_HASHES_TRANSFERRED: "))
    for part in ("1 of 5", "0 already present", "1 conflict", "1 several components", "1 no component",
                 "1 manifest/lockfile"):
        assert part in line, (part, line)


def test_2_3_same_hash_already_present_is_counted_not_duplicated(tmp_path: Path) -> None:
    out, notes = _enrich([_located("tool", "bin/tool.dll", hashes=[{"alg": "SHA-256", "content": SHA_A}]),
                          _file_entry("/bin/tool.dll", SHA_A)], tmp_path)
    assert _sha256(out["components"][0]) == [SHA_A]
    assert any("1 already present" in n for n in notes if n.startswith("FILE_ENTRY_HASHES_TRANSFERRED")), notes


# --------------------------------------------------------------------------------------------------------- 2.4


def test_2_4_coverage_folders_are_never_entered(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    for rel in ("coverage/lcov-report/vendor/x", "web/coverage/external/y", "src/deep/vendor/z", "third_party/a"):
        (root / rel).mkdir(parents=True)
    result = sbom_common.sdk_container_search(root)
    assert sorted(result["containers"]) == ["src/deep/vendor", "third_party"], result
    assert sorted(result["not_entered_coverage"]) == ["coverage", "web/coverage"], result
    lines = sbom_common.sdk_container_search_lines(result)
    assert any(ln.startswith("SDK_CONTAINER_SEARCH_COVERAGE_SKIPPED: 2 coverage report folder(s) not entered")
               for ln in lines), lines


def test_2_4_counter_check_without_coverage_no_line(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / "vendor" / "a").mkdir(parents=True)
    result = sbom_common.sdk_container_search(root)
    assert result["containers"] == ["vendor"] and result["not_entered_coverage"] == []
    assert sbom_common.sdk_container_search_lines(result) == []


# --------------------------------------------------------------------------------------------------------- 2.5


def test_2_5_unknown_spellings_are_unified_and_counted(tmp_path: Path) -> None:
    comps = [
        {"type": "library", "bom-ref": "a", "name": "a", "version": "UNKNOWN"},
        {"type": "library", "bom-ref": "b", "name": "b", "version": "Unknown", "purl": "pkg:generic/b@Unknown?x=1"},
        {"type": "library", "bom-ref": "c", "name": "c", "version": "unknown"},
        {"type": "library", "bom-ref": "d", "name": "d"},
        {"type": "library", "bom-ref": "e", "name": "e", "version": "1.0", "purl": "pkg:generic/e@1.0"},
    ]
    out, notes = _enrich(comps, tmp_path)
    by_name = {c["name"]: c for c in out["components"]}
    assert {n: by_name[n]["version"] for n in "abcde"} == {"a": "unknown", "b": "unknown", "c": "unknown",
                                                          "d": "unknown", "e": "1.0"}
    assert by_name["b"]["purl"] == "pkg:generic/b@unknown?x=1"
    assert by_name["a"]["purl"] == "pkg:generic/a@unknown", by_name["a"]
    originals = {n: [p["value"] for p in by_name[n].get("properties") or []
                     if p["name"] == enrich_sbom.VERSION_ORIGINAL_PROPERTY] for n in "abc"}
    assert originals == {"a": ["UNKNOWN"], "b": ["Unknown"], "c": []}, originals
    props = {p["name"]: p["value"] for p in out["metadata"]["properties"]}
    assert props["sbomkit:enrich:unknown_versions_unified"] == "2", props
    assert any(n.startswith("VERSION_UNKNOWN_UNIFIED: 2 component version(s)") for n in notes), notes


# --------------------------------------------------------------------------------------------------------- 2.3 review
# Review of 09.12.2026 (P1-1): a component found in several files of different content got the SHA-256 of whichever
# file entry came first (order-dependent) and the others were counted as 'conflict'.


@pytest.mark.parametrize("order", ["ab", "ba"])
def test_2_3_component_with_several_locations_of_different_content_gets_no_hash(tmp_path: Path, order: str) -> None:
    tool = _located("tool", "/bin/tool.exe")
    tool["properties"].append({"name": "syft:location:1:path", "value": "/x64/tool.exe"})
    entries = {"a": _file_entry("/bin/tool.exe", SHA_A), "b": _file_entry("/x64/tool.exe", SHA_B)}
    out, notes = _enrich([tool] + [entries[k] for k in order], tmp_path)
    comp = next(c for c in out["components"] if c["name"] == "tool")
    assert _sha256(comp) == [], comp.get("hashes")
    line = next(n for n in notes if n.startswith("FILE_ENTRY_HASHES_TRANSFERRED: "))
    assert "0 of 2" in line and "1 component(s) ambiguous (2 files, 2 different SHA-256" in line, line
    assert "0 conflict" in line, line


@pytest.mark.parametrize("order", ["ab", "ba"])
def test_2_3_several_locations_with_the_same_content_transfer_once(tmp_path: Path, order: str) -> None:
    tool = _located("tool", "/bin/tool.exe")
    tool["properties"].append({"name": "syft:location:1:path", "value": "/x64/tool.exe"})
    entries = {"a": _file_entry("/bin/tool.exe", SHA_A), "b": _file_entry("/x64/tool.exe", SHA_A)}
    out, notes = _enrich([tool] + [entries[k] for k in order], tmp_path)
    comp = next(c for c in out["components"] if c["name"] == "tool")
    assert _sha256(comp) == [SHA_A]
    line = next(n for n in notes if n.startswith("FILE_ENTRY_HASHES_TRANSFERRED: "))
    assert "2 of 2" in line and "0 component(s) ambiguous" in line, line
