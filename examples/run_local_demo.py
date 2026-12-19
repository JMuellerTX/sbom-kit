"""Run an end-to-end offline dry-run of the 3-stage Enterprise SBOM Kit pipeline on the demo polyglot repo."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
DEMO_REPO = KIT_ROOT / "examples" / "demo-polyglot-repo"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from sbom_common import (  # noqa: E402
    bound_part_root_refs,
    neutral_work_dir,
    utc_now_rfc9557,
    walk_components,
    write_json_no_bom,
)
from verify_sbom_compliance import load_part_roots  # noqa: E402


class DemoCheckFailed(Exception):
    """A demo check failed (CR-H11: explicit checks, not 'assert', which 'python -O' removes)."""


def _check(condition: Any, message: str) -> None:
    if not condition:
        raise DemoCheckFailed(message)


def _run_step(step_num: int, title: str, cmd: list[str], cwd: Path) -> str:
    """Execute a subprocess pipeline step, print output, and raise on non-zero exit."""
    print(f"\n[Step {step_num}] {title}")
    print("  CMD:", " ".join(cmd))
    proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, check=False)
    if proc.stdout.strip():
        for line in proc.stdout.strip().splitlines():
            print(f"  | {line}")
    if proc.stderr.strip():
        for line in proc.stderr.strip().splitlines():
            print(f"  ! {line}", file=sys.stderr)
    if proc.returncode != 0:
        raise RuntimeError(f"Step {step_num} ({title}) failed with exit code {proc.returncode}")
    return proc.stdout


def _read_json_no_bom(path: Path) -> dict[str, Any]:
    """Read a JSON object file and assert it has no UTF-8 BOM."""
    raw = path.read_bytes()
    _check(not raw.startswith(b"\xef\xbb\xbf"), f"Unexpected UTF-8 BOM in {path}")
    data = json.loads(raw.decode("utf-8"))
    _check(isinstance(data, dict), f"Expected JSON object in {path}")
    return data


def _assert_sample_subsystem_bom(path: Path) -> None:
    """Verify sample subsystem CycloneDX 1.6 BOM integrity and dependency graph."""
    bom = _read_json_no_bom(path)
    _check(bom.get("bomFormat") == "CycloneDX", f"{path}: bomFormat must be CycloneDX")
    _check(bom.get("specVersion") == "1.6", f"{path}: specVersion must be 1.6")
    _check(str(bom.get("serialNumber", "")).startswith("urn:uuid:"), f"{path}: invalid serialNumber")
    _check(bom.get("version") == 1, f"{path}: version must be 1")

    root = bom.get("metadata", {}).get("component", {})
    root_ref = root.get("bom-ref")
    _check(isinstance(root_ref, str) and root_ref, f"{path}: metadata.component.bom-ref required")

    comp_refs: set[str] = {root_ref}
    for comp in bom.get("components", []):
        cref = comp.get("bom-ref")
        _check(isinstance(cref, str) and cref, f"{path}: component bom-ref required")
        _check(comp.get("name"), f"{path}: component name required")
        _check(comp.get("version"), f"{path}: component version required")
        _check(comp.get("purl") or comp.get("cpe"), f"{path}: component purl or cpe required")
        comp_refs.add(cref)

    deps = bom.get("dependencies", [])
    _check(deps, f"{path}: dependencies[] must not be empty")
    for dep in deps:
        ref = dep.get("ref")
        _check(ref in comp_refs, f"{path}: dangling dependency ref {ref!r}")
        for target in dep.get("dependsOn", []):
            _check(target in comp_refs, f"{path}: dangling dependsOn ref {target!r}")


def _expect_finding(step_num: int, title: str, cmd: list[str], cwd: Path, expect_text: str = "") -> None:
    """Negative control (CR-H11): the kit step must report the planted defect with exit 1.

    Exit 0 means the check would let the leak ship; exit 2 means it checked nothing. Both fail the demo.
    """
    print(f"\n[Negative {step_num}] {title}")
    print("  CMD:", " ".join(cmd))
    proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, check=False)
    for line in (proc.stdout + proc.stderr).strip().splitlines():
        print(f"  | {line}")
    _check(proc.returncode == 1, f"negative control {step_num} ({title}): expected exit 1 (finding), got "
                                 f"{proc.returncode}; the check would not stop this leak")
    _check(expect_text in proc.stdout + proc.stderr,
           f"negative control {step_num} ({title}): exit 1, but the report does not name {expect_text!r}")
    print(f"  | NEGATIVE_CONTROL_DETECTED: {title} (exit 1)")


def _run_negative_controls(manifest: Path, dist_dir: Path, final_sbom: Path, part_roots_file: Path,
                           out_dir: Path) -> int:
    """Plant two leaks and prove that the hygiene and compliance checks of this demo catch them (CR-H11)."""
    neg_dir = out_dir / "negative_controls"
    if neg_dir.exists():
        shutil.rmtree(neg_dir)
    neg_dist = neg_dir / "dist"
    shutil.copytree(dist_dir, neg_dist)
    legacy_dll = DEMO_REPO / "legacy" / "v1_archived" / "obsolete_sdk.dll"
    _check(legacy_dll.is_file(), f"negative control input missing: {legacy_dll}")
    # renamed copy of a legacy file: only its content gives it away
    shutil.copyfile(legacy_dll, neg_dist / "renamed_runtime.dll")
    _expect_finding(
        1,
        "legacy DLL renamed into dist/ is a ship-hygiene finding",
        [sys.executable, str(SCRIPTS_DIR / "verify_ship_hygiene.py"), "--manifest", str(manifest), "--dist-dir",
         str(neg_dist), "--repo-root", str(DEMO_REPO), "--out", str(neg_dir / "ship_check.json")],
        cwd=DEMO_REPO,
        expect_text="renamed_runtime.dll",
    )
    sbom = _read_json_no_bom(final_sbom)
    stripped = None
    for comp in sbom.get("components", []):
        if comp.get("hashes"):
            comp.pop("hashes")
            stripped = comp.get("name")
            break
    _check(stripped, "negative control 2: no component with hashes to strip")
    tampered = neg_dir / "tampered.cdx.json"
    write_json_no_bom(tampered, sbom)
    _expect_finding(
        2,
        f"component '{stripped}' without hashes is a compliance finding",
        [sys.executable, str(SCRIPTS_DIR / "verify_sbom_compliance.py"), "--sbom", str(tampered), "--manifest",
         str(manifest), "--require-hashes", "--require-root-sha512", "--part-roots", str(part_roots_file)],
        cwd=DEMO_REPO,
        expect_text=str(stripped),
    )
    return 2


def _merge_subsystem_boms_fallback(inputs: list[Path], out_path: Path) -> None:
    """Deterministically combine subsystem CycloneDX JSON files when merge_sboms.py is not present."""
    merged_components: list[dict[str, Any]] = []
    merged_dependencies: list[dict[str, Any]] = []
    seen_refs: set[str] = set()
    root_ref = "DemoPolyglotApp@1.2.3"
    sub_roots: list[str] = []

    for path in inputs:
        bom = _read_json_no_bom(path)
        sub_root_ref = bom.get("metadata", {}).get("component", {}).get("bom-ref")
        if isinstance(sub_root_ref, str) and sub_root_ref:
            sub_roots.append(sub_root_ref)
        for comp in bom.get("components", []):
            key = str(comp.get("bom-ref") or comp.get("purl") or f"{comp.get('name')}@{comp.get('version')}")
            if key not in seen_refs:
                seen_refs.add(key)
                merged_components.append(comp)
        merged_dependencies.extend(bom.get("dependencies", []))

    if sub_roots:
        merged_dependencies.insert(0, {"ref": root_ref, "dependsOn": sub_roots})

    combined: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": utc_now_rfc9557(),
            "component": {
                "bom-ref": root_ref,
                "type": "application",
                "name": "DemoPolyglotApp",
                "version": "1.2.3",
            },
        },
        "components": merged_components,
        "dependencies": merged_dependencies,
    }
    write_json_no_bom(out_path, combined)


def _merge_subsystems(inputs: list[Path], out_path: Path, cwd: Path, part_roots_out: Path | None = None) -> None:
    """Merge subsystem SBOMs via scripts/merge_sboms.py if available, else fallback combiner."""
    merge_script = SCRIPTS_DIR / "merge_sboms.py"
    if merge_script.is_file():
        help_res = subprocess.run(
            [sys.executable, str(merge_script), "--help"],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            check=False,
        )
        help_text = help_res.stdout + help_res.stderr
        cmd = [sys.executable, str(merge_script)]
        if "--inputs" in help_text:
            cmd.extend(["--inputs", *[str(p) for p in inputs], "--out", str(out_path)])
        elif "--in" in help_text:
            for p in inputs:
                cmd.extend(["--in", str(p)])
            cmd.extend(["--out", str(out_path)])
        else:
            cmd.extend([str(p) for p in inputs])
            cmd.extend(["--out", str(out_path)])
        if "--product-name" in help_text:
            cmd.extend(["--product-name", "DemoPolyglotApp"])
        if "--product-version" in help_text:
            cmd.extend(["--product-version", "1.2.3"])
        if "--group" in help_text:
            cmd.extend(["--group", "com.example.demo"])
        if part_roots_out is not None and "--part-roots-out" in help_text:
            # G2-gate-03: the part roots this merge kept, outside the SBOM (verify exempts only with this file)
            cmd.extend(["--part-roots-out", str(part_roots_out)])
        _run_step(3, "Merge subsystem SBOMs (merge_sboms.py)", cmd, cwd=cwd)
        return

    print("\n[Step 3] Merge subsystem SBOMs (built-in deterministic combiner)")
    _merge_subsystem_boms_fallback(inputs, out_path)
    print(f"  | MERGED_RAW_SBOM: {out_path} (from {len(inputs)} subsystem files)")


def run_demo(out_dir: Path) -> int:
    """Execute the complete offline 3-stage SBOM demo pipeline and return exit code."""
    manifest = DEMO_REPO / ".sbom" / "manifest.json"
    dist_dir = DEMO_REPO / "dist"
    sample_dir = DEMO_REPO / "sample_inputs"

    cpp_sbom = sample_dir / "subsystem_cpp.cdx.json"
    ui_sbom = sample_dir / "subsystem_ui.cdx.json"
    grype_json = sample_dir / "sample_grype.json"
    trivy_json = sample_dir / "sample_trivy.json"
    blackduck_json = sample_dir / "sample_blackduck.json"

    _assert_sample_subsystem_bom(cpp_sbom)
    _assert_sample_subsystem_bom(ui_sbom)

    out_dir.mkdir(parents=True, exist_ok=True)
    cfg_dir = out_dir / "scanner_cfg"
    merged_raw = out_dir / "merged.raw.cdx.json"
    part_roots_file = out_dir / "part_roots.json"
    final_sbom = out_dir / "DemoPolyglotApp-1.2.3.cdx.json"
    ship_check = out_dir / "ship_check.json"
    out_vex = out_dir / "DemoPolyglotApp-1.2.3.openvex.json"
    out_cdx_vex = out_dir / "DemoPolyglotApp-1.2.3.cdx-vex.json"
    out_report = out_dir / "gate-report.json"
    out_sarif = out_dir / "gate-report.sarif.json"

    print("=== Enterprise SBOM Kit: Offline Polyglot Dry-Run Demo ===")
    print(f"Demo Repo : {DEMO_REPO}")
    print(f"Output Dir: {out_dir}")

    # Stage 1: Manifest, Exclusion Compilation, Merge, Enrich, Verify, Hygiene
    _run_step(
        1,
        "Validate repository .sbom/manifest.json",
        [sys.executable, str(SCRIPTS_DIR / "validate_manifest.py"), "--manifest", str(manifest)],
        cwd=DEMO_REPO,
    )
    _run_step(
        2,
        "Compile exclusion & VEX configs for scanners",
        [
            sys.executable,
            str(SCRIPTS_DIR / "compile_exclusions.py"),
            "--manifest",
            str(manifest),
            "--out-dir",
            str(cfg_dir),
            "--offline-grype-db",
        ],
        cwd=DEMO_REPO,
    )
    _merge_subsystems([cpp_sbom, ui_sbom], merged_raw, cwd=DEMO_REPO, part_roots_out=part_roots_file)
    _run_step(
        4,
        "Enrich merged SBOM (CycloneDX 1.6, BSI/CISA metadata, SHA-512, strip vulns)",
        [
            sys.executable,
            str(SCRIPTS_DIR / "enrich_sbom.py"),
            "--in",
            str(merged_raw),
            "--manifest",
            str(manifest),
            "--out",
            str(final_sbom),
            "--scan-root",
            str(DEMO_REPO),
            "--dist-dir",
            str(dist_dir),
            "--artifact",
            str(dist_dir / "ExampleApp.exe"),
        ],
        cwd=DEMO_REPO,
    )
    _run_step(
        5,
        "Verify SBOM compliance & exclusion integrity (--require-hashes --require-root-sha512)",
        [
            sys.executable,
            str(SCRIPTS_DIR / "verify_sbom_compliance.py"),
            "--sbom",
            str(final_sbom),
            "--manifest",
            str(manifest),
            "--require-hashes",
            "--require-root-sha512",
            "--part-roots",
            str(part_roots_file),
        ],
        cwd=DEMO_REPO,
    )
    _run_step(
        6,
        "Verify shipping dist/ hygiene (no legacy files, private keys, or gtest)",
        [
            sys.executable,
            str(SCRIPTS_DIR / "verify_ship_hygiene.py"),
            "--manifest",
            str(manifest),
            "--dist-dir",
            str(dist_dir),
            # the legacy globs are resolved here (name + SHA-256 of moved/renamed legacy files)
            "--repo-root",
            str(DEMO_REPO),
            "--out",
            str(ship_check),
        ],
        cwd=DEMO_REPO,
    )

    # Stage 2: Non-Blocking Scan + Waiver / VEX Reconciliation
    eval_script = SCRIPTS_DIR / "evaluate_gate.py"
    eval_help = subprocess.run(
        [sys.executable, str(eval_script), "--help"],
        cwd=str(DEMO_REPO),
        capture_output=True,
        text=True,
        check=False,
    )
    eval_help_text = eval_help.stdout + eval_help.stderr
    eval_cmd = [
        sys.executable,
        str(eval_script),
        "--manifest",
        str(manifest),
        "--grype",
        str(grype_json),
        "--sbom",
        str(final_sbom),
        "--ship-check",
        str(ship_check),
        "--out-vex",
        str(out_vex),
        "--out-report",
        str(out_report),
        "--out-sarif",
        str(out_sarif),
    ]
    if "--out-cdx-vex" in eval_help_text:
        eval_cmd.extend(["--out-cdx-vex", str(out_cdx_vex)])
    if "--trivy" in eval_help_text and trivy_json.is_file():
        eval_cmd.extend(["--trivy", str(trivy_json)])
    if "--blackduck" in eval_help_text and blackduck_json.is_file():
        eval_cmd.extend(["--blackduck", str(blackduck_json)])

    _run_step(7, "Evaluate scan reports & waivers -> OpenVEX + gate-report.json", eval_cmd, cwd=DEMO_REPO)

    # Stage 3: Hard Gate Enforcement
    _run_step(
        8,
        "Enforce compliance gate (--mode hard)",
        [
            sys.executable,
            str(SCRIPTS_DIR / "enforce_gate.py"),
            "--report",
            str(out_report),
            "--mode",
            "hard",
            "--ci",
            "generic",
        ],
        cwd=DEMO_REPO,
    )

    sbom_data = _read_json_no_bom(final_sbom)
    ship_data = _read_json_no_bom(ship_check)
    report_data = _read_json_no_bom(out_report)
    vex_data = _read_json_no_bom(out_vex)
    sarif_data = _read_json_no_bom(out_sarif)
    summary = report_data.get("summary", {})

    root_comp = sbom_data.get("metadata", {}).get("component", {})
    _check(sbom_data.get("bomFormat") == "CycloneDX", "final SBOM: bomFormat is not CycloneDX")
    _check(sbom_data.get("specVersion") == "1.6", "final SBOM: specVersion is not 1.6")
    _check("vulnerabilities" not in sbom_data, "final SBOM: embeds vulnerabilities")
    _check(root_comp.get("name") == "DemoPolyglotApp", "final SBOM: root component name is not DemoPolyglotApp")
    _check(root_comp.get("version") == "1.2.3", "final SBOM: root component version is not 1.2.3")
    _check(len(sbom_data.get("components", [])) >= 3, "final SBOM: fewer than 3 components")
    part_roots: list[str] = []
    # the same exemption as verify_sbom_compliance.py: only a part-root mark bound by merge_sboms.py counts
    bound_refs, mark_problems = bound_part_root_refs(sbom_data)
    _check(not mark_problems, f"unbound part-root marks: {mark_problems}")
    # G2-gate-03: and only a part root the merge recorded in its companion file (same serialNumber as the SBOM)
    recorded = {(e["name"], e["version"]) for e in load_part_roots(part_roots_file, sbom_data)}
    # every level (nested components too, as verify_sbom_compliance.py checks them); only a top-level part root can
    # be exempt
    sites, nesting_problems = walk_components(sbom_data)
    _check(not nesting_problems, f"nesting problems: {nesting_problems}")
    for site in sites:
        comp = site.item
        _check(comp.get("name") and comp.get("version"), f"component without name or version: {comp.get('bom-ref')}")
        if (site.depth == 0 and not site.in_metadata and str(comp.get("bom-ref") or "") in bound_refs
                and (str(comp.get("name")), str(comp.get("version"))) in recorded and not comp.get("hashes")):
            # a kept subsystem root (merge_sboms.py), not a shipped file
            part_roots.append(str(comp.get("name")))
        else:
            _check(comp.get("hashes"), f"Component {comp.get('name')} missing hashes")
        _check(comp.get("supplier", {}).get("name"), f"Component {comp.get('name')} without supplier name")
        _check(comp.get("licenses"), f"Component {comp.get('name')} without licenses")
    _check(len(part_roots) < len(sites), "every component is an exempt part root: no hash checked")
    _check(ship_data.get("status") == "pass", f"ship_check status is {ship_data.get('status')!r}, not 'pass'")
    _check(report_data.get("scan_failed") is False, "gate report: scan_failed is not false")
    _check(summary.get("hard_breaches") == 0, f"gate report: {summary.get('hard_breaches')} hard breach(es)")
    _check(int(summary.get("waived_findings") or 0) >= 3, "gate report: fewer than 3 waived findings")
    _check(vex_data.get("@context") == "https://openvex.dev/ns/v0.2.0", "OpenVEX: unexpected @context")
    _check(len(vex_data.get("statements", [])) >= 1, "OpenVEX: no statement")
    _check(sarif_data.get("version") == "2.1.0", "SARIF: version is not 2.1.0")
    if "--out-cdx-vex" in eval_help_text:
        cdx_vex_data = _read_json_no_bom(out_cdx_vex)
        _check(cdx_vex_data.get("bomFormat") == "CycloneDX", "CycloneDX VEX: bomFormat is not CycloneDX")
        _check(cdx_vex_data.get("specVersion") == "1.6", "CycloneDX VEX: specVersion is not 1.6")

    # CR-H11: the demo also proves that the checks catch a leak (a check that never fires would pass the demo too)
    negatives = _run_negative_controls(manifest, dist_dir, final_sbom, part_roots_file, out_dir)

    print("\n=== Demo Summary ===")
    print(f"Final SBOM       : {final_sbom}")
    print(f"Spec Version     : {sbom_data.get('specVersion')}")
    print(f"Product Version  : {sbom_data.get('metadata', {}).get('component', {}).get('version')}")
    print(f"Components       : {len(sbom_data.get('components', []))}")
    print(f"Part Roots       : {len(part_roots)} without hash (exempt): {', '.join(part_roots) or '-'}")
    print(f"Vulns Embedded   : {'vulnerabilities' in sbom_data}")
    print(f"Hard Breaches    : {summary.get('hard_breaches')}")
    print(f"Waived Findings  : {summary.get('waived_findings')}")
    print(f"Advisory Warnings: {summary.get('advisory_warnings')}")
    print(f"Negative Controls: {negatives} of 2 planted leaks detected (exit 1)")
    print("STATUS           : DEMO_PASS")
    return 0


def _run_guarded(out_dir: Path) -> int:
    """run_demo with one failure line instead of a traceback; every failure is exit 1 (DEMO_FAIL)."""
    try:
        return run_demo(out_dir)
    except (DemoCheckFailed, RuntimeError, OSError, ValueError, KeyError) as exc:
        text = f"DEMO_FAIL: {type(exc).__name__}: {exc}".encode("ascii", "backslashreplace").decode("ascii")
        print(text, file=sys.stderr)
        print("STATUS           : DEMO_FAIL")
        return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run local offline SBOM Kit dry-run demo.")
    parser.add_argument("--out-dir", help="Optional output directory (a fresh temporary directory if omitted)")
    args = parser.parse_args(argv)

    if args.out_dir:
        return _run_guarded(Path(args.out_dir).resolve())

    # not tempfile.TemporaryDirectory (fails when it cannot clean up; see sbom_common.neutral_work_dir)
    with neutral_work_dir("sbom_demo_") as tmp_dir:
        return _run_guarded(Path(tmp_dir))


if __name__ == "__main__":
    sys.exit(main())
