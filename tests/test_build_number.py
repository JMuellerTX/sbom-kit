"""Build number (user decision 02.12.2026): --build-number / -BuildNumber, product.version_build_format."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
TESTS_DIR = Path(__file__).resolve().parent
for _p in (str(SCRIPTS_DIR), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import enrich_sbom  # noqa: E402
import product_meta  # noqa: E402
import sbom_common  # noqa: E402
import test_review_h1_h2_m as h  # noqa: E402  (pipeline runner, summary reader)
import test_pilot_k1_k3_k4_k6 as k  # noqa: E402  (fake syft, fixtures)
import validate_manifest  # noqa: E402

NL = chr(10)
GOOD = ["0", "42", "r42", "1.2", "A9", "b" * 32]
BAD = ["", ".1", "1.", "a..b", "x/y", "+1", "1-2", "1 2", "b" * 33, "%41", "ä",
       # S3 (review 02.12.2026): a line break, trailing or inner (Python re.match and the .NET '$' took 42 + LF)
       "42" + NL, "42" + chr(13) + NL, "4" + NL + "2", NL + "42"]


@pytest.mark.parametrize("value", GOOD + BAD)
def test_build_number_rule(value: str) -> None:
    assert (sbom_common.build_number_problem(value) == "") == (value in GOOD), value


def test_the_pipelines_check_with_the_same_rule() -> None:
    """bash and PowerShell check before any kit step with the regex and the limit of sbom_common."""
    sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    ps = (SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8")
    pattern = sbom_common.BUILD_NUMBER_RE.pattern
    # bash: [[ =~ ]] anchors '$' at the very end of the value; PowerShell: \A...\z (the .NET '$' also matches before a
    # final line break, S3)
    core = pattern[1:-1]
    assert pattern.startswith("^") and pattern.endswith("$")
    assert f"bn_re='{pattern}'" in sh and ("-cnotmatch '" + chr(92) + "A" + core + chr(92) + "z'") in ps
    limit = sbom_common.BUILD_NUMBER_MAX_LENGTH
    assert f"${{#BUILD_NUMBER}} -gt {limit}" in sh and f"$BuildNumber.Length -gt {limit}" in ps
    assert '"$BUILD_NUMBER" == *..*' in sh and "$BuildNumber.Contains('..')" in ps
    # before any kit step: the check comes before the first kit_py / Invoke-ExternalChecked call
    assert sh.index("BUILD_NUMBER_INVALID") < sh.index('kit_py "')
    assert ps.index("BUILD_NUMBER_INVALID") < ps.index("Invoke-ExternalChecked -Exe")


def _repo(tmp_path: Path, fmt: str | None = None, version: str = "1.0.7",
          source: Any = "VERSION") -> tuple[Path, Path, dict[str, Any]]:
    repo = tmp_path / "repo"
    k._w(repo / "VERSION", version + NL)
    k._w(repo / "build.ps1", "param(" + NL + "    [string]$Version = '" + version + "'," + NL + ")" + NL)
    man = k._manifest(name="App", version_source=source)
    if fmt is not None:
        man["product"]["version_build_format"] = fmt
    path = k._write_json(repo / ".sbom" / "manifest.json", man)
    return repo, path, man


@pytest.mark.parametrize("fmt,expected,default", [
    (None, "1.0.7.42", True),
    ("{version}.{build}", "1.0.7.42", False),
    ("{version}+{build}", "1.0.7+42", False),
    ("{version}-{build}", "1.0.7-42", False),
])
def test_the_three_forms_and_the_named_default(tmp_path: Path, fmt: str | None, expected: str, default: bool) -> None:
    repo, path, man = _repo(tmp_path, fmt)
    assert validate_manifest.validate_manifest_data(man) == []
    meta = product_meta.resolve_product_meta(man, path, repo, False, "42")
    assert (meta["version"], meta["version_base"], meta["build_number"], meta["build_applied"]) == (
        expected, "1.0.7", "42", True)
    line = next(n for n in meta["notes"] if n.startswith("PRODUCT_VERSION_BUILD:"))
    assert f"= '{expected}'" in line and "base version '1.0.7'" in line and "(switch)" in line, line
    assert ("default: the manifest sets no product.version_build_format" in line) == default, line


def test_without_the_switch_nothing_changes(tmp_path: Path) -> None:
    repo, path, man = _repo(tmp_path)
    meta = product_meta.resolve_product_meta(man, path, repo, False)
    assert (meta["version"], meta["build_applied"], meta["build_number"]) == ("1.0.7", False, "")
    assert not [n for n in meta["notes"] if "BUILD_NUMBER" in n or "PRODUCT_VERSION_BUILD" in n]


def test_pattern_source_and_string_source_both_take_it(tmp_path: Path) -> None:
    pattern = {"file": "build.ps1", "pattern": r"^\s*\[string\]\$Version\s*=\s*'([0-9][0-9.]*)'"}
    repo, path, man = _repo(tmp_path, source=pattern)
    assert product_meta.resolve_product_meta(man, path, repo, False, "0")["version"] == "1.0.7.0"


@pytest.mark.parametrize("version,build,fmt,msg", [
    ("1.0.7.0", "5", None, "BUILD_NUMBER_FIFTH_PART"),
    ("1.0.7", "1.2", "{version}.{build}", "BUILD_NUMBER_FIFTH_PART"),
    ("1.0.7", "a/b", None, "BUILD_NUMBER_INVALID"),
    ("1.0.7", "", None, "BUILD_NUMBER_INVALID"),
])
def test_unusable_results_stop(tmp_path: Path, version: str, build: str, fmt: str | None, msg: str) -> None:
    repo, path, man = _repo(tmp_path, fmt, version=version)
    with pytest.raises(enrich_sbom.EnrichValueError, match=msg):
        product_meta.resolve_product_meta(man, path, repo, False, build)
    # the plus form has no part limit
    if msg == "BUILD_NUMBER_FIFTH_PART":
        man["product"]["version_build_format"] = "{version}+{build}"
        assert product_meta.resolve_product_meta(man, path, repo, False, build)["version"] == f"{version}+{build}"


def test_the_result_goes_through_the_version_shape_rule() -> None:
    value, line = sbom_common.apply_build_number("1" * 126, "42", "{version}.{build}")
    assert value == "" and line.startswith("BUILD_NUMBER_INVALID:") and "longer than" in line, line


def test_auto_placeholder_gets_no_build_number(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    k._w(repo / "a.c", "int a;" + NL)
    man = k._manifest(name="App")
    meta = product_meta.resolve_product_meta(man, repo / "m.json", repo, True, "42")
    assert (meta["version"], meta["version_placeholder"], meta["build_applied"]) == ("0.0.0", True, False)
    assert any(n.startswith("BUILD_NUMBER_NOT_APPLIED: build number '42' not appended") for n in meta["notes"])


def test_validator_takes_only_the_fixed_forms(tmp_path: Path) -> None:
    _, _, man = _repo(tmp_path, "{version}_{build}")
    assert any("product.version_build_format must be one of" in e for e in validate_manifest.validate_manifest_data(man))


def test_cli_lines_for_bash(tmp_path: Path) -> None:
    repo, path, _ = _repo(tmp_path)
    proc = k._run("product_meta.py", "--manifest", path, "--repo-root", repo, "--build-number", "42", "--format", "lines")
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.splitlines()[1] == "1.0.7.42" and proc.stdout.splitlines()[-3:] == ["1.0.7", "42", "1"]
    # without the switch the six lines stay as they were (bash reads them by position)
    plain = k._run("product_meta.py", "--manifest", path, "--repo-root", repo, "--format", "lines")
    assert plain.returncode == 0 and len(plain.stdout.splitlines()) == 6, plain.stdout
    bad = k._run("product_meta.py", "--manifest", path, "--repo-root", repo, "--build-number", "4/2")
    assert bad.returncode == 2 and "BUILD_NUMBER_INVALID" in bad.stderr


def _summary(out: Path) -> dict[str, Any]:
    return h._summary(out)


@pytest.mark.parametrize("shell", k.SHELLS)
def test_pipelines_append_record_and_refuse(tmp_path: Path, shell: str) -> None:
    syft = k._tool(tmp_path / "tools", "fakesyft", k._SYFT_BODY)
    repo, _, _ = _repo(tmp_path, "{version}+{build}")
    k._w(repo / "deps.txt", "zlib@1.3.2" + NL)
    k._w(repo / "build.sh", "#!/bin/sh" + NL + "echo build" + NL)
    k._w(repo / "dist" / "app.exe", b"MZ")
    bn = ["--build-number", "42"] if shell == "bash" else ["-BuildNumber", "42"]
    extra = ["--allow-partial"] if shell == "bash" else ["-AllowPartial"]
    out = tmp_path / "out"
    proc = h._pipeline(shell, repo, out, syft, k._env(), *extra, *bn)
    log = proc.stdout + proc.stderr
    assert proc.returncode == 0, log[-4000:]
    assert ("PRODUCT_VERSION_BUILD: base version '1.0.7' + build number '42' (switch), form '{version}+{build}' "
            "(manifest product.version_build_format) = '1.0.7+42'") in log, log[-4000:]
    s = _summary(out)
    assert (s["product_version"], s["product_version_base"], s["build_number"]) == ("1.0.7+42", "1.0.7", "42"), s
    sbom = json.loads((out / "product.cdx.json").read_text(encoding="utf-8"))
    root = sbom["metadata"]["component"]
    props = {p["name"]: p["value"] for p in root.get("properties", [])}
    assert root["version"] == "1.0.7+42" and "1.0.7" in str(root.get("bom-ref")), root
    assert props["sbomkit:version:base"] == "1.0.7" and props["sbomkit:version:build_number"] == "42 (switch)", props
    st = json.loads((out / "sbom_status.json").read_text(encoding="utf-8"))
    assert st["product"]["version"] == "1.0.7+42" and st["product"]["version_base"] == "1.0.7", st
    # without the switch: unchanged
    out2 = tmp_path / "out2"
    proc = h._pipeline(shell, repo, out2, syft, k._env(), *extra)
    assert proc.returncode == 0, (proc.stdout + proc.stderr)[-4000:]
    s = _summary(out2)
    assert (s["product_version"], s["product_version_base"], s["build_number"]) == ("1.0.7", "1.0.7", ""), s
    assert "sbomkit:version:base" not in json.dumps(json.loads((out2 / "product.cdx.json").read_text(encoding="utf-8")))
    # unusable: exit 2 before any kit step
    out3 = tmp_path / "out3"
    bad = ["--build-number", "4/2"] if shell == "bash" else ["-BuildNumber", "4/2"]
    proc = h._pipeline(shell, repo, out3, syft, k._env(), *extra, *bad)
    log = proc.stdout + proc.stderr
    assert proc.returncode == 2 and "BUILD_NUMBER_INVALID: " in log, log[-3000:]
    assert "RUN_STATE" not in log and not (out3 / "product.cdx.json").exists(), log[-3000:]
    assert re.search(r"BUILD_NUMBER_INVALID: -{1,2}[Bb]uild-?[Nn]umber '4/2'", log), log[-3000:]
