"""E5 (decision 2026-12-02, "mark, do not block"): the gate names what no scanner could check.

evaluate_gate.py counts the SBOM components with neither purl nor cpe (no vulnerability scanner can match them) and the
components marked as missing their supplier SBOM (sbom:upstream_sbom:status=missing), up to 20 names each, in the gate
report and in named lines of evaluate_gate.py and enforce_gate.py; a pass with such components says so in the
SBOM_GATE_PASS line. The verdict does not change, unless the manifest sets policy.max_unscannable_components (default
off). Run with the real scripts (subprocess), the report checked by enforce_gate.py like any other.
"""
from __future__ import annotations

import copy
import importlib
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
DOCS = KIT_ROOT / "docs"
for _p in (SCRIPTS_DIR, TESTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import enforce_gate  # noqa: E402
import evaluate_gate  # noqa: E402

s97 = importlib.import_module("test_s97_sign_gate")   # kit run fixture for the sign-check seam

STEP = SCRIPTS_DIR / "sbomkit_step.py"
MISSING = {"name": evaluate_gate.UPSTREAM_SBOM_STATUS_PROPERTY, "value": evaluate_gate.UPSTREAM_SBOM_MISSING}


def _comp(name: str, *, purl: bool = True, cpe: bool = False, missing: bool = False, version: str = "1.0") -> dict:
    c: dict = {"type": "library", "name": name, "version": version}
    if purl:
        c["purl"] = f"pkg:generic/{name}@{version}"
    if cpe:
        c["cpe"] = f"cpe:2.3:a:vendor:{name}:{version}:*:*:*:*:*:*:*"
    if missing:
        c["properties"] = [dict(MISSING)]
    return c


MIXED = [
    _comp("with-purl"),
    _comp("cpe-only", purl=False, cpe=True),
    _comp("vendor-sdk", purl=False, missing=True),        # no id AND supplier SBOM missing (a declared SDK)
    _comp("runtime", purl=False),
    _comp("staged-pkg", missing=True),                     # purl, but supplier SBOM missing
    {**_comp("ingested-pkg"), "properties": [{"name": MISSING["name"], "value": "ingested"}]},   # supplier SBOM read
]


def _manifest(policy: dict | None = None) -> dict:
    m = {"schema_version": "1.0", "product": {"name": "E5Demo", "version": "1.0.0"},
         "policy": {"fail_on_severities": ["critical", "high"]}, "waivers": {}}
    if policy:
        m["policy"].update(policy)
    return m


def _py(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(STEP), *args], capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=120, stdin=subprocess.DEVNULL, cwd=str(cwd) if cwd else None)


def _out(cp: subprocess.CompletedProcess) -> str:
    return f"rc={cp.returncode}\n--- stdout ---\n{cp.stdout}\n--- stderr ---\n{cp.stderr}"


def _gate(tmp: Path, comps: list | None, *, policy: dict | None = None, grype: bool = True,
          nested: list | None = None) -> tuple[subprocess.CompletedProcess, dict, Path]:
    tmp.mkdir(parents=True, exist_ok=True)
    (tmp / "manifest.json").write_text(json.dumps(_manifest(policy)), encoding="utf-8")
    args = [str(SCRIPTS_DIR / "evaluate_gate.py"), "--manifest", str(tmp / "manifest.json"), "--out-vex",
            str(tmp / "vex.json"), "--out-report", str(tmp / "gate-report.json"), "--today", "2026-12-02"]
    if comps is not None:
        doc = {"bomFormat": "CycloneDX", "specVersion": "1.6",
               "metadata": {"component": {"type": "application", "name": "E5Demo", "version": "1.0.0"}},
               "components": comps}
        if nested:
            doc["metadata"]["component"]["components"] = nested
        (tmp / "sbom.json").write_text(json.dumps(doc), encoding="utf-8")
        args += ["--sbom", str(tmp / "sbom.json")]
    if grype:
        (tmp / "grype.json").write_text(json.dumps({"matches": [], "descriptor": {"name": "grype"}}), encoding="utf-8")
        args += ["--grype", str(tmp / "grype.json")]
    cp = _py(*args)
    report = json.loads((tmp / "gate-report.json").read_text(encoding="utf-8")) if cp.returncode == 0 else {}
    return cp, report, tmp / "gate-report.json"


def _enforce(report: Path, mode: str) -> subprocess.CompletedProcess:
    return _py(str(SCRIPTS_DIR / "enforce_gate.py"), "--report", str(report), "--mode", mode, "--ci", "generic")


def _lines(text: str, tag: str) -> list[str]:
    return [ln for ln in text.splitlines() if ln.startswith(tag + ": ")]


# ---------------------------------------------------------------------------------------------
# 1. counted, named, in the report and in the lines; the verdict stays
# ---------------------------------------------------------------------------------------------

def test_e5g_counts_and_names_what_no_scanner_can_check(tmp_path: Path) -> None:
    cp, rep, path = _gate(tmp_path, MIXED, nested=[_comp("nested-blob", purl=False)])
    assert cp.returncode == 0, _out(cp)
    assert rep["sbom_component_count"] == 7
    assert rep["sbom_unscannable_components"] == 3, rep
    assert rep["sbom_unscannable_names"] == ["vendor-sdk@1.0", "runtime@1.0", "nested-blob@1.0"], rep
    assert rep["sbom_supplier_sbom_missing"] == 2
    assert rep["sbom_supplier_sbom_missing_names"] == ["vendor-sdk@1.0", "staged-pkg@1.0"]
    assert rep["max_unscannable_components"] is None and rep["hard_breaches"] == []
    un = _lines(cp.stdout, "SBOM_UNSCANNABLE_COMPONENTS")
    sm = _lines(cp.stdout, "SBOM_SUPPLIER_SBOM_MISSING")
    assert un == ["SBOM_UNSCANNABLE_COMPONENTS: 3 of 7 component(s) have neither purl nor cpe: no vulnerability scanner "
                  "can match them: vendor-sdk@1.0, runtime@1.0, nested-blob@1.0; notice, not a finding (the verdict "
                  "does not change)"], _out(cp)
    assert len(sm) == 1 and "2 of 7 component(s) are marked as missing their supplier SBOM "\
        "(sbom:upstream_sbom:status=missing): vendor-sdk@1.0, staged-pkg@1.0; notice" in sm[0], _out(cp)
    for mode in ("hard", "soft"):
        ep = _enforce(path, mode)
        assert ep.returncode == 0, _out(ep)
        # the same two lines (one writer text, bound below) and a PASS line that does not read like a complete check
        assert _lines(ep.stdout, "SBOM_UNSCANNABLE_COMPONENTS") == un and _lines(ep.stdout, "SBOM_SUPPLIER_SBOM_MISSING") == sm
        assert ("SBOM_GATE_PASS (advisory_warnings=0; scanners=1[grype]; sbom_components=7; unscannable=3 (no purl/cpe); "
                "supplier_sbom_missing=2)") in ep.stdout, _out(ep)


def test_e5g_the_verdict_is_the_same_as_without_unscannable_components(tmp_path: Path) -> None:
    """kennzeichnen statt blockieren: per mode the same exit code and the same verdict line head as an SBOM whose
    components all carry a purl (pass, breach and nothing-verified rows)."""
    rows = []
    for label, kwargs in (("pass", {}), ("no_scan", {"grype": False})):
        for comps_name, comps in (("all_purl", [_comp("a"), _comp("b")]),
                                  ("unscannable", [_comp("a"), _comp("b", purl=False, missing=True)])):
            cp, _, path = _gate(tmp_path / label / comps_name, comps, **kwargs)
            if cp.returncode != 0:      # no scanner report: evaluate needs --allow-no-scans; the gate is exit 2 anyway
                rows.append((label, comps_name, "evaluate", cp.returncode))
                continue
            for mode in ("hard", "soft"):
                ep = _enforce(path, mode)
                head = (ep.stdout + ep.stderr).strip().splitlines()[-1].split(" (")[0].split(":")[0]
                rows.append((label, comps_name, mode, ep.returncode, head))
    by = {}
    for r in rows:
        by.setdefault((r[0], r[2]), set()).add(r[3:])
    assert all(len(v) == 1 for v in by.values()), rows
    assert len(rows) >= 6, rows


def test_e5g_more_than_20_names_are_cut_and_counted(tmp_path: Path) -> None:
    comps = [_comp(f"blob{i:02d}", purl=False) for i in range(25)] + [_comp("ok")]
    cp, rep, path = _gate(tmp_path, comps)
    assert cp.returncode == 0, _out(cp)
    assert rep["sbom_unscannable_components"] == 25 and len(rep["sbom_unscannable_names"]) == 20
    assert evaluate_gate.COVERAGE_NAMES_MAX == enforce_gate.COVERAGE_NAMES_MAX == 20
    line = _lines(cp.stdout, "SBOM_UNSCANNABLE_COMPONENTS")[0]
    assert "blob19@1.0 (+5 more); notice" in line and "blob20" not in line, line
    assert _enforce(path, "hard").returncode == 0


def test_e5g_nothing_to_report_writes_zero_and_no_line(tmp_path: Path) -> None:
    cp, rep, path = _gate(tmp_path, [_comp("a"), _comp("b", purl=False, cpe=True)])
    assert cp.returncode == 0, _out(cp)
    assert (rep["sbom_unscannable_components"], rep["sbom_supplier_sbom_missing"]) == (0, 0)
    assert (rep["sbom_unscannable_names"], rep["sbom_supplier_sbom_missing_names"]) == ([], [])
    ep = _enforce(path, "hard")
    text = cp.stdout + ep.stdout
    assert "SBOM_UNSCANNABLE" not in text and "SBOM_SUPPLIER_SBOM_MISSING" not in text
    assert "SBOM_GATE_PASS (advisory_warnings=0; scanners=1[grype]; sbom_components=2)" in ep.stdout, _out(ep)


def test_e5g_nothing_checked_stays_exit_2(tmp_path: Path) -> None:
    """0 components, no SBOM, no scanner report, a missing report: exit 2 as before (never green)."""
    cp, rep, path = _gate(tmp_path / "zero", [])
    assert cp.returncode == 0 and rep["sbom_unscannable_components"] == 0, _out(cp)
    ep = _enforce(path, "hard")
    assert ep.returncode == 2 and "SBOM_HAS_ZERO_COMPONENTS" in ep.stderr, _out(ep)
    cp, rep, path = _gate(tmp_path / "nosbom", None)
    assert cp.returncode == 0, _out(cp)
    assert rep["sbom_component_count"] is None and rep["sbom_unscannable_components"] is None
    assert rep["sbom_supplier_sbom_missing"] is None and rep["sbom_unscannable_names"] == []
    ep = _enforce(tmp_path / "absent.json", "soft")
    assert ep.returncode == 2 and "FATAL_GATE_REPORT_MISSING" in ep.stderr


# ---------------------------------------------------------------------------------------------
# 2. the policy switch (default off)
# ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize(("limit", "breach"), [(5, False), (2, False), (1, True), (0, True)])
def test_e5g_policy_limit_turns_more_into_one_breach(tmp_path: Path, limit: int, breach: bool) -> None:
    cp, rep, path = _gate(tmp_path, MIXED, policy={"max_unscannable_components": limit})
    assert cp.returncode == 0, _out(cp)
    assert rep["max_unscannable_components"] == limit and rep["sbom_unscannable_components"] == 2
    over = [b for b in rep["hard_breaches"] if b.get("reason") == evaluate_gate.UNSCANNABLE_OVER_LIMIT_REASON]
    assert len(over) == (1 if breach else 0) and len(rep["hard_breaches"]) == len(over), rep["hard_breaches"]
    line = _lines(cp.stdout, "SBOM_UNSCANNABLE_COMPONENTS")[0]
    assert line.endswith(f"policy.max_unscannable_components={limit}: "
                         + ("exceeded, hard breach" if breach else "within the limit, notice")), line
    hard, soft = _enforce(path, "hard"), _enforce(path, "soft")
    if breach:
        assert over[0]["category"] == "sbom_coverage" and over[0]["detail"]["names"] == rep["sbom_unscannable_names"]
        assert hard.returncode == 1 and "SBOM_GATE_FAILED: 1 unwaived" in hard.stderr, _out(hard)
        assert "sbom_coverage: " in hard.stderr, _out(hard)
        assert soft.returncode == 0 and "SOFT_WARN_BREACHES: 1 unwaived" in soft.stdout, _out(soft)
    else:
        assert hard.returncode == 0 and "SBOM_GATE_PASS" in hard.stdout, _out(hard)


@pytest.mark.parametrize("value", [-1, True, "3", 1.5, None])
def test_e5g_unusable_limit_is_exit_2_in_gate_validator_and_schema(tmp_path: Path, value: object) -> None:
    cp, _, _ = _gate(tmp_path, MIXED, policy={"max_unscannable_components": value})
    assert cp.returncode == 2 and "policy.max_unscannable_components must be a non-negative integer" in cp.stderr, _out(cp)
    vp =_py(str(SCRIPTS_DIR / "validate_manifest.py"), "--manifest", str(tmp_path / "manifest.json"))
    assert vp.returncode != 0 and "policy.max_unscannable_components" in vp.stdout + vp.stderr, _out(vp)
    schema = json.loads((KIT_ROOT / "schema" / "sbom-manifest.schema.json").read_text(encoding="utf-8"))
    prop = schema["properties"]["policy"]["properties"]["max_unscannable_components"]
    assert prop["type"] == "integer" and prop["minimum"] == 0


def test_e5g_limit_is_a_known_policy_key() -> None:
    import validate_manifest

    assert "max_unscannable_components" in validate_manifest.POLICY_KEYS
    assert evaluate_gate.read_policy({})["max_unscannable_components"] is None
    assert evaluate_gate.read_policy({"max_unscannable_components": 7})["max_unscannable_components"] == 7


# ---------------------------------------------------------------------------------------------
# 3. enforce_gate.py refuses a report whose counts contradict themselves (exit 2, never a pass)
# ---------------------------------------------------------------------------------------------

def _tampered(rep: dict, how: str) -> dict:
    r = copy.deepcopy(rep)
    if how == "names_vs_count":
        r["sbom_unscannable_names"] = r["sbom_unscannable_names"][:1]
    elif how == "count_without_sbom":
        r["sbom_component_count"] = None
    elif how == "count_above_total":
        r["sbom_supplier_sbom_missing"] = 99
    elif how == "names_without_count":
        r["sbom_unscannable_components"] = None
    elif how == "one_field_only":
        del r["sbom_supplier_sbom_missing_names"]
    elif how == "breach_without_limit":
        r["hard_breaches"].append({"category": "sbom_coverage", "reason": evaluate_gate.UNSCANNABLE_OVER_LIMIT_REASON})
        r["summary"]["hard_breaches"] = len(r["hard_breaches"])
    elif how == "limit_exceeded_without_breach":
        r["max_unscannable_components"] = 1
    elif how == "wrong_type":
        r["sbom_unscannable_components"] = "3"
    elif how == "empty_name":
        r["sbom_unscannable_names"][0] = ""
    return r


@pytest.mark.parametrize("how", ["names_vs_count", "count_without_sbom", "count_above_total", "names_without_count",
                                 "one_field_only", "breach_without_limit", "limit_exceeded_without_breach",
                                 "wrong_type", "empty_name"])
def test_e5g_contradicting_report_is_unusable(tmp_path: Path, how: str) -> None:
    cp, rep, path = _gate(tmp_path, MIXED)
    assert cp.returncode == 0 and _enforce(path, "hard").returncode == 0, _out(cp)
    bad = tmp_path / f"bad_{how}.json"
    bad.write_text(json.dumps(_tampered(rep, how)), encoding="utf-8")
    for mode in ("hard", "soft"):
        ep = _enforce(bad, mode)
        assert ep.returncode == 2 and "FATAL_GATE_REPORT_INVALID" in ep.stderr, (how, mode, _out(ep))


def test_e5g_a_report_of_an_older_evaluate_gate_stays_readable(tmp_path: Path) -> None:
    cp, rep, _ = _gate(tmp_path, MIXED)
    old = {k: v for k, v in rep.items() if k not in evaluate_gate.COVERAGE_FIELDS}
    path = tmp_path / "old.json"
    path.write_text(json.dumps(old), encoding="utf-8")
    ep = _enforce(path, "hard")
    assert ep.returncode == 0 and "SBOM_GATE_PASS (advisory_warnings=0; scanners=1[grype]; sbom_components=6)" \
        in ep.stdout, _out(ep)
    assert "SBOM_UNSCANNABLE" not in ep.stdout


# ---------------------------------------------------------------------------------------------
# 4. signing / upload binding unchanged: the fields are part of the report (and of its hash)
# ---------------------------------------------------------------------------------------------

def test_e5g_coverage_fields_are_bound_by_the_report_hash(tmp_path: Path) -> None:
    out = tmp_path / "out"
    s97._kit_run(out, "pass", sbom_after_gate=None)
    report = json.loads((out / "gate-report.json").read_text(encoding="utf-8"))
    assert "sbom_unscannable_components" in report   # the kit's own writer (evaluate) wrote the fields
    for check in ("sign-check", "publish-check"):
        cp = s97._state(check, "--out-dir", str(out), "--gate-hard", "1")
        assert cp.returncode == 0, _out(cp)
    # the report is bound by its hash: a changed count is a changed report (not this run's)
    report["sbom_unscannable_components"] = 0
    (out / "gate-report.json").write_text(json.dumps(report), encoding="utf-8")
    cp = s97._state("sign-check", "--out-dir", str(out), "--gate-hard", "1")
    assert cp.returncode == 2 and "SIGN_REFUSED_NOT_THIS_RUN" in cp.stderr, _out(cp)


# ---------------------------------------------------------------------------------------------
# 5. bindings: one text, one set of strings, the producer's property name
# ---------------------------------------------------------------------------------------------

def test_e5g_evaluate_and_enforce_carry_the_same_strings_and_text(tmp_path: Path) -> None:
    for name in ("UPSTREAM_SBOM_STATUS_PROPERTY", "UPSTREAM_SBOM_MISSING", "COVERAGE_NAMES_MAX",
                 "UNSCANNABLE_OVER_LIMIT_REASON"):
        assert getattr(evaluate_gate, name) == getattr(enforce_gate, name), name
    assert set(evaluate_gate.COVERAGE_FIELDS) <= set(enforce_gate._OPTIONAL_REPORT_FIELDS)
    cp, rep, _ = _gate(tmp_path, MIXED, policy={"max_unscannable_components": 1})
    assert evaluate_gate.sbom_coverage_lines(rep) == enforce_gate._sbom_coverage_lines(rep) != []


def test_e5g_property_name_is_the_one_the_producer_writes() -> None:
    """The gate's strings are bound to the constants of the producer side (sbom_common, written by the ingest step).
    Before the merge of both rounds this test skipped with SKIP_UNTIL_MERGE; since the merge (02.12.2026) a missing
    constant is a failure, never a skip."""
    ingest = (SCRIPTS_DIR / "ingest_upstream_sboms.py").read_text(encoding="utf-8")
    assert f'"{evaluate_gate.UPSTREAM_SBOM_STATUS_PROPERTY}", "{evaluate_gate.UPSTREAM_SBOM_MISSING}"' in ingest \
        or "UPSTREAM_SBOM_STATUS_PROPERTY" in ingest, "ingest_upstream_sboms.py no longer writes the property"
    import sbom_common

    assert hasattr(sbom_common, "UPSTREAM_SBOM_STATUS_PROPERTY") and hasattr(sbom_common, "UPSTREAM_SBOM_MISSING"), \
        "MERGE_SIDE_MISSING: sbom_common.UPSTREAM_SBOM_STATUS_PROPERTY / UPSTREAM_SBOM_MISSING (producer side E5/E6)"
    assert sbom_common.UPSTREAM_SBOM_STATUS_PROPERTY == evaluate_gate.UPSTREAM_SBOM_STATUS_PROPERTY
    assert sbom_common.UPSTREAM_SBOM_MISSING == evaluate_gate.UPSTREAM_SBOM_MISSING


def test_e5g_lines_and_policy_key_are_documented() -> None:
    docs = "\n".join(p.read_text(encoding="utf-8") for p in [*DOCS.glob("*.md"), KIT_ROOT / "README.md"])
    for needle in ("SBOM_UNSCANNABLE_COMPONENTS", "SBOM_SUPPLIER_SBOM_MISSING", "max_unscannable_components",
                   "sbom_unscannable_components", "sbom_supplier_sbom_missing", "unscannable_components_over_limit"):
        assert needle in docs, needle
    assert re.search(r"unscannable=\d+ \(no purl/cpe\)|unscannable=K", docs), "PASS line form not documented"
