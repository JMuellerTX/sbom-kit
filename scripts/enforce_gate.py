"""Enforce soft vs. hard compliance gate from evaluate_gate.py gate-report.json."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from sbom_common import JsonInputError, read_json_input  # noqa: E402

CI_ALIASES: dict[str, str] = {
    "generic": "generic",
    "auto": "auto",
    "jenkins": "jenkins",
    "teamcity": "teamcity",
    "github": "github",
    "github-actions": "github",
    "gitlab": "gitlab",
    "gitlab-ci": "gitlab",
    "azure": "azure",
    "azure-devops": "azure",
    "circleci": "circleci",
    "bitbucket": "bitbucket",
    "bitbucket-pipelines": "bitbucket",
}

CI_CHOICES: tuple[str, ...] = tuple(CI_ALIASES.keys())


def resolve_ci_platform(ci: str) -> str:
    """Normalize CI provider name or auto-detect from standard CI environment variables."""
    normalized = CI_ALIASES.get((ci or "generic").strip().lower(), "generic")
    if normalized != "auto":
        return normalized

    if os.environ.get("GITHUB_ACTIONS", "").lower() == "true":
        return "github"
    if os.environ.get("GITLAB_CI", "").lower() == "true":
        return "gitlab"
    if os.environ.get("TF_BUILD", "").lower() == "true" or os.environ.get("SYSTEM_TEAMFOUNDATIONCOLLECTIONURI"):
        return "azure"
    if os.environ.get("CIRCLECI", "").lower() == "true":
        return "circleci"
    if os.environ.get("BITBUCKET_BUILD_NUMBER") or os.environ.get("BITBUCKET_PIPELINE_UUID"):
        return "bitbucket"
    if os.environ.get("TEAMCITY_VERSION"):
        return "teamcity"
    if os.environ.get("JENKINS_URL") or os.environ.get("JENKINS_HOME") or os.environ.get("BUILD_TAG", "").startswith("jenkins-"):
        return "jenkins"
    return "generic"


def _escape_teamcity(value: str) -> str:
    return (
        value.replace("|", "||")
        .replace("'", "|'")
        .replace("[", "|[")
        .replace("]", "|]")
        .replace("\n", "|n")
        .replace("\r", "|r")
    )


def _format_breach(item: Any) -> str:
    if not isinstance(item, dict):
        return str(item)
    category = str(item.get("category") or "compliance")
    finding = item.get("finding")
    detail = item.get("detail")
    if isinstance(finding, dict):
        fid = finding.get("id") or finding.get("cve") or finding.get("license") or finding.get("reason") or ""
        comp = finding.get("component") or finding.get("purl") or ""
        ver = finding.get("version") or ""
        parts = [p for p in (str(fid), f"{comp}@{ver}".strip("@")) if p]
        summary = " ".join(parts) if parts else json.dumps(finding, ensure_ascii=False)
        return f"{category}: {summary}"
    return f"{category}: {finding or detail or json.dumps(item, ensure_ascii=False)}"


def _emit_ci_message(ci: str, level: str, message: str) -> None:
    if ci == "github":
        tag = {"error": "error", "warning": "warning"}.get(level, "notice")
        print(f"::{tag}::{message}")
    elif ci == "azure":
        if level in ("error", "warning"):
            print(f"##vso[task.logissue type={level}]{message}")
    elif ci == "teamcity":
        if level in ("error", "warning"):
            safe = _escape_teamcity(message)
            print(f"##teamcity[buildStatus text='{{build.status.text}}; {safe}']")


def _append_github_summary(
    mode: str,
    status: str,
    breaches: list[Any],
    warnings: list[Any],
    scan_errors: list[Any],
) -> None:
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_file:
        return
    lines = [
        "### SBOM Compliance Gate",
        f"- **Mode:** `{mode}`",
        f"- **Status:** `{status}`",
        f"- **Hard Breaches:** {len(breaches)}",
        f"- **Advisory Warnings:** {len(warnings)}",
    ]
    if scan_errors:
        lines.append(f"- **Scan Errors:** {len(scan_errors)}")
    if breaches:
        lines.append("")
        lines.append("| # | Finding |")
        lines.append("|---|---|")
        for idx, b in enumerate(breaches[:10], start=1):
            lines.append(f"| {idx} | `{_format_breach(b)}` |")
    try:
        with Path(summary_file).open("a", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(lines) + "\n")
    except OSError:
        pass


def _is_count(value: Any) -> bool:
    """A counter is a non-negative int; bool, float (0.0) and numeric strings are not (CR-G02)."""
    return type(value) is int and value >= 0


# Every field evaluate_gate.py always writes (its gate_report literal), with the type it writes. A report that names
# its basis ('loaded_scans', i.e. not the legacy format) must carry all of them (Gegenpruefung G2): a hand-written
# {"loaded_scans": 1, "hard_breaches": []} or a report without 'scan_failed' was read as a PASS before.
# tests/test_reviewfix_gate.py binds this table to the writer.
_REQUIRED_REPORT_FIELDS: dict[str, str] = {
    "evaluated_at": "string",
    "evaluation_date": "string",
    "loaded_scans": "count",
    "scanners_loaded": "array",
    "sbom_component_count": "count_or_null",
    "allow_no_scans": "boolean",
    "allow_scanner_ignores": "boolean",
    "scan_failed": "boolean",
    "scan_errors": "array",
    "expired_waivers": "array",
    "ship_check_unchecked_allowed": "count_or_null",  # I2-5
    "ship_check_private_keys_waived": "count_or_null",  # int3b (3)
    "advisory_no_fix_findings": "count",  # I2-7
    "summary": "object",
    "hard_breaches": "array",
    "advisory_warnings": "array",
    "waived_findings": "array",
    "scanner_suppressed_findings": "array",
}
# S10 (2026-11-30): fields evaluate_gate.py writes since the per-scanner no-fix setting; optional, so a report of an
# older evaluate_gate.py stays readable (its lines then say no_fix_hard=not recorded). Present = checked like the
# required ones; tests/test_k2_gate.py binds the table to the writer.
_OPTIONAL_REPORT_FIELDS: dict[str, str] = {
    "only_fixed_for_hard_gate": "boolean",
    "no_fix_hard_scanners": "array",
    # E4 (decision 2026-12-02): containers left unopened by waivers.unopened_containers (older reports: absent)
    "ship_check_declared_unopened": "count_or_null",
    # E5 (decision 2026-12-02): what no scanner could check (evaluate_gate.COVERAGE_FIELDS; older reports: absent)
    "sbom_unscannable_components": "count_or_null",
    "sbom_unscannable_names": "array",
    "sbom_supplier_sbom_missing": "count_or_null",
    "sbom_supplier_sbom_missing_names": "array",
    "max_unscannable_components": "count_or_null",
    # K1 (auto run 03.12.2026): components read statically from a dependency declaration (older reports: absent)
    "sbom_statically_read_components": "count_or_null",
    "sbom_statically_read_names": "array",
    # review 2, P1-A: files in Cargo intermediate directories the ship check did not read, and who accepted that
    "ship_check_cargo_not_checked": "count_or_null",
    "ship_check_cargo_accepted_by": "string_or_null",
}
# review 2, P1-A: same values as evaluate_gate.CARGO_ACCEPTED_BY_VALUES; a hard gate takes only the operator's
CARGO_ACCEPTED_BY_VALUES: tuple[str, ...] = ("operator", "soft_gate_default")
CARGO_ACCEPTED_BY_OPERATOR = "operator"
_CARGO_OPERATOR = (CARGO_ACCEPTED_BY_OPERATOR,)  # a value, not a message id
# same names as evaluate_gate.KNOWN_SCANNERS / NO_FIX_HARD_MARK (bound by tests/test_k2_gate.py)
KNOWN_SCANNERS: tuple[str, ...] = ("grype", "xray", "blackduck", "trivy", "mend")
NO_FIX_HARD_MARK = "no_fix_hard"
# summary.<key> must equal len(<key>) (evaluate_gate.py writes the counts of exactly these lists)
_SUMMARY_COUNTS: tuple[str, ...] = ("hard_breaches", "advisory_warnings", "waived_findings", "scanner_suppressed_findings")
# CR-G03: dispositions of scanner-suppressed findings (same tuple as evaluate_gate._SUPPRESSED_DISPOSITIONS, bound by
# tests/test_offen_scanner.py)
_SUPPRESSED_DISPOSITIONS: tuple[str, ...] = ("hard_breach", "advisory_trusted", "advisory_below_threshold", "waived",
                                             "advisory_no_fix")
# I2-5 / I2-7: the advisory reasons behind ship_check_unchecked_allowed / advisory_no_fix_findings (same strings as
# evaluate_gate.SHIP_UNCHECKED_REASON / NO_FIX_REASON, bound by tests/test_offen_integration2.py)
SHIP_UNCHECKED_REASON = "unchecked_containers_allowed"
NO_FIX_REASON = "no_fix_available"
# int3b (3): the advisory reason behind ship_check_private_keys_waived (same string as
# evaluate_gate.SHIP_KEYS_WAIVED_REASON, bound by tests/test_nach2_int3b.py)
SHIP_KEYS_WAIVED_REASON = "private_keys_waived"
# E4: the advisory reason behind ship_check_declared_unopened (same string as evaluate_gate.SHIP_DECLARED_UNOPENED_REASON)
SHIP_DECLARED_UNOPENED_REASON = "containers_declared_unopened"
# E5: same strings and limit as evaluate_gate.UPSTREAM_SBOM_STATUS_PROPERTY / UPSTREAM_SBOM_MISSING / COVERAGE_NAMES_MAX /
# UNSCANNABLE_OVER_LIMIT_REASON (bound by tests/test_e5g_gate_coverage.py)
UPSTREAM_SBOM_STATUS_PROPERTY = "sbom:upstream_sbom:status"
UPSTREAM_SBOM_MISSING = "missing"
COVERAGE_NAMES_MAX = 20
UNSCANNABLE_OVER_LIMIT_REASON = "unscannable_components_over_limit"
# K1: same strings as evaluate_gate.STATIC_SOURCE_PROPERTY / STATIC_DECLARATION_SOURCES / _COVERAGE_TAGS
STATIC_SOURCE_PROPERTY = "sbomkit:source"
STATIC_DECLARATION_SOURCES = (
    "conan-recipe-static",
    "cmake-static",
    "nuget-static",
    "python-static",
    "java-maven-static",
    "java-gradle-static",
    "cargo-static",
    "docker-static",
    "makefile-static",
)
_COVERAGE_TAGS = {"sbom_unscannable_components": "SBOM_UNSCANNABLE_COMPONENTS",
                  "sbom_supplier_sbom_missing": "SBOM_SUPPLIER_SBOM_MISSING",
                  "sbom_statically_read_components": "SBOM_STATICALLY_READ_COMPONENTS"}


def _suppression_problems(report: dict[str, Any]) -> list[str]:
    """CR-G03: the list of scanner-suppressed findings must agree with what the report decided about them."""
    problems: list[str] = []
    entries = report["scanner_suppressed_findings"]
    counts = dict.fromkeys(_SUPPRESSED_DISPOSITIONS, 0)
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            problems.append(f"'scanner_suppressed_findings[{idx}]' must be an object, got {type(entry).__name__}")
            continue
        disp = entry.get("disposition")
        if disp not in counts:
            problems.append(f"'scanner_suppressed_findings[{idx}].disposition' is {disp!r}, expected one of "
                            + ", ".join(_SUPPRESSED_DISPOSITIONS))
            continue
        counts[disp] += 1
    if problems:
        return problems

    def _flagged(items: list[Any], reason: str | None = None) -> int:
        return sum(1 for i in items if isinstance(i, dict) and i.get("scanner_suppressed") is True
                   and (reason is None or i.get("reason") == reason))

    if counts["advisory_trusted"] and report["allow_scanner_ignores"] is not True:
        problems.append(f"{counts['advisory_trusted']} scanner-suppressed finding(s) listed as advisory_trusted, but "
                        "'allow_scanner_ignores' is false (evaluate_gate.py trusts scanner ignores only with "
                        "--allow-scanner-ignores)")
    breach_flagged = _flagged(report["hard_breaches"])
    if breach_flagged != counts["hard_breach"]:
        problems.append(f"'hard_breaches' flags {breach_flagged} entr(y/ies) as scanner_suppressed but "
                        f"'scanner_suppressed_findings' lists {counts['hard_breach']} with disposition hard_breach")
    trusted_flagged = _flagged(report["advisory_warnings"], "scanner_suppressed_trusted")
    if trusted_flagged != counts["advisory_trusted"]:
        problems.append(f"'advisory_warnings' carries {trusted_flagged} scanner_suppressed_trusted entr(y/ies) but "
                        f"'scanner_suppressed_findings' lists {counts['advisory_trusted']} with disposition advisory_trusted")
    # G2-gate-10: a suppressed finding at a failing severity without a fix is an advisory no_fix_available entry
    no_fix_flagged = _flagged(report["advisory_warnings"], NO_FIX_REASON)
    if no_fix_flagged != counts["advisory_no_fix"]:
        problems.append(f"'advisory_warnings' carries {no_fix_flagged} scanner-suppressed {NO_FIX_REASON} entr(y/ies) but "
                        f"'scanner_suppressed_findings' lists {counts['advisory_no_fix']} with disposition advisory_no_fix")
    if counts["waived"] > len(report["waived_findings"]):
        problems.append(f"'scanner_suppressed_findings' lists {counts['waived']} waived entr(y/ies) but "
                        f"'waived_findings' has only {len(report['waived_findings'])}")
    return problems


def _notice_problems(report: dict[str, Any]) -> list[str]:
    """I2-2/I2-5/I2-7: ship-hygiene breaches, the unchecked-containers notice and the no-fix count must agree with
    the lists evaluate_gate.py derived them from."""
    problems: list[str] = []
    for idx, item in enumerate(report["hard_breaches"]):
        if isinstance(item, dict) and item.get("category") == "ship_hygiene":
            detail = item.get("detail")
            status = detail.get("status") if isinstance(detail, dict) else None
            if status != "fail":
                problems.append(f"'hard_breaches[{idx}]' is a ship_hygiene breach with status {status!r:.40}; "
                                "evaluate_gate.py records only status 'fail' as a breach (incomplete/error are scan_errors)")
    notices = [a for a in report["advisory_warnings"] if isinstance(a, dict) and a.get("reason") == SHIP_UNCHECKED_REASON]
    allowed = report["ship_check_unchecked_allowed"]
    noted = [a.get("detail", {}).get("unchecked_allowed") if isinstance(a.get("detail"), dict) else None for a in notices]
    if (allowed or 0) == 0:
        if notices:
            problems.append(f"'ship_check_unchecked_allowed'={allowed!r} but 'advisory_warnings' carries {len(notices)} "
                            f"{SHIP_UNCHECKED_REASON} notice(s)")
    elif noted != [allowed]:
        problems.append(f"'ship_check_unchecked_allowed'={allowed} but the {SHIP_UNCHECKED_REASON} notice(s) in "
                        f"'advisory_warnings' state {noted!r:.60}")
    # int3b (3): shipped private keys accepted by waiver: the count and the notice agree, else the report is invalid
    key_notices = [a for a in report["advisory_warnings"] if isinstance(a, dict) and a.get("reason") == SHIP_KEYS_WAIVED_REASON]
    waived = report["ship_check_private_keys_waived"]
    key_noted = [a.get("detail", {}).get("private_keys_waived") if isinstance(a.get("detail"), dict) else None
                 for a in key_notices]
    key_files = [len(a["detail"]["files"]) if isinstance(a.get("detail"), dict) and isinstance(a["detail"].get("files"), list)
                 else None for a in key_notices]
    if (waived or 0) == 0:
        if key_notices:
            problems.append(f"'ship_check_private_keys_waived'={waived!r} but 'advisory_warnings' carries {len(key_notices)} "
                            f"{SHIP_KEYS_WAIVED_REASON} notice(s)")
    elif key_noted != [waived] or (waived <= 100 and key_files != [waived]):
        problems.append(f"'ship_check_private_keys_waived'={waived} but the {SHIP_KEYS_WAIVED_REASON} notice(s) in "
                        f"'advisory_warnings' state {key_noted!r:.60} with {key_files!r:.40} file(s)")
    # E4: containers declared unopened: the count (optional field) and the notice agree
    declared_notices = [a for a in report["advisory_warnings"]
                        if isinstance(a, dict) and a.get("reason") == SHIP_DECLARED_UNOPENED_REASON]
    declared = report.get("ship_check_declared_unopened")
    declared_noted = [a.get("detail", {}).get("declared_unopened") if isinstance(a.get("detail"), dict) else None
                      for a in declared_notices]
    if not (type(declared) is int and declared > 0):
        if declared_notices:
            problems.append(f"'ship_check_declared_unopened'={declared!r} but 'advisory_warnings' carries "
                            f"{len(declared_notices)} {SHIP_DECLARED_UNOPENED_REASON} notice(s)")
    elif declared_noted != [declared]:
        problems.append(f"'ship_check_declared_unopened'={declared} but the {SHIP_DECLARED_UNOPENED_REASON} notice(s) in "
                        f"'advisory_warnings' state {declared_noted!r:.60}")
    no_fix = sum(1 for a in report["advisory_warnings"] if isinstance(a, dict) and a.get("reason") == NO_FIX_REASON)
    if report["advisory_no_fix_findings"] != no_fix:
        problems.append(f"'advisory_no_fix_findings'={report['advisory_no_fix_findings']} but 'advisory_warnings' carries "
                        f"{no_fix} {NO_FIX_REASON} entr(y/ies)")
    problems.extend(_no_fix_hard_problems(report))
    return problems


def _no_fix_hard_problems(report: dict[str, Any]) -> list[str]:
    """S10: the optional no-fix fields are of the written shape, and an entry marked no_fix_hard rests on them."""
    problems: list[str] = []
    for key, kind in _OPTIONAL_REPORT_FIELDS.items():
        if key in report and not _type_ok(report[key], kind):
            problems.append(f"'{key}' must be a {kind.replace('_', ' ')}, got {type(report[key]).__name__} {report[key]!r:.60}")
    if problems:
        return problems
    problems.extend(_coverage_problems(report))
    cargo_n = report.get("ship_check_cargo_not_checked")
    cargo_by = report.get("ship_check_cargo_accepted_by")
    if cargo_by is not None and cargo_by not in CARGO_ACCEPTED_BY_VALUES:
        problems.append(f"'ship_check_cargo_accepted_by' is {cargo_by!r:.40}, expected one of "
                        + ", ".join(CARGO_ACCEPTED_BY_VALUES))
    elif cargo_by is not None and not (type(cargo_n) is int and cargo_n > 0):
        problems.append(f"'ship_check_cargo_accepted_by'={cargo_by!r} but 'ship_check_cargo_not_checked'={cargo_n!r}")
    names = report.get("no_fix_hard_scanners")
    if names is not None:
        unknown = [n for n in names if n not in KNOWN_SCANNERS]
        if unknown:
            problems.append(f"'no_fix_hard_scanners' names {unknown[0]!r:.40}, expected scanner names out of "
                            + ", ".join(KNOWN_SCANNERS))
        elif len(set(names)) != len(names):
            problems.append(f"'no_fix_hard_scanners' names a scanner more than once: {names!r:.80}")
    marked = [i for i in list(report["hard_breaches"]) + list(report["advisory_warnings"])
              if isinstance(i, dict) and NO_FIX_HARD_MARK in i]
    if any(i[NO_FIX_HARD_MARK] is not True for i in marked):
        problems.append(f"'{NO_FIX_HARD_MARK}' on a finding must be true")
    elif marked and (not names or report.get("only_fixed_for_hard_gate", True) is not True):
        problems.append(f"{len(marked)} finding(s) marked {NO_FIX_HARD_MARK}, but the report names no scanner in "
                        "'no_fix_hard_scanners' (or only_fixed_for_hard_gate is false)")
    return problems


def _coverage_problems(report: dict[str, Any]) -> list[str]:
    """E5: each count and its names agree (names = the first COVERAGE_NAMES_MAX, none without a count), a count is not
    above sbom_component_count, and the limit breach is there exactly when the count exceeds the recorded limit."""
    problems: list[str] = []
    total = report.get("sbom_component_count")
    for field, names_field in (("sbom_unscannable_components", "sbom_unscannable_names"),
                               ("sbom_supplier_sbom_missing", "sbom_supplier_sbom_missing_names"),
                               ("sbom_statically_read_components", "sbom_statically_read_names")):
        if field not in report and names_field not in report:
            continue
        if field not in report or names_field not in report:
            problems.append(f"'{field}' and '{names_field}' are written together (one of them is missing)")
            continue
        count = report[field]
        names = report[names_field]
        if not all(isinstance(n, str) and n for n in names):
            problems.append(f"'{names_field}' must list component names (non-empty strings)")
        elif count is None and names:
            problems.append(f"'{field}' is null but '{names_field}' lists {len(names)} name(s)")
        elif count is not None and len(names) != min(count, COVERAGE_NAMES_MAX):
            problems.append(f"'{field}'={count} but '{names_field}' lists {len(names)} name(s) (expected "
                            f"{min(count, COVERAGE_NAMES_MAX)})")
        elif type(count) is int and type(total) is int and count > total:
            problems.append(f"'{field}'={count} exceeds 'sbom_component_count'={total}")
        elif type(count) is int and total is None:
            problems.append(f"'{field}'={count} but 'sbom_component_count' is null (no SBOM was read)")
    over = [b for b in report.get("hard_breaches") or []
            if isinstance(b, dict) and b.get("reason") == UNSCANNABLE_OVER_LIMIT_REASON]
    limit = report.get("max_unscannable_components")
    count = report.get("sbom_unscannable_components")
    expected = 1 if type(limit) is int and type(count) is int and count > limit else 0
    if len(over) != expected:
        problems.append(f"'hard_breaches' carries {len(over)} {UNSCANNABLE_OVER_LIMIT_REASON} entr(y/ies), expected "
                        f"{expected} (sbom_unscannable_components={count!r}, max_unscannable_components={limit!r})")
    return problems


def _sbom_coverage_lines(report: dict[str, Any]) -> list[str]:
    """E5 lines (ASCII; same text as evaluate_gate.sbom_coverage_lines, bound by tests/test_e5g_gate_coverage.py)."""
    lines: list[str] = []
    total = report.get("sbom_component_count")
    limit = report.get("max_unscannable_components")
    for field, names_field, what in (
            ("sbom_unscannable_components", "sbom_unscannable_names",
             "have neither purl nor cpe: no vulnerability scanner can match them"),
            ("sbom_supplier_sbom_missing", "sbom_supplier_sbom_missing_names",
             f"are marked as missing their supplier SBOM ({UPSTREAM_SBOM_STATUS_PROPERTY}={UPSTREAM_SBOM_MISSING})"),
            ("sbom_statically_read_components", "sbom_statically_read_names",
             f"were read statically from a dependency declaration, not resolved ({STATIC_SOURCE_PROPERTY} "
             f"{'/'.join(STATIC_DECLARATION_SOURCES)}): their own dependencies are unknown")):
        count = report.get(field)
        if not (type(count) is int and count > 0):
            continue
        names = [str(n) for n in report.get(names_field) or []]
        shown = ", ".join(names) + (f" (+{count - len(names)} more)" if count > len(names) else "")
        if field == "sbom_unscannable_components" and type(limit) is int:
            verdict = (f"policy.max_unscannable_components={limit}: "
                       + ("exceeded, hard breach" if count > limit else "within the limit, notice"))
        else:
            verdict = "notice, not a finding (the verdict does not change)"
        tag = _COVERAGE_TAGS[field]
        lines.append(f"{tag}: {count} of {total} component(s) {what}: {shown}; {verdict}")
    return [ln.encode("ascii", "backslashreplace").decode("ascii") for ln in lines]


def _no_fix_setting_text(report: dict[str, Any]) -> str:
    """S10: the setting the no-fix lines name (same text as evaluate_gate.no_fix_setting_text; 'not recorded' for a
    report of an older evaluate_gate.py)."""
    names = report.get("no_fix_hard_scanners")
    if not isinstance(names, list):
        return "only_fixed_for_hard_gate=true; no_fix_hard=not recorded"
    only_fixed = report.get("only_fixed_for_hard_gate", True)
    return (f"only_fixed_for_hard_gate={'true' if only_fixed else 'false'}; "
            f"no_fix_hard={','.join(str(n) for n in names) if names else 'none'}")


def _type_ok(value: Any, kind: str) -> bool:
    if kind == "string":
        return isinstance(value, str) and bool(value.strip())
    if kind == "count":
        return _is_count(value)
    if kind == "count_or_null":
        return value is None or _is_count(value)
    if kind == "string_or_null":
        return value is None or (isinstance(value, str) and bool(value.strip()))
    if kind == "boolean":
        return isinstance(value, bool)
    if kind == "array":
        return isinstance(value, list)
    if kind == "object":
        return isinstance(value, dict)
    return False


def _complete_report_problems(report: dict[str, Any]) -> list[str]:
    """G2: a report in the current format ('loaded_scans' present) must be complete and free of contradictions."""
    problems: list[str] = []
    for key, kind in _REQUIRED_REPORT_FIELDS.items():
        if key not in report:
            problems.append(f"required field '{key}' is missing (evaluate_gate.py always writes it)")
        elif not _type_ok(report[key], kind):
            problems.append(f"'{key}' must be a {kind.replace('_', ' ')}, got {type(report[key]).__name__} {report[key]!r:.60}")
    if problems:
        return problems
    names = report["scanners_loaded"]
    bad_names = [n for n in names if not (isinstance(n, str) and n.strip())]
    if bad_names:
        problems.append(f"'scanners_loaded' must list scanner names (non-empty strings), got {bad_names[0]!r}")
    elif len(set(names)) != len(names):
        problems.append(f"'scanners_loaded' names a scanner more than once: {names!r}")
    if len(names) != report["loaded_scans"]:
        problems.append(f"'loaded_scans'={report['loaded_scans']} but 'scanners_loaded' names {len(names)} scanner(s)")
    if report["scan_failed"] != bool(report["scan_errors"]):
        problems.append(
            f"'scan_failed'={str(report['scan_failed']).lower()} contradicts 'scan_errors' "
            f"({len(report['scan_errors'])} entr(y/ies)); evaluate_gate.py writes scan_failed = bool(scan_errors)"
        )
    summary = report["summary"]
    for key in _SUMMARY_COUNTS:
        if key not in summary:
            problems.append(f"'summary.{key}' is missing")
        elif not _is_count(summary[key]):
            problems.append(f"'summary.{key}' must be a non-negative integer, got {summary[key]!r}")
        elif summary[key] != len(report[key]):
            problems.append(f"'summary.{key}'={summary[key]} but '{key}' lists {len(report[key])} entr(y/ies)")
    if not problems:
        problems.extend(_suppression_problems(report))
        problems.extend(_notice_problems(report))
    return problems


def _report_problems(report: dict[str, Any]) -> list[str]:
    """Return structural defects of a gate report; any defect makes the report unusable (exit 2).

    The gate must never read a value it cannot interpret as "nothing to report": ``{}``,
    ``hard_breaches`` as a number/string, float or bool counters and self-contradicting counts
    were all read as a PASS before. A report with 'loaded_scans' (current format) must also carry every field
    evaluate_gate.py writes, free of contradictions (G2); the legacy format without it keeps the checks below and
    ends as GATE_REPORT_LEGACY.
    """
    if "loaded_scans" in report:
        return _complete_report_problems(report)
    problems: list[str] = []
    for key in ("hard_breaches", "advisory_warnings", "waived_findings", "scan_errors", "scanners_loaded"):
        if key in report and not isinstance(report[key], list):
            problems.append(f"'{key}' must be a JSON array, got {type(report[key]).__name__} {report[key]!r}")
    if "scan_failed" in report and not isinstance(report["scan_failed"], bool):
        problems.append(f"'scan_failed' must be true/false, got {report['scan_failed']!r}")
    if "loaded_scans" in report and not _is_count(report["loaded_scans"]):
        problems.append(f"'loaded_scans' must be a non-negative integer, got {report['loaded_scans']!r}")
    comp_count = report.get("sbom_component_count")
    if comp_count is not None and not _is_count(comp_count):
        problems.append(f"'sbom_component_count' must be a non-negative integer or null, got {comp_count!r}")
    names = report.get("scanners_loaded")
    loaded = report.get("loaded_scans")
    if isinstance(names, list) and _is_count(loaded) and len(names) != loaded:
        problems.append(f"'loaded_scans'={loaded} but 'scanners_loaded' names {len(names)} scanner(s)")

    summary = report.get("summary")
    summary_count: Any = None
    if "summary" in report:
        if not isinstance(summary, dict):
            problems.append(f"'summary' must be a JSON object, got {type(summary).__name__}")
        elif "hard_breaches" in summary:
            summary_count = summary["hard_breaches"]
            if not _is_count(summary_count):
                problems.append(f"'summary.hard_breaches' must be a non-negative integer, got {summary_count!r}")
                summary_count = None
    breaches = report.get("hard_breaches")
    if isinstance(breaches, list) and summary_count is not None and summary_count != len(breaches):
        problems.append(f"'summary.hard_breaches'={summary_count} but 'hard_breaches' lists {len(breaches)} entr(y/ies)")
    if "hard_breaches" not in report and summary_count is None and not problems:
        problems.append("report states no breach count at all (neither 'hard_breaches' nor 'summary.hard_breaches')")
    return problems


NON_CODE_PASS_LINE = "PASS: NON_CODE_OR_SPEC_REPO"


def non_code_verified(report: dict[str, Any], mode: str = "soft") -> str:
    """K2: the text of the kit's passing check 'no software components expected' in this report ('' = none). Only
    with 0 components and N of N files checked (N > 0); written by evaluate_gate.py from non_code_check.py. A hard
    gate also needs the operator confirmation in the report (review 2, P3-4: checked here, not only by the pipeline)."""
    nc = report.get("non_code_verified")
    if not isinstance(nc, dict) or report.get("sbom_component_count") != 0:
        return ""
    total, checked = nc.get("files_total"), nc.get("files_checked")
    if type(total) is not int or total <= 0 or checked != total or not isinstance(nc.get("text"), str):
        return ""
    if mode == "hard" and not (isinstance(nc.get("operator_confirmation"), str) and nc["operator_confirmation"].strip()):
        return ""
    return nc["text"]


def _coverage(report: dict[str, Any], mode: str = "soft") -> tuple[str, list[str]]:
    """Describe what the gate decision rests on and list reasons why nothing was actually verified.

    A report without ``loaded_scans`` (older evaluate_gate.py or hand-written) cannot prove that any
    scanner ran: it is "nothing verified" (hard mode exit 2, soft mode warning), never a PASS.
    """
    loaded = report.get("loaded_scans")
    names = report.get("scanners_loaded")
    comp_count = report.get("sbom_component_count")
    reasons: list[str] = []
    if "loaded_scans" not in report:
        reasons.append("GATE_REPORT_LEGACY (report has no 'loaded_scans'; it cannot prove that any scanner ran)")
    if type(loaded) is int and loaded <= 0:
        reasons.append("NO_SCANNER_REPORT_LOADED (loaded_scans=0; e.g. --allow-no-scans or --skip-grype without other reports)")
    if type(comp_count) is int and comp_count <= 0 and not non_code_verified(report, mode):
        unconfirmed = bool(non_code_verified(report, "soft"))
        reasons.append("SBOM_HAS_ZERO_COMPONENTS (sbom_component_count=0; scanners had nothing to check"
                       + ("; the kit's non-code check passed, but a hard gate needs the operator confirmation: "
                          "--confirm-no-software-components / manifest non_code_check.confirm_no_software_components / "
                          "SBOMKIT_CONFIRM_NO_SOFTWARE_COMPONENTS" if unconfirmed else "") + ")")
    scanner_text = "unknown" if type(loaded) is not int else str(loaded)
    if isinstance(names, list) and names:
        scanner_text += "[" + ",".join(str(n) for n in names) + "]"
    comp_text = "unknown" if comp_count is None or type(comp_count) is not int else str(comp_count)
    # E5: a pass with components no scanner could check must not read like a complete check
    unscannable = report.get("sbom_unscannable_components")
    if type(unscannable) is int and unscannable > 0:
        comp_text += f"; unscannable={unscannable} (no purl/cpe)"
    missing = report.get("sbom_supplier_sbom_missing")
    if type(missing) is int and missing > 0:
        comp_text += f"; supplier_sbom_missing={missing}"
    statically_read = report.get("sbom_statically_read_components")
    if type(statically_read) is int and statically_read > 0:
        # K1: the SBOM names them, nothing resolved them
        comp_text += f"; statically_read={statically_read} (declarations, not resolved)"
    return f"scanners={scanner_text}; sbom_components={comp_text}", reasons


def enforce(report_path: Path, mode: str, ci: str = "generic") -> int:
    """Return process exit code (0 pass/soft, 1 policy breach, 2 missing/corrupt/malformed report in any mode,
    scan integrity failure or nothing verified in hard mode; a report without 'loaded_scans' is nothing verified)."""
    resolved_ci = resolve_ci_platform(ci)

    if not report_path.is_file():
        msg = f"FATAL_GATE_REPORT_MISSING: gate report not found at {report_path}"
        _emit_ci_message(resolved_ci, "error", msg)
        print(msg, file=sys.stderr)
        return 2

    try:
        # G7: the kit's one reader (BOM accepted; non-UTF-8, NaN, a number beyond the digit limit, nesting too deep
        # or a non-object top level are "invalid", never a traceback)
        report = read_json_input(report_path, what="gate report")
    except JsonInputError as exc:
        msg = f"FATAL_GATE_REPORT_INVALID: failed to parse gate report '{report_path}': {exc.reason}"
        if "expected a JSON object" in exc.reason:
            msg = f"FATAL_GATE_REPORT_INVALID: gate report '{report_path}' must be a JSON object ({exc.reason})"
        _emit_ci_message(resolved_ci, "error", msg)
        print(msg, file=sys.stderr)
        return 2

    problems = _report_problems(report)
    if problems:
        msg = f"FATAL_GATE_REPORT_INVALID: gate report '{report_path}' is not usable: " + "; ".join(problems)
        _emit_ci_message(resolved_ci, "error", msg)
        print(msg, file=sys.stderr)
        return 2

    suppressed = report.get("scanner_suppressed_findings")
    if isinstance(suppressed, list) and suppressed:
        by_disp = {d: sum(1 for e in suppressed if isinstance(e, dict) and e.get("disposition") == d)
                   for d in _SUPPRESSED_DISPOSITIONS}
        print(
            f"SCANNER_SUPPRESSED: {len(suppressed)} finding(s) suppressed scanner-side: {by_disp['hard_breach']} counted "
            f"as breach (no kit waiver), {by_disp['advisory_trusted']} trusted, {by_disp['waived']} kit-waived, "
            f"{by_disp['advisory_below_threshold']} below the gate threshold"
        )
    if report.get("allow_scanner_ignores") is True:
        trusted = sum(1 for e in suppressed or [] if isinstance(e, dict) and e.get("disposition") == "advisory_trusted")
        if mode == "hard":
            # like SBOMKIT_ALLOW_PARTIAL / SBOMKIT_ALLOW_EMPTY: a decision to trust what the kit cannot govern is
            # refused on a release (hard) gate, whether or not it changed a finding in this run
            msg = ("FATAL_SCANNER_IGNORES_NOT_PERMITTED: gate report was evaluated with --allow-scanner-ignores "
                   f"(SBOMKIT_ALLOW_SCANNER_IGNORES; {trusted} finding(s) trusted); not permitted on a hard gate: "
                   "scanner-side ignores carry no kit ticket, approver or expiry")
            _emit_ci_message(resolved_ci, "error", msg)
            print(msg, file=sys.stderr)
            return 2
        print(f"SCANNER_IGNORES_TRUSTED: {trusted} trusted (--allow-scanner-ignores, soft gate only)")

    allowed_unchecked = report.get("ship_check_unchecked_allowed")
    if type(allowed_unchecked) is int and allowed_unchecked > 0:
        # I2-5: a notice on every gate mode, never a finding (a product that ships an MSI must pass a hard gate)
        print(f"SHIP_CHECK_UNCHECKED_ALLOWED: {allowed_unchecked} shipped file(s) not opened by verify_ship_hygiene.py "
              "(container format not supported), allowed by --allow-unchecked-containers; notice, not a finding")
    declared_unopened = report.get("ship_check_declared_unopened")
    if type(declared_unopened) is int and declared_unopened > 0:
        # E4: a notice on every gate mode, never a finding: these containers ship unopened by a manifest declaration
        print(f"SHIP_CHECK_DECLARED_UNOPENED: {declared_unopened} shipped container(s) not opened by "
              "verify_ship_hygiene.py, declared in the manifest (waivers.unopened_containers, name and sha256); notice, "
              "not a finding")
    for coverage_line in _sbom_coverage_lines(report):
        # E5: a notice on every gate mode (a breach only above policy.max_unscannable_components)
        print(coverage_line)
    keys_waived = report.get("ship_check_private_keys_waived")
    if type(keys_waived) is int and keys_waived > 0:
        # int3b (3): a notice on every gate mode: the product ships private keys a manifest waiver accepted
        print(f"SHIP_CHECK_PRIVATE_KEYS_WAIVED: {keys_waived} shipped private key(s) passed the ship check only by a "
              "manifest waiver (waivers.shipped_private_keys); notice, not a finding")
    cargo_n = report.get("ship_check_cargo_not_checked")
    if type(cargo_n) is int and cargo_n > 0:
        cargo_by = report.get("ship_check_cargo_accepted_by")
        by_operator = cargo_by in _CARGO_OPERATOR
        if mode == "hard" and not by_operator:
            # review 2, P1-A: the CI generate step runs the pipeline on a soft gate; its own acceptance
            # (soft_gate_default) is no release decision - a hard gate takes only the operator's
            msg = (f"FATAL_SHIP_CARGO_NOT_ACCEPTED: {cargo_n} shipped file(s) in Cargo intermediate directories were "
                   f"not checked (accepted by: {cargo_by or 'nobody'}); a hard gate accepts them only with "
                   "--accept-cargo-intermediates / -AcceptCargoIntermediates / SBOMKIT_ACCEPT_CARGO_INTERMEDIATES=1 "
                   "(see ship_check.json)")
            _emit_ci_message(resolved_ci, "error", msg)
            print(msg, file=sys.stderr)
            return 2
        print(f"SHIP_CHECK_CARGO_NOT_CHECKED: {cargo_n} shipped file(s) in Cargo intermediate directories not checked, "
              f"accepted by {cargo_by or 'nobody'}"
              + ("" if by_operator else " (a hard gate needs the operator's acceptance)")
              + "; notice, not a finding")
    no_fix = report.get("advisory_no_fix_findings")
    if type(no_fix) is int and no_fix > 0:
        print(f"GATE_NO_FIX_ADVISORY: {no_fix} finding(s) at a failing severity counted as advisory, not as breach, "
              f"because the scanner report names no fixed version ({_no_fix_setting_text(report)})")
    no_fix_hard_names = report.get("no_fix_hard_scanners")
    if isinstance(no_fix_hard_names, list) and no_fix_hard_names:
        # S10: also with 0, so the setting is visible on every gate that uses it
        hard_no_fix = sum(1 for b in report.get("hard_breaches") or [] if isinstance(b, dict) and b.get(NO_FIX_HARD_MARK) is True)
        print(f"GATE_NO_FIX_HARD: {hard_no_fix} finding(s) at a failing severity without a fixed version counted as "
              f"breach, because their scanner is set to count them as hard ({_no_fix_setting_text(report)})")

    scan_failed = report.get("scan_failed") is True
    breaches: list[Any] = list(report.get("hard_breaches") or [])
    warnings: list[Any] = list(report.get("advisory_warnings") or [])
    scan_errors: list[Any] = list(report.get("scan_errors") or [])

    if "hard_breaches" not in report:
        # Summary-only report (older writer): _report_problems guaranteed an int count here.
        summary_breach_count = report["summary"]["hard_breaches"]
        if summary_breach_count > 0:
            breaches = [{"category": "summary", "detail": f"{summary_breach_count} hard breach(es) reported"}]

    if scan_failed:
        errors = "; ".join(str(e) for e in scan_errors) or "scanner integrity failure"
        if mode == "hard":
            msg = f"FATAL_SCAN_INTEGRITY_FAILED: {errors}"
            _emit_ci_message(resolved_ci, "error", msg)
            if resolved_ci == "github":
                _append_github_summary(mode, "SCAN_FAILED", breaches, warnings, scan_errors)
            print(msg, file=sys.stderr)
            return 2
        # Decision 2.2 of the user (09.12.2026): a failed scan verified nothing - exit 2 in soft mode too, so the
        # pipeline call ends like the CI gate step (the wrappers and sbom_run_state.gate_verdict already mapped this
        # line to 2). The line keeps its name; no 'succeeded' annotation next to an exit 2.
        if resolved_ci == "teamcity":
            print("##teamcity[buildStatus text='{build.status.text}; SBOM scan integrity failure (exit 2)']")
        elif resolved_ci == "azure":
            print(f"##vso[task.logissue type=error]SOFT_WARN_SCAN_FAILED: {errors}")
        elif resolved_ci == "github":
            print(f"::error::SOFT_WARN_SCAN_FAILED: {errors}")
            _append_github_summary(mode, "SOFT_WARN_SCAN_FAILED", breaches, warnings, scan_errors)
        print(f"SOFT_WARN_SCAN_FAILED: {errors}; exit 2: a failed scan verified nothing (also on a soft gate)")
        return 2

    coverage_text, nothing_verified = _coverage(report, mode)
    non_code = non_code_verified(report, mode)
    if non_code:
        # K2 (decision 09.12.2026, night): its own loud class, never an ordinary pass
        print(f"{NON_CODE_PASS_LINE} - {non_code}")
    if nothing_verified:
        joined = "; ".join(nothing_verified)
        if mode == "hard":
            msg = f"FATAL_NOTHING_VERIFIED: {joined} ({coverage_text})"
            _emit_ci_message(resolved_ci, "error", msg)
            if resolved_ci == "github":
                _append_github_summary(mode, "NOTHING_VERIFIED", breaches, warnings, scan_errors)
            print(msg, file=sys.stderr)
            return 2
        _emit_ci_message(resolved_ci, "warning", f"SOFT_WARN_NOTHING_VERIFIED: {joined}")
        if resolved_ci == "azure":
            print("##vso[task.complete result=SucceededWithIssues;]")
        elif resolved_ci == "github":
            _append_github_summary(mode, "SOFT_WARN_NOTHING_VERIFIED", breaches, warnings, scan_errors)
        print(f"SOFT_WARN_NOTHING_VERIFIED: {joined} ({coverage_text})")
        if not breaches:
            return 0

    if breaches:
        if mode == "hard":
            msg = f"SBOM_GATE_FAILED: {len(breaches)} unwaived compliance breach(es)"
            _emit_ci_message(resolved_ci, "error", msg)
            if resolved_ci == "github":
                _append_github_summary(mode, "FAILED", breaches, warnings, scan_errors)
            print(f"{msg}:", file=sys.stderr)
            for idx, b in enumerate(breaches[:20], start=1):
                formatted = _format_breach(b)
                if resolved_ci == "github":
                    print(f"::error::{formatted}")
                print(f"  [{idx}] {formatted}", file=sys.stderr)
            return 1
        if resolved_ci == "teamcity":
            print(f"##teamcity[buildStatus text='{{build.status.text}}; SBOM warnings: {len(breaches)} unwaived']")
        elif resolved_ci == "azure":
            print(f"##vso[task.logissue type=warning]SOFT_WARN_BREACHES: {len(breaches)} unwaived breach(es)")
            print("##vso[task.complete result=SucceededWithIssues;]")
        elif resolved_ci == "github":
            print(f"::warning::SOFT_WARN_BREACHES: {len(breaches)} unwaived breach(es), {len(warnings)} advisory warning(s)")
            _append_github_summary(mode, "SOFT_WARN", breaches, warnings, scan_errors)
        print(
            f"SOFT_WARN_BREACHES: {len(breaches)} unwaived breach(es), {len(warnings)} advisory warning(s) "
            f"({coverage_text})"
        )
        return 0

    if resolved_ci == "teamcity" and warnings:
        print(f"##teamcity[buildStatus text='{{build.status.text}}; SBOM advisory: {len(warnings)}']")
    elif resolved_ci == "github":
        print(f"::notice::SBOM_GATE_PASS (advisory_warnings={len(warnings)}; {coverage_text})")
        _append_github_summary(mode, "PASS", breaches, warnings, scan_errors)
    print(f"SBOM_GATE_PASS (advisory_warnings={len(warnings)}; {coverage_text})")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Enforce tiered SBOM compliance gate.")
    parser.add_argument("--report", required=True, help="Path to gate-report.json")
    parser.add_argument("--mode", required=True, choices=["soft", "hard"], help="Gate enforcement mode")
    parser.add_argument(
        "--ci",
        default="generic",
        choices=CI_CHOICES,
        help="CI platform annotation format (supports generic, auto, github, gitlab, azure, circleci, bitbucket, jenkins, teamcity)",
    )
    args = parser.parse_args(argv)
    return enforce(Path(args.report), mode=args.mode, ci=args.ci)


if __name__ == "__main__":
    # CR-V05: an unexpected exception ended with Python's exit 1, which every CI template reads as "unwaived breach"
    # (soft gate: green with a warning) although nothing was decided; a crash is exit 2 like an unusable report.
    try:
        _rc = main()
    except Exception as _exc:  # noqa: BLE001 - every crash, whatever its type
        import traceback

        traceback.print_exc()
        print(f"FATAL_GATE_CRASHED: enforce_gate.py ended with {type(_exc).__name__}: {_exc}; nothing was decided "
              "(exit 2, never read as a finding)", file=sys.stderr)
        _rc = 2
    sys.exit(_rc)
