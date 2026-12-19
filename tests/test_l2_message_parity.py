"""L2 (auto runs of 03.12.2026): 'WARNING: AUTO_MODE: Shared library/binary build patterns detected ...' came from
Invoke-SbomPipeline.ps1 only; run_sbom_pipeline.sh did not know shared_library_warning. The line now comes from
analyze_ci_build.py (one place, both pipelines).

Bound here, for both pipelines, both CI wrappers and both Grype wrappers (each with its environment file):
* every message id (an UPPER_CASE id with '_' at the start of a string literal, also after 'WARNING: ' / 'ERROR: ')
  that only one side prints is either aligned or listed in EXCEPTIONS with its reason; an exception that no longer
  differs fails too (the list cannot rot). 'AUTO_MODE' / 'AUTO_DETECT' are family prefixes: each of their messages is
  compared by id and its first two words (switch spelling folded).
* the AUTO_MODE manifest line has the same text in both pipelines except the switch spelling.
* analyze_ci_build.py prints the shared-library warning; no pipeline prints it itself.
The test reports "N of M ids compared" per pair. Fixtures are artificial.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"

LITERAL = re.compile(r'''["'](?:WARNING: |ERROR: )?(?P<id>[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)(?::|\s\()(?P<rest>[^"']*)''')
VARIABLE = re.compile(r"\$\{[^}]*\}|\$\([^)]*\)|\$[A-Za-z_][A-Za-z0-9_:.]*")
FAMILY = {"AUTO_MODE", "AUTO_DETECT"}

PAIRS = {
    "pipeline": (("run_sbom_pipeline.sh", "sbomkit_env.sh"), ("Invoke-SbomPipeline.ps1", "SbomKitEnv.ps1")),
    "ci": (("sbomkit_ci.sh", "sbomkit_env.sh"), ("Invoke-SbomKitCi.ps1", "SbomKitEnv.ps1")),
    "grype": (("invoke_grype_safe.sh", "sbomkit_env.sh"), ("Invoke-GrypeSafe.ps1", "SbomKitEnv.ps1")),
}

# id -> (side that prints it alone, reason); applies to every pair where the id differs
EXCEPTIONS = {
    "SBOMKIT_SCRIPT_DIR_UNKNOWN": ("sh", "bash only: a script started without a folder in BASH_SOURCE; PowerShell "
                                         "always knows $PSScriptRoot"),
    "MSYS_PATH_CONVERSION_RESTORED": ("sh", "Git Bash only: MSYS_NO_PATHCONV / MSYS2_ARG_CONV_EXCL exist in the MSYS "
                                            "runtime; PowerShell passes Windows paths itself"),
    "FATAL_NOTHING_VERIFIED": ("sh", "bash needs pwsh/powershell on PATH for Assert-ToolchainPin.ps1 "
                                     "(TOOLCHAIN_PIN_UNCHECKABLE); PowerShell runs it itself. Both pipelines repeat "
                                     "the line of a Python step that printed it"),
    "FATAL_PYTHON_TOO_OLD": ("ps", "the line of the kit's starter (sbomkit_step.py) in both shells; PowerShell "
                                   "matches it as a quoted pattern, bash as a case pattern"),
    "PATH_MSYS_FORM": ("ps", "PowerShell reads a /c/x spelled value (agent-wide SBOMKIT_PYTHON_BIN) as C:\\x; bash "
                             "reads that spelling natively"),
    "PSMODULEPATH_ENTRIES_IGNORED": ("ps", "PowerShell module path; bash has no module path"),
}


def _keys(files: tuple[str, ...]) -> dict[str, str]:
    out: dict[str, str] = {}
    for name in files:
        for n, line in enumerate((SCRIPTS_DIR / name).read_text(encoding="utf-8").splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            for m in LITERAL.finditer(line):
                key = m.group("id")
                if key in FAMILY:
                    words = re.findall(r"[A-Za-z][A-Za-z0-9_./-]*", VARIABLE.sub(" ", m.group("rest")))[:2]
                    key += ": " + " ".join(w.lower().replace("-", "") for w in words)
                out.setdefault(key, f"{name}:{n}")
    return out


@pytest.mark.parametrize("pair", sorted(PAIRS))
def test_message_ids_match_between_bash_and_powershell(pair: str) -> None:
    sh_files, ps_files = PAIRS[pair]
    sh, ps = _keys(sh_files), _keys(ps_files)
    total = set(sh) | set(ps)
    assert len(total) >= 8, f"{pair}: only {len(total)} ids found - the reader no longer sees the scripts"
    unexplained = []
    for key in sorted(set(sh) ^ set(ps)):
        side = "sh" if key in sh else "ps"
        exc = EXCEPTIONS.get(key)
        if exc is None or exc[0] != side:
            unexplained.append(f"{key} only in {side} ({sh.get(key) or ps.get(key)})")
    compared = len(set(sh) & set(ps))
    print(f"MESSAGE_ID_PARITY {pair}: {compared} of {len(total)} ids compared (in both); "
          f"{len(total) - compared} only on one side, all listed with a reason" if not unexplained else "")
    assert unexplained == [], f"{pair}: {compared} of {len(total)} ids in both; not aligned and not excepted: " \
                              + "; ".join(unexplained)


def test_every_exception_is_still_needed() -> None:
    used = set()
    for sh_files, ps_files in PAIRS.values():
        sh, ps = _keys(sh_files), _keys(ps_files)
        used |= {k for k in set(sh) ^ set(ps) if k in EXCEPTIONS}
    assert set(EXCEPTIONS) - used == set(), f"stale exceptions (both sides print them now): {set(EXCEPTIONS) - used}"


def _literal(path: Path, start: str) -> str:
    hits = [m.group(0) for m in re.finditer(r'"' + re.escape(start) + r'[^"]*"', path.read_text(encoding="utf-8"))]
    assert len(hits) == 1, (path.name, hits)
    return hits[0]


def test_auto_mode_manifest_line_same_text_except_switch_spelling() -> None:
    sh = _literal(SCRIPTS_DIR / "run_sbom_pipeline.sh", "AUTO_MODE: .sbom/manifest.json not found")
    ps = _literal(SCRIPTS_DIR / "Invoke-SbomPipeline.ps1", "AUTO_MODE: .sbom/manifest.json not found")
    norm_sh = VARIABLE.sub("<v>", sh).replace("--mode", "-Mode").replace("--allow-partial", "-AllowPartial")
    norm_ps = VARIABLE.sub("<v>", ps)
    assert norm_sh == norm_ps, (norm_sh, norm_ps)


def test_shared_library_warning_comes_from_the_analysis_for_both_pipelines(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Jenkinsfile").write_text("@Library('acme-pipeline-lib') _\npipeline { agent any }\n", encoding="utf-8")
    md = tmp_path / "out" / "ci_analysis.md"
    cp = subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / "analyze_ci_build.py"), "--repo-root", str(repo),
                         "--out-json", str(tmp_path / "out" / "ci_analysis.json"), "--out-md", str(md)],
                        capture_output=True, text=True, timeout=300, encoding="utf-8", errors="replace")
    assert cp.returncode == 0, cp.stderr[-3000:]
    want = f"WARNING: AUTO_MODE: Shared library/binary build patterns detected; review {md} for linker/archive"
    assert want in cp.stdout, cp.stdout[-3000:]
    # counter-check: without a shared library no such line
    (repo / "Jenkinsfile").write_text("pipeline { agent any }\n", encoding="utf-8")
    cp2 = subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / "analyze_ci_build.py"), "--repo-root", str(repo),
                          "--out-json", str(tmp_path / "o2.json"), "--out-md", str(tmp_path / "o2.md")],
                         capture_output=True, text=True, timeout=300, encoding="utf-8", errors="replace")
    assert cp2.returncode == 0 and "Shared library/binary" not in cp2.stdout, cp2.stdout[-3000:]
    for driver in ("run_sbom_pipeline.sh", "Invoke-SbomPipeline.ps1"):
        assert "Shared library/binary" not in (SCRIPTS_DIR / driver).read_text(encoding="utf-8"), driver
