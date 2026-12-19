"""Nachbesserung 2026-11-30, Bereich int3a: Pipeline-Seite der neuen Schalter und Vertraege.

* G2-gate-03: merge_sboms.py --part-roots-out / verify_sbom_compliance.py --part-roots in beiden Pipelines; eine Marke
  von aussen (Uebergabeteil) befreit nicht; eine im Ausgabeverzeichnis vorab abgelegte part_roots.json wirkt nicht.
* G2-gate-09: evaluate_gate.py bekommt --product-name/--product-version aus product_meta.py; der Rueckfallweg
  pipeline_helpers.py cdx-vex ist entfallen (archiviert).
* G2-hygiene-06: --allow-legacy-absent / -AllowLegacyAbsent / SBOMKIT_ALLOW_LEGACY_ABSENT (strenge Lesart, Vermerk im
  Run-Summary, bei hartem Gate zugelassen); die Umgebungsvariable erreicht den Schritt nicht mehr ungefiltert.
* G2-pipeline-09: toolchain_pin.enforce in Schema/Validator/product_meta; Pin-Pruefung in beiden Shells nach der
  Manifest-Validierung, mit dem Manifest dieses Laufs; Bash ohne PowerShell = rc 2.
* Grype-Wrapper: keine 'python -'-Heredocs mehr (json.py aus dem Arbeitsverzeichnis), Werkzeugaufloesung ueber
  sbomkit_env.sh / SbomKitEnv.ps1 auch beim Einzelaufruf.
* Eine Schalter-Lesart (sbomkit_switch_state / Get-SbomKitSwitchState) fuer Wrapper und Pipelines; Vorlagen; Testbed.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import test_reviewfix_integration as ri  # noqa: E402  (Helfer: Shells, syft-Attrappe, Repo, Umgebung)

KIT_ROOT = ri.KIT_ROOT
SCRIPTS_DIR = ri.SCRIPTS_DIR
TEMPLATES_DIR = KIT_ROOT / "templates"
TESTBED_DIR = KIT_ROOT / "testbed" / "jenkins"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import pipeline_helpers  # noqa: E402
import sbom_run_state  # noqa: E402
import validate_manifest  # noqa: E402
from ps_env_probe import dropped_psmodulepath_entries, expect_psmodulepath_line, ps_file_command  # noqa: E402
from py39_compat import require_long_paths, write_text_nl  # Path.write_text(newline=) needs Python 3.10

RUNNERS = ri.RUNNERS
PS_RUNNERS = ["powershell", "pwsh"]
WIN = os.name == "nt"
LF = chr(10)
BS = chr(92)
PY_DIR = str(Path(sys.executable).parent)
SHA512 = "ab" * 64
PART_ROOT = "sbomkit:merge:part_root"
PLACEHOLDER = "sbomkit:placeholder:version"


# ----------------------------------------------------------------------------------------------
# Helfer
# ----------------------------------------------------------------------------------------------


def _out(cp: subprocess.CompletedProcess) -> str:
    return cp.stdout + cp.stderr


def _pipe(runner: str, exe: str, repo: Path, out_dir: Path, env: dict[str, str], *, scripts_dir: Path = SCRIPTS_DIR,
          sh: tuple[str, ...] = (), ps: tuple[str, ...] = (), clean: bool = True,
          cwd: Path | None = None) -> subprocess.CompletedProcess:
    """Pipeline ohne grype und ohne Signatur; `sh`/`ps` sind die zusaetzlichen Argumente je Shell."""
    if runner == "bash":
        cmd = [exe, str(scripts_dir / "run_sbom_pipeline.sh"), "--repo-root", str(repo), "--out-dir", str(out_dir),
               "--skip-grype", "--allow-no-scans", "--skip-sign", *(["--clean"] if clean else []), *sh]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(scripts_dir / "Invoke-SbomPipeline.ps1"),
               "-RepoRoot", str(repo), "-OutDir", str(out_dir), "-SkipGrype", "-AllowNoScans", "-SkipSign",
               "-PythonExe", sys.executable, *(["-Clean"] if clean else []), *ps]
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=900, encoding="utf-8",
                          errors="replace", cwd=str(cwd) if cwd else None, stdin=subprocess.DEVNULL)


def _ci(runner: str, exe: str, env: dict[str, str], command: str = "generate") -> subprocess.CompletedProcess:
    if runner == "bash":
        cmd = [exe, str(SCRIPTS_DIR / "sbomkit_ci.sh"), command]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS_DIR / "Invoke-SbomKitCi.ps1"),
               command]
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=900, encoding="utf-8",
                          errors="replace", stdin=subprocess.DEVNULL)


def _summary(out_dir: Path) -> dict[str, str]:
    return ri._summary_map(out_dir)


def _props(comp: dict) -> dict:
    return {p.get("name"): p.get("value") for p in comp.get("properties", []) if isinstance(p, dict)}


# Wie ri._ARGV_RECORDER, zusaetzlich mit den SBOMKIT_*-Variablen, die der Schritt sieht
_RECORDER = '''import importlib, json, os, runpy, sys
from pathlib import Path
_here = Path(__file__).resolve().parent
if __name__ == "__main__":
    with (_here / "argv_log.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({{"script": Path(__file__).name, "argv": sys.argv[1:],
                              "env": {{k: v for k, v in os.environ.items() if k.startswith("SBOMKIT_")}}}}) + "\\n")
    sys.argv[0] = str(_here / "{real}.py")
    runpy.run_path(sys.argv[0], run_name="__main__")
else:
    sys.modules[__name__] = importlib.import_module("{real}")
'''


def _kit_copy(base: Path, record: tuple[str, ...] = ()) -> Path:
    scripts = ri._kit_copy(base)
    for name in record:
        real = scripts / f"_real_{name}"
        (scripts / name).rename(real)
        (scripts / name).write_text(_RECORDER.format(real=real.stem), encoding="utf-8")
    return scripts


def _calls(scripts: Path, script: str) -> list[dict]:
    log = scripts / "argv_log.jsonl"
    if not log.is_file():
        return []
    entries = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [e for e in entries if e["script"] == script and "--help" not in e["argv"]]


def _arg(argv: list[str], flag: str) -> str | None:
    return argv[argv.index(flag) + 1] if flag in argv else None


# ----------------------------------------------------------------------------------------------
# 1. G2-gate-03: Teilwurzel-Begleitdatei durch die Pipeline
# ----------------------------------------------------------------------------------------------


def _comp(name: str, version: str, *, mark: bool = False, hashed: bool = True) -> dict:
    c: dict = {"type": "library", "bom-ref": f"pkg:generic/{name}@{version}", "name": name, "version": version,
               "purl": f"pkg:generic/{name}@{version}", "supplier": {"name": "Example Corp"},
               "licenses": [{"license": {"id": "MIT"}}]}
    if hashed:
        c["hashes"] = [{"alg": "SHA-512", "content": SHA512}]
    if mark:
        # eine Marke, die das Teil selbst mitbringt (nicht vom Merge gesetzt)
        c["properties"] = [{"name": PART_ROOT, "value": "true"}]
    return c


def _part(root_name: str, comps: list[dict]) -> dict:
    # Teilwurzel mit eigenem Beleg (purl, Lizenz, Lieferant): merge_sboms.py behaelt und markiert sie
    root = {"bom-ref": f"{root_name}-root", "type": "application", "name": root_name, "version": "2.1.0",
            "purl": f"pkg:generic/{root_name}@2.1.0", "supplier": {"name": "Example Corp"},
            "licenses": [{"license": {"id": "MIT"}}]}
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": root}, "components": comps,
            "dependencies": [{"ref": root["bom-ref"], "dependsOn": [c["bom-ref"] for c in comps]}]}


def _hash_repo(tmp_path: Path, *, outside_mark: bool = False) -> tuple[Path, Path]:
    """Manifest mit Hash-Pflicht (policy.require_sha512, der einzige Weg, auf dem die Pipeline Hashes verlangt) und
    zwei Uebergabeteile mit eigenbelegten Teilwurzeln."""
    man = ri._manifest(name="IntegrationApp", group="com.example.integration", version_source="build/version.txt")
    man["policy"]["require_sha512"] = True
    repo = ri._repo(tmp_path, None, manifest=man)
    (repo / "dist" / "App.zip").write_bytes(b"PK" + bytes([5, 6]) + bytes(18))
    parts = tmp_path / "handoff"
    parts.mkdir()
    core = [_comp("zlib", "1.3.1")]
    if outside_mark:
        core.append(_comp("evil-lib", "6.6.6", mark=True, hashed=False))
    (parts / "core.cdx.json").write_text(json.dumps(_part("agent-core", core)), encoding="utf-8")
    (parts / "ui.cdx.json").write_text(json.dumps(_part("ui-shell", [_comp("react", "18.3.1")])), encoding="utf-8")
    return repo, parts


def _hash_args(runner: str, repo: Path, parts: Path, *, cdx_bin: str = "no-such-cyclonedx-cli") -> dict:
    art = str(repo / "dist" / "App.zip")
    sh = ("--input-parts-dir", str(parts), "--artifact", art)
    ps = ("-InputPartsDir", str(parts), "-Artifact", art)
    if cdx_bin:
        sh += ("--cyclonedx-bin", cdx_bin)
        ps += ("-CyclonedxBin", cdx_bin)
    return {"sh": sh, "ps": ps}


_EXEMPT_RE = re.compile(r"hash requirement: (\d+) of (\d+) components checked; (\d+) part root\(s\) exempt(?:: (.*))?")


@pytest.mark.parametrize("runner", RUNNERS)
def test_gate03_part_roots_with_own_evidence_are_exempt_end_to_end(tmp_path: Path, runner: str) -> None:
    """Vorher: die Pipeline gab weder --part-roots-out noch --part-roots weiter; zwei eigenbelegte Teilwurzeln ohne
    Hash waren unter policy.require_sha512 ein Befund (rc 1, PART_ROOT_MARKS_NOT_EXEMPT)."""
    exe = ri._need(runner)
    repo, parts = _hash_repo(tmp_path)
    out_dir = tmp_path / "out"
    cp = _pipe(runner, exe, repo, out_dir, ri._env(tmp_path), **_hash_args(runner, repo, parts))
    out = _out(cp)
    assert cp.returncode == 0, out[-4000:]
    m = _EXEMPT_RE.search(out)
    assert m, out[-4000:]
    assert (m.group(1), m.group(2), m.group(3)) == ("2", "4", "2"), m.group(0)
    assert sorted(m.group(4).split(", ")) == ["agent-core", "ui-shell"], m.group(0)
    record = json.loads((out_dir / "part_roots.json").read_text(encoding="utf-8"))
    sbom = json.loads((out_dir / "product.cdx.json").read_text(encoding="utf-8"))
    assert record["writer"] == "merge_sboms.py" and record["sbom_serial_number"] == sbom["serialNumber"], record
    assert "PART_ROOT_MARKS_NOT_EXEMPT" not in out


@pytest.mark.parametrize("runner", RUNNERS)
def test_gate03_mark_brought_in_by_a_handoff_part_exempts_nothing(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo, parts = _hash_repo(tmp_path, outside_mark=True)
    cp = _pipe(runner, exe, repo, tmp_path / "out", ri._env(tmp_path), **_hash_args(runner, repo, parts))
    out = _out(cp)
    assert cp.returncode == 1, out[-4000:]
    assert re.search(r"evil-lib\): missing required hashes", out), out[-4000:]
    m = _EXEMPT_RE.search(out)
    assert m and "evil-lib" not in (m.group(4) or ""), out[-4000:]
    # die eigenen Teilwurzeln bleiben befreit (die Begleitdatei kam an), nur die mitgebrachte Marke nicht
    assert sorted((m.group(4) or "").split(", ")) == ["agent-core", "ui-shell"], m.group(0)


_FAKE_CDX = '''import json, pathlib, sys
a = sys.argv[1:]
if a and a[0] == "merge":
    files, i = [], a.index("--input-files") + 1
    while i < len(a) and not a[i].startswith("--"):
        files.append(a[i]); i += 1
    comps = []
    for f in files:
        comps += json.loads(pathlib.Path(f).read_text(encoding="utf-8")).get("components", [])
    root = {"type": "application", "name": a[a.index("--name") + 1], "version": a[a.index("--version") + 1]}
    out = pathlib.Path(a[a.index("--output-file") + 1])
    out.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                               "metadata": {"component": root}, "components": comps}), encoding="utf-8")
raise SystemExit(0)
'''


def _fake_cdx(tmp_path: Path) -> Path:
    fakebin = tmp_path / "cdxbin"
    fakebin.mkdir()
    stub = tmp_path / "fake_cdx.py"
    stub.write_text(_FAKE_CDX, encoding="utf-8")
    py = sys.executable
    write_text_nl((fakebin / "cyclonedx-cli"), f'#!/bin/sh\n"{py.replace(BS, "/")}" "{stub.as_posix()}" "$@"\n',
                                           encoding="utf-8", newline=LF)
    (fakebin / "cyclonedx-cli.cmd").write_text(f'@echo off\r\n"{py}" "{stub}" %*\r\n', encoding="utf-8")
    try:
        os.chmod(fakebin / "cyclonedx-cli", 0o755)
    except OSError:
        pass
    return fakebin


@pytest.mark.parametrize("runner", RUNNERS)
def test_gate03_part_roots_file_left_in_the_out_dir_never_reaches_the_check(tmp_path: Path, runner: str) -> None:
    """Weg ueber cyclonedx-cli (kein merge_sboms.py): eine vorab abgelegte part_roots.json (frueherer Lauf, Checkout)
    wird nicht verwendet und bleibt nicht als Kit-Ausgabe liegen. Vorher blieb sie unberuehrt im Ausgabeverzeichnis."""
    exe = ri._need(runner)
    scripts = _kit_copy(tmp_path, record=("verify_sbom_compliance.py",))
    repo = ri._repo(tmp_path, None)
    parts = tmp_path / "handoff"
    parts.mkdir()
    (parts / "core.cdx.json").write_text(json.dumps(_part("agent-core", [_comp("zlib", "1.3.1")])), encoding="utf-8")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    planted = {"schema": "sbomkit-part-roots", "schema_version": 1, "writer": "merge_sboms.py",
               "sbom_serial_number": "urn:uuid:00000000-0000-4000-8000-000000000000",
               "part_roots": [{"bom-ref": "pkg:generic/zlib@1.3.1", "name": "zlib", "version": "1.3.1"}]}
    (out_dir / "part_roots.json").write_text(json.dumps(planted), encoding="utf-8")
    env = ri._env(_fake_cdx(tmp_path))
    cp = _pipe(runner, exe, repo, out_dir, env, scripts_dir=scripts, clean=False,
               sh=("--input-parts-dir", str(parts)), ps=("-InputPartsDir", str(parts)))
    out = _out(cp)
    assert cp.returncode == 0, out[-4000:]
    calls = _calls(scripts, "verify_sbom_compliance.py")
    assert len(calls) == 1 and "--part-roots" not in calls[0]["argv"], calls
    assert not (out_dir / "part_roots.json").exists(), "planted part_roots.json is still a kit output in the out dir"
    assert "RUN_STATE_OUTPUT_UNRECORDED" in out and "part_roots.json" in out, out[-4000:]
    # zweiter Lauf mit vollstaendigem Laufmarker: der Laufzustand laesst eine danach abgelegte Datei stehen (sie ist
    # nicht verbucht); die Pipeline selbst entfernt sie vor dem Merge
    (out_dir / "part_roots.json").write_text(json.dumps(planted), encoding="utf-8")
    cp = _pipe(runner, exe, repo, out_dir, env, scripts_dir=scripts, clean=False,
               sh=("--input-parts-dir", str(parts)), ps=("-InputPartsDir", str(parts)))
    assert cp.returncode == 0, _out(cp)[-4000:]
    calls = _calls(scripts, "verify_sbom_compliance.py")
    assert len(calls) == 2 and "--part-roots" not in calls[1]["argv"], calls
    assert not (out_dir / "part_roots.json").exists(), "planted part_roots.json survived the second run"


def test_gate03_run_state_owns_part_roots_json(tmp_path: Path, capsys) -> None:
    assert "part_roots.json" in sbom_run_state.KIT_OUTPUT_FILES
    out = tmp_path / "o"
    out.mkdir()
    (out / "part_roots.json").write_text("{}", encoding="utf-8")
    assert sbom_run_state.main(["begin", "--out-dir", str(out), "--clean"]) == 0
    capsys.readouterr()
    assert not (out / "part_roots.json").exists()


def test_gate03_versioned_part_roots_json_is_exit_2(tmp_path: Path, capsys) -> None:
    if not shutil.which("git"):
        pytest.skip("git not available")
    repo = tmp_path / "repo"
    (repo / "build_sbom").mkdir(parents=True)
    (repo / "build_sbom" / "part_roots.json").write_text("{}", encoding="utf-8")
    for args in (["init", "-q"], ["add", "-A"]):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
    rc = sbom_run_state.main(["begin", "--out-dir", str(repo / "build_sbom"), "--repo-root", str(repo)])
    assert rc == 2 and "part_roots.json" in capsys.readouterr().err


# ----------------------------------------------------------------------------------------------
# 2. G2-gate-09: Produktwurzel der CycloneDX-VEX aus product_meta.py
# ----------------------------------------------------------------------------------------------

_QUOTED_NAME = "M" + chr(0xFC) + 'ller "Pro" ' + chr(0x141) + chr(0xF3) + "d" + chr(0x17A) + " & Co 100%"


@pytest.mark.parametrize("runner", RUNNERS)
def test_gate09_vex_root_carries_name_and_version_of_the_product(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    scripts = _kit_copy(tmp_path, record=("evaluate_gate.py",))
    man = ri._manifest(name=_QUOTED_NAME, group="com.example.integration", version_source="build/version.txt")
    repo = ri._repo(tmp_path, ["alpha@1.0.0"], manifest=man, version="7.3.1")
    out_dir = tmp_path / "out"
    cp = _pipe(runner, exe, repo, out_dir, ri._env(ri._fake_syft(tmp_path)), scripts_dir=scripts,
               sh=("--allow-syft-fallback", "--allow-partial"), ps=("-AllowSyftFallback", "-AllowPartial"))
    assert cp.returncode == 0, _out(cp)[-4000:]
    calls = _calls(scripts, "evaluate_gate.py")
    assert len(calls) == 1, calls
    argv = calls[0]["argv"]
    assert _arg(argv, "--product-name") == _QUOTED_NAME, argv
    assert _arg(argv, "--product-version") == "7.3.1", argv
    assert _arg(argv, "--out-cdx-vex"), argv
    vex = json.loads((out_dir / "product.cdx.vex.json").read_bytes().decode("utf-8"))
    root = vex["metadata"]["component"]
    assert (root["name"], root["version"]) == (_QUOTED_NAME, "7.3.1"), root


@pytest.mark.parametrize("runner", RUNNERS)
def test_gate09_placeholder_version_comes_from_the_sbom_root_with_its_mark(tmp_path: Path, runner: str) -> None:
    """Auto-Modus ohne Versionsdatei: --product-version wird nicht uebergeben (wie --allow-placeholder-version an
    enrich); die VEX-Wurzel traegt den Platzhalter samt Marke statt eines unmarkierten '0.0.0'."""
    exe = ri._need(runner)
    scripts = _kit_copy(tmp_path, record=("evaluate_gate.py",))
    repo = ri._repo(tmp_path, ["alpha@1.0.0"], manifest=False, version=None)
    out_dir = tmp_path / "out"
    cp = _pipe(runner, exe, repo, out_dir, ri._env(ri._fake_syft(tmp_path)), scripts_dir=scripts,
               sh=("--auto",), ps=("-Auto",))
    assert cp.returncode == 0, _out(cp)[-4000:]
    argv = _calls(scripts, "evaluate_gate.py")[0]["argv"]
    assert _arg(argv, "--product-name") == "repo" and "--product-version" not in argv, argv
    root = json.loads((out_dir / "product.cdx.vex.json").read_text(encoding="utf-8"))["metadata"]["component"]
    assert root["version"] == "0.0.0" and _props(root).get(PLACEHOLDER) == "true", root


def test_gate09_cdx_vex_fallback_is_gone_and_out_cdx_vex_is_always_passed() -> None:
    sh = (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(encoding="utf-8")
    assert "cdx-vex" not in sh.replace("--out-cdx-vex", "").replace("product.cdx.vex.json", ""), "fallback still called"
    assert "EVAL_HELP" not in sh, "evaluate_gate.py switches must not be dropped silently by a --help probe"
    assert re.search(r"eval_args=\([^)]*--out-cdx-vex", sh, re.S), "--out-cdx-vex not passed unconditionally"
    with pytest.raises(SystemExit) as exc:
        pipeline_helpers.main(["cdx-vex", "--openvex", "a", "--sbom", "b", "--out", "c"])
    assert exc.value.code == 2
    assert not hasattr(pipeline_helpers, "cdx_vex")


# ----------------------------------------------------------------------------------------------
# 3. G2-hygiene-06: --allow-legacy-absent
# ----------------------------------------------------------------------------------------------


def _legacy_manifest() -> dict:
    man = ri._manifest(name="IntegrationApp", group="com.example.integration", version_source="build/version.txt")
    man["exclude_paths"] = [{"glob": "old_engine/**", "reason": "UNMAINTAINED_LEGACY_NOT_SHIPPED", "ticket": "SEC-1",
                             "owner": "team-core", "review_date": "2028-12-31", "verify_not_shipped": True}]
    return man


_STD_SH = ("--allow-syft-fallback", "--allow-partial")
_STD_PS = ("-AllowSyftFallback", "-AllowPartial")


@pytest.mark.parametrize("runner", RUNNERS)
def test_hyg06_legacy_globs_without_files_need_the_switch_and_are_recorded(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    scripts = _kit_copy(tmp_path, record=("verify_ship_hygiene.py",))
    repo = ri._repo(tmp_path, ["alpha@1.0.0"], manifest=_legacy_manifest())
    fb = ri._fake_syft(tmp_path)
    env = ri._env(fb)
    strict = _pipe(runner, exe, repo, tmp_path / "o1", env, scripts_dir=scripts, sh=_STD_SH, ps=_STD_PS)
    assert strict.returncode == 2 and "SHIP_HYGIENE_LEGACY_ABSENT" in _out(strict), _out(strict)[-3000:]

    switched = _pipe(runner, exe, repo, tmp_path / "o2", env, scripts_dir=scripts,
                     sh=(*_STD_SH, "--allow-legacy-absent"), ps=(*_STD_PS, "-AllowLegacyAbsent"))
    assert switched.returncode == 0, _out(switched)[-3000:]
    s = _summary(tmp_path / "o2")
    assert (s["allow_legacy_absent"], s["legacy_absent"]) == ("1", "1"), s

    via_env = _pipe(runner, exe, repo, tmp_path / "o3", {**env, "SBOMKIT_ALLOW_LEGACY_ABSENT": " TRUE "},
                    scripts_dir=scripts, sh=_STD_SH, ps=_STD_PS)
    out = _out(via_env)
    assert via_env.returncode == 0, out[-3000:]
    assert "ALLOW_LEGACY_ABSENT: SBOMKIT_ALLOW_LEGACY_ABSENT=" in out, out[-3000:]
    assert _summary(tmp_path / "o3")["allow_legacy_absent"] == "1"
    hyg = _calls(scripts, "verify_ship_hygiene.py")
    assert len(hyg) == 3, hyg
    assert "--allow-legacy-absent" not in hyg[0]["argv"] and "--allow-legacy-absent" in hyg[1]["argv"], hyg
    # die Variable wird zum Schalter, der Schritt selbst sieht sie nicht (sie wirkte am Summary vorbei)
    assert "--allow-legacy-absent" in hyg[2]["argv"] and "SBOMKIT_ALLOW_LEGACY_ABSENT" not in hyg[2]["env"], hyg[2]

    bad = _pipe(runner, exe, repo, tmp_path / "o4", {**env, "SBOMKIT_ALLOW_LEGACY_ABSENT": "2"}, scripts_dir=scripts,
                sh=_STD_SH, ps=_STD_PS)
    assert bad.returncode == 2 and "SBOMKIT_SWITCH_INVALID: SBOMKIT_ALLOW_LEGACY_ABSENT='2'" in _out(bad), _out(bad)
    assert len(_calls(scripts, "verify_ship_hygiene.py")) == 3, "an invalid value must stop the run before any step"


@pytest.mark.parametrize("runner", RUNNERS)
def test_hyg06_ci_wrappers_permit_allow_legacy_absent_on_a_hard_gate(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"], manifest=_legacy_manifest())
    out_dir = tmp_path / "ws" / "build_sbom"
    env = ri._ci_env(ri._fake_syft(tmp_path), repo, out_dir, SBOMKIT_GATE_HARD="1")
    strict = _ci(runner, exe, env)
    assert strict.returncode == 2 and "SHIP_HYGIENE_LEGACY_ABSENT" in _out(strict), _out(strict)[-3000:]
    allowed = _ci(runner, exe, {**env, "SBOMKIT_ALLOW_LEGACY_ABSENT": "1"})
    out = _out(allowed)
    assert allowed.returncode == 0, out[-3000:]
    assert "is not permitted on hard-gate" not in out, out[-3000:]
    # der Wrapper uebergibt den Schalter selbst (die Pipeline-Lesart der Variablen ist nur das zweite Netz)
    assert "from the environment, passed on as --allow-legacy-absent" not in out, out[-3000:]
    s = _summary(out_dir)
    assert (s["allow_legacy_absent"], s["legacy_absent"]) == ("1", "1"), s
    bad = _ci(runner, exe, {**env, "SBOMKIT_ALLOW_LEGACY_ABSENT": "yes please"})
    assert bad.returncode == 2 and "SBOMKIT_SWITCH_INVALID: SBOMKIT_ALLOW_LEGACY_ABSENT" in _out(bad), _out(bad)


def test_hyg06_run_notes_report_legacy_absent(tmp_path: Path) -> None:
    findings = tmp_path / "f.json"
    findings.write_text(json.dumps({"audit_status": "complete"}), encoding="utf-8")
    ship = tmp_path / "s.json"
    for value, expected in ((True, "1"), (False, "0"), (None, "unknown")):
        ship.write_text(json.dumps({"legacy_absent": value} if value is not None else {}), encoding="utf-8")
        assert pipeline_helpers.run_notes(findings, "", str(ship))["legacy_absent"] == expected
    assert pipeline_helpers.run_notes(findings, "", str(tmp_path / "missing.json"))["legacy_absent"] == "not_run"
    ship.write_text("{broken", encoding="utf-8")
    with pytest.raises(pipeline_helpers.HelperError):
        pipeline_helpers.run_notes(findings, "", str(ship))


# ----------------------------------------------------------------------------------------------
# 4. Eine Schalter-Lesart fuer Wrapper und Pipelines
# ----------------------------------------------------------------------------------------------

_SWITCH_TABLE = [("1", "on"), ("true", "on"), ("YES", "on"), (" on" + chr(9), "on"), ("", "off"), ("0", "off"),
                 ("False", "off"), ("off" + chr(13) + chr(10), "off"), ("2", "invalid"), ("y", "invalid"),
                 ("hard", "invalid"), ("on" + chr(0xA0), "invalid"), (chr(0x200B) + "on", "invalid")]


@pytest.mark.parametrize("runner", RUNNERS)
def test_switch_reading_is_one_rule_in_both_libraries(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    env = {k: v for k, v in os.environ.items() if not k.startswith("SBOMKIT_T")}
    for i, (val, _) in enumerate(_SWITCH_TABLE):
        env[f"SBOMKIT_T{i}"] = val
    n = len(_SWITCH_TABLE)
    if runner == "bash":
        lib = (SCRIPTS_DIR / "sbomkit_env.sh").as_posix()
        script = (f'. "{lib}"; for i in $(seq 0 {n - 1}); do '
                  f'if s="$(sbomkit_switch_state SBOMKIT_T$i 2>/dev/null)"; then echo "$s"; else echo "invalid:$?"; fi; done')
        cp = subprocess.run([exe, "-c", script], env=env, capture_output=True, text=True, timeout=120)
        got = [line.replace("invalid:2", "invalid") for line in cp.stdout.split()]
    else:
        lib = str(SCRIPTS_DIR / "SbomKitEnv.ps1")
        script = f". '{lib}'; foreach ($i in 0..{n - 1}) {{ Get-SbomKitSwitchState -Name \"SBOMKIT_T$i\" }}"
        cp = subprocess.run([exe, "-NoProfile", "-Command", script], env=env, capture_output=True, text=True, timeout=120)
        got = cp.stdout.split()
    assert got == [exp for _, exp in _SWITCH_TABLE], (cp.stderr, got)


def test_switch_reading_has_one_source_and_the_new_switch_is_listed() -> None:
    sh_ci = (SCRIPTS_DIR / "sbomkit_ci.sh").read_text(encoding="utf-8")
    ps_ci = (SCRIPTS_DIR / "Invoke-SbomKitCi.ps1").read_text(encoding="utf-8")
    assert "sbomkit_switch_state" in sh_ci and "LC_ALL=C tr" not in sh_ci, "sbomkit_ci.sh keeps its own reading"
    assert "Get-SbomKitSwitchState" in ps_ci and "function Get-SwitchValue" not in ps_ci
    assert "sbomkit_switch_state SBOMKIT_ALLOW_LEGACY_ABSENT" in (SCRIPTS_DIR / "run_sbom_pipeline.sh").read_text(
        encoding="utf-8")
    assert "Get-SbomKitSwitchState -Name 'SBOMKIT_ALLOW_LEGACY_ABSENT'" in (
        SCRIPTS_DIR / "Invoke-SbomPipeline.ps1").read_text(encoding="utf-8")
    sh_names = re.search(r'SWITCH_NAMES="([^"]+)"', sh_ci).group(1).replace(BS + LF, " ").split()
    ps_names = re.findall(r"'(SBOMKIT_[A-Z_]+)'", re.search(r"\$script:SwitchNames = @\(([^)]*)\)", ps_ci).group(1))
    assert "SBOMKIT_ALLOW_LEGACY_ABSENT" in sh_names and sh_names == ps_names, (sh_names, ps_names)


def test_templates_list_the_new_switch_where_they_list_the_others() -> None:
    checked = 0
    for path in sorted(TEMPLATES_DIR.iterdir()):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if "SBOMKIT_ALLOW_SCANNER_IGNORES" not in text:
            continue
        checked += 1
        line = next((ln for ln in text.splitlines() if "SBOMKIT_ALLOW_LEGACY_ABSENT" in ln), "")
        assert line, f"{path.name}: SBOMKIT_ALLOW_LEGACY_ABSENT missing next to the other optional switches"
        assert line.lstrip().startswith(("#", "//")), f"{path.name}: must stay a commented, opt-in line: {line!r}"
        assert "hard" in line, f"{path.name}: the line must say that it is permitted on a hard gate: {line!r}"
    assert checked == 4, f"{checked} of 4 templates (Jenkins, GitHub, GitLab, TeamCity) checked"


# ----------------------------------------------------------------------------------------------
# 5. G2-pipeline-09: toolchain_pin
# ----------------------------------------------------------------------------------------------


def _pin_manifest(**toolchain: str) -> dict:
    man = ri._manifest(name="IntegrationApp", group="com.example.integration", version_source="build/version.txt")
    man["toolchain_pin"] = {"enforce": True}
    if toolchain:
        man["toolchain"] = dict(toolchain)
    return man


def test_p09_validator_and_schema_accept_exactly_the_documented_key() -> None:
    base = _pin_manifest()
    assert validate_manifest.validate_manifest_data(base) == []
    for bad, needle in (({"enforce": "true"}, "toolchain_pin.enforce must be a boolean"),
                        ({"enforce": True, "strict": True}, "unknown key(s): strict"),
                        (True, "toolchain_pin must be an object")):
        errs = validate_manifest.validate_manifest_data({**base, "toolchain_pin": bad})
        assert any(needle in e for e in errs), (bad, errs)
    schema = json.loads((KIT_ROOT / "schema" / "sbom-manifest.schema.json").read_text(encoding="utf-8"))
    pin = schema["properties"]["toolchain_pin"]
    assert pin["additionalProperties"] is False and pin["properties"] == {"enforce": {"type": "boolean"}}, pin


def test_p09_every_document_naming_the_key_names_one_the_validator_accepts() -> None:
    docs = [KIT_ROOT / "README.md", KIT_ROOT / "Instruction_SBOM_Enterprise.md", *sorted((KIT_ROOT / "docs").glob("*.md"))]
    named = 0
    for doc in docs:
        text = doc.read_text(encoding="utf-8")
        for key in re.findall(r"toolchain_pin\.([a-z_]+)", text):
            named += 1
            assert key in validate_manifest.TOOLCHAIN_PIN_KEYS, f"{doc.name}: toolchain_pin.{key}"
    assert named >= 3, f"only {named} mention(s) of toolchain_pin.* found in {len(docs)} documents"
    assert "toolchain_pin" in validate_manifest.TOP_LEVEL_KEYS


def test_p09_product_meta_reports_enforce_in_both_formats(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "build").mkdir(parents=True)
    (repo / "build" / "version.txt").write_text("1.0.0\n", encoding="utf-8")
    for pin, expected in (({"enforce": True}, "1"), ({"enforce": "true"}, "0"), (None, "0")):
        man = _pin_manifest()
        if pin is None:
            man.pop("toolchain_pin")
        else:
            man["toolchain_pin"] = pin
        path = tmp_path / "m.json"
        path.write_text(json.dumps(man), encoding="utf-8")
        base = [sys.executable, "-B", str(SCRIPTS_DIR / "product_meta.py"), "--manifest", str(path), "--repo-root",
                str(repo)]
        lines = subprocess.run([*base, "--format", "lines"], capture_output=True, text=True, timeout=60)
        assert lines.returncode == 0 and lines.stdout.splitlines()[4] == expected, (pin, lines.stdout)
        js = json.loads(subprocess.run(base, capture_output=True, text=True, timeout=60).stdout)
        assert js["enforce_toolchain_pin"] is (expected == "1"), (pin, js)


def _need_powershell_for_bash_pin_check(runner: str) -> None:
    """bash runs Assert-ToolchainPin.ps1 through pwsh/powershell; without one on PATH the requested check is exit 2
    (test_p09_bash_without_powershell_is_exit_2_never_silent measures that case)."""
    if runner == "bash" and not (shutil.which("pwsh") or shutil.which("powershell")):
        pytest.skip("SKIP_NO_POWERSHELL: bash runs the pin check through PowerShell and none is on PATH; the "
                    "passing pin check was NOT tested (the exit-2 case is tested)")


def _stage0_before_preflight(out: str) -> bool:
    return "[Stage 0]" in out and "[Preflight]" in out and out.index("[Stage 0]") < out.index("[Preflight]")


@pytest.mark.parametrize("runner", RUNNERS)
def test_p09_pin_check_runs_after_validation_with_the_manifest_of_this_run(tmp_path: Path, runner: str) -> None:
    """Probe p13: vorher wies validate_manifest.py toolchain_pin ab (rc 1, Bash pruefte den Pin nie; PowerShell
    pruefte vor der Validierung und mit <repo>/.sbom/manifest.json statt des Manifests dieses Laufs)."""
    exe = ri._need(runner)
    _need_powershell_for_bash_pin_check(runner)
    repo = ri._repo(tmp_path, ["alpha@1.0.0"])
    pinned = tmp_path / "cfg" / "manifest.json"
    pinned.parent.mkdir()
    # conan_version, das es nicht gibt: Befund mit und ohne conan auf dem Agenten (deterministisch)
    pinned.write_text(json.dumps(_pin_manifest(conan_version="0.0.0-int3a-impossible")), encoding="utf-8")
    cp = _pipe(runner, exe, repo, tmp_path / "out", ri._env(ri._fake_syft(tmp_path)),
               sh=(*_STD_SH, "--manifest", str(pinned)), ps=(*_STD_PS, "-ManifestPath", str(pinned)))
    out = _out(cp)
    assert cp.returncode == 1, out[-3000:]
    assert "PREFLIGHT_FAIL" in out and "0.0.0-int3a-impossible" in out, out[-3000:]
    assert _stage0_before_preflight(out), out[-3000:]
    assert "toolchain_pin.enforce=true in manifest" in out, out[-3000:]


@pytest.mark.parametrize("runner", RUNNERS)
def test_p09_requested_pin_check_passes_skips_visibly_and_is_recorded(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    _need_powershell_for_bash_pin_check(runner)
    # S21 (CR-L07): a pin check without any pin compared nothing and still printed PREFLIGHT_PASS; the passing case
    # needs a real pin - the compiler pin with this interpreter's absolute path is checkable on every agent
    repo = ri._repo(tmp_path, ["alpha@1.0.0"], manifest=_pin_manifest(compiler=sys.executable))
    env = ri._env(ri._fake_syft(tmp_path))
    cp = _pipe(runner, exe, repo, tmp_path / "o1", env, sh=_STD_SH, ps=_STD_PS)
    out = _out(cp)
    assert cp.returncode == 0, out[-3000:]
    assert "PREFLIGHT_PASS" in out and _stage0_before_preflight(out), out[-3000:]
    assert _summary(tmp_path / "o1")["toolchain_pin"] == "checked"
    skipped = _pipe(runner, exe, repo, tmp_path / "o2", env, sh=(*_STD_SH, "--skip-toolchain-pin"),
                    ps=(*_STD_PS, "-SkipToolchainPin"))
    out = _out(skipped)
    assert skipped.returncode == 0 and "TOOLCHAIN_PIN_SKIPPED" in out and "PREFLIGHT" not in out, out[-3000:]
    assert _summary(tmp_path / "o2")["toolchain_pin"] == "skipped"
    plain = ri._repo(tmp_path / "p", ["alpha@1.0.0"])
    forced = _pipe(runner, exe, plain, tmp_path / "o3", env, sh=(*_STD_SH, "--enforce-toolchain-pin"),
                   ps=(*_STD_PS, "-EnforceToolchainPin"))
    # S21 (CR-L07): requested, but nothing pinned = nothing verified, exit 2 before any SBOM step (was PREFLIGHT_PASS)
    assert forced.returncode == 2 and "TOOLCHAIN_PIN_NOTHING_PINNED" in _out(forced), _out(forced)[-3000:]
    assert "PREFLIGHT_PASS" not in _out(forced) and not (tmp_path / "o3" / "sbom-run-summary.properties").exists()


@pytest.mark.parametrize("runner", RUNNERS)
def test_p09_invalid_manifest_stops_before_the_pin_check(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    man = _pin_manifest()
    man["bogus_key"] = 1
    repo = ri._repo(tmp_path, ["alpha@1.0.0"], manifest=man)
    cp = _pipe(runner, exe, repo, tmp_path / "out", ri._env(ri._fake_syft(tmp_path)), sh=_STD_SH, ps=_STD_PS)
    out = _out(cp)
    assert cp.returncode != 0 and "bogus_key" in out, out[-3000:]
    assert "[Preflight]" not in out and "PREFLIGHT" not in out, out[-3000:]


def test_p09_bash_without_powershell_is_exit_2_never_silent(tmp_path: Path) -> None:
    exe = ri._need("bash")
    repo = ri._repo(tmp_path, ["alpha@1.0.0"], manifest=_pin_manifest())
    fb = ri._fake_syft(tmp_path)
    env = ri._env(fb)
    system = ([os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")] if WIN
              else ["/usr/bin", "/bin"])
    if not WIN and any(os.path.isfile(os.path.join(d, n)) for d in system for n in ("pwsh", "powershell")):
        pytest.skip("SKIP_POWERSHELL_IN_SYSTEM_DIRS: pwsh is installed in /usr/bin or /bin; a PATH without "
                    "PowerShell cannot be built here, the exit-2 case was NOT tested")
    env["PATH"] = os.pathsep.join([str(fb), PY_DIR, *system])
    cp = _pipe("bash", exe, repo, tmp_path / "out", env, sh=_STD_SH)
    out = _out(cp)
    assert cp.returncode == 2, out[-3000:]
    assert "TOOLCHAIN_PIN_UNCHECKABLE" in out and "--skip-toolchain-pin" in out, out[-3000:]


# ----------------------------------------------------------------------------------------------
# 6. Grype-Wrapper: keine Heredocs, Werkzeugaufloesung auch beim Einzelaufruf
# ----------------------------------------------------------------------------------------------

_PLANTED_JSON = (
    "import os, sys\n"
    "with open(os.environ.get('PLANT_MARKER', os.devnull), 'a') as fh:\n"
    "    fh.write('json.py ran\\n')\n"
    "del sys.modules['json']\n"
    "sys.path = [p for p in sys.path if p not in ('', '.')]\n"
    "import importlib\n"
    "_j = importlib.import_module('json')\n"
    "globals().update(_j.__dict__)\n"
)

_FAKE_GRYPE = '''import json, os, pathlib, sys
a = sys.argv[1:]
with open(os.environ["GRYPE_LOG"], "a", encoding="utf-8") as fh:
    fh.write("fake-grype " + json.dumps(a) + "\\n")
out = next(x.split("=", 1)[1] for x in a if x.startswith("json="))
rc = int(os.environ.get("FAKE_GRYPE_RC", "0"))
if rc == 0:
    pathlib.Path(out).write_text(json.dumps({"matches": []}), encoding="utf-8")
raise SystemExit(rc)
'''


def _grype_fixture(tmp_path: Path) -> tuple[Path, Path, Path]:
    """(fakebin mit grype, SBOM, Protokoll)."""
    fakebin = tmp_path / "grypebin"
    fakebin.mkdir()
    stub = tmp_path / "fake_grype.py"
    stub.write_text(_FAKE_GRYPE, encoding="utf-8")
    py = sys.executable
    write_text_nl((fakebin / "grype"), f'#!/bin/sh\n"{py.replace(BS, "/")}" "{stub.as_posix()}" "$@"\n', encoding="utf-8",
                                   newline=LF)
    (fakebin / "grype.cmd").write_text(f'@echo off\r\n"{py}" "{stub}" %*\r\nexit /b %ERRORLEVEL%\r\n', encoding="utf-8")
    try:
        os.chmod(fakebin / "grype", 0o755)
    except OSError:
        pass
    sbom = tmp_path / "product.cdx.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}), encoding="utf-8")
    return fakebin, sbom, tmp_path / "grype_log.txt"


def _plant_grype(folder: Path, log: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    write_text_nl((folder / "grype"), f'#!/bin/sh\necho "planted-grype" >> "{log.as_posix()}"\nexit 0\n', encoding="utf-8",
                                  newline=LF)
    (folder / "grype.cmd").write_text(f'@echo off\r\necho planted-grype>> "{log}"\r\nexit /b 0\r\n', encoding="utf-8")
    try:
        os.chmod(folder / "grype", 0o755)
    except OSError:
        pass


def _grype(runner: str, exe: str, sbom: Path, out_dir: Path, env: dict[str, str], cwd: Path, *extra: str,
           scripts_dir: Path = SCRIPTS_DIR) -> subprocess.CompletedProcess:
    if runner == "bash":
        cmd = [exe, str(scripts_dir / "invoke_grype_safe.sh"), "--sbom", str(sbom), "--out-dir", str(out_dir),
               "--grype-bin", "grype", "--fail-on", "high", *extra]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(scripts_dir / "Invoke-GrypeSafe.ps1"),
               "-SbomPath", str(sbom), "-OutDir", str(out_dir), "-GrypeExe", "grype", "-FailOn", "high", *extra]
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=300, encoding="utf-8",
                          errors="replace", cwd=str(cwd), stdin=subprocess.DEVNULL)


def _grype_env(fakebin: Path, *front: str, **extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SBOMKIT_", "FAKE_GRYPE", "PLANT_"))}
    for k in [k for k in env if k.upper() == "NODEFAULTCURRENTDIRECTORYINEXEPATH"]:
        env.pop(k)
    path_key = next((k for k in env if k.upper() == "PATH"), "PATH")
    env[path_key] = os.pathsep.join([*front, str(fakebin), PY_DIR, env.get(path_key, "")])
    env["PYTHON_BIN"] = sys.executable
    env.update(extra)
    return env


@pytest.mark.parametrize("long_path", [False, pytest.param(True, marks=pytest.mark.skipif(not WIN, reason="MAX_PATH"))])
@pytest.mark.parametrize("grype_rc", ["0", "1"])
def test_grype_bash_never_imports_a_json_py_from_the_working_directory(tmp_path: Path, grype_rc: str,
                                                                       long_path: bool) -> None:
    """Vorher: 'python - <<PY' (Pruefung und Fehlermarke) lief mit dem Arbeitsverzeichnis vorn auf sys.path."""
    exe = ri._need("bash")
    fakebin, sbom, log = _grype_fixture(tmp_path)
    work = tmp_path / "checkout"
    work.mkdir()
    marker = tmp_path / "JSON_PY_RAN.txt"
    (work / "json.py").write_text(_PLANTED_JSON, encoding="utf-8")
    scripts = SCRIPTS_DIR
    if long_path:
        require_long_paths(tmp_path)
        pad = max(1, 262 - len(str(tmp_path / "k")) - len(BS + "scripts" + BS + "sbomkit_step.py"))
        scripts = tmp_path / ("k" * pad) / "scripts"
        shutil.copytree(SCRIPTS_DIR, scripts, ignore=shutil.ignore_patterns("__pycache__"))
        assert len(str(scripts / "sbomkit_step.py")) >= 260
    env = _grype_env(fakebin, PLANT_MARKER=str(marker), GRYPE_LOG=str(log), FAKE_GRYPE_RC=grype_rc)
    cp = _grype("bash", exe, sbom, tmp_path / "out", env, work, scripts_dir=scripts)
    out = _out(cp)
    assert not marker.exists(), out
    assert cp.returncode == 0, out
    report = json.loads((tmp_path / "out" / "product.grype.json").read_text(encoding="utf-8"))
    if grype_rc == "0":
        assert "GRYPE_SCAN_COMPLETED" in out and report == {"matches": []}, (out, report)
    else:
        assert "GRYPE_SCAN_FAILED (exit=1)" in out, out
        assert report["scan_failed"] is True and report["exit_code"] == 1 and report["matches"] == [], report


@pytest.mark.parametrize("runner", RUNNERS)
def test_grype_wrapper_never_runs_a_grype_from_the_working_directory(tmp_path: Path, runner: str) -> None:
    """PATH mit '.' vorn (Einzelaufruf ohne Pipeline): vorher lief die grype aus dem Arbeitsverzeichnis."""
    exe = ri._need(runner)
    fakebin, sbom, log = _grype_fixture(tmp_path)
    work = tmp_path / "checkout"
    _plant_grype(work, log)
    env = _grype_env(fakebin, ".", GRYPE_LOG=str(log))
    cp = _grype(runner, exe, sbom, tmp_path / "out", env, work)
    out = _out(cp)
    ran = log.read_text(encoding="utf-8").splitlines() if log.is_file() else []
    assert "planted-grype" not in ran and any(r.startswith("fake-grype") for r in ran), (ran, out)
    assert cp.returncode == 0 and "GRYPE_SCAN_COMPLETED" in out, out
    assert "PATH_ENTRIES_IGNORED" in out, out


@pytest.mark.parametrize("runner", RUNNERS)
def test_grype_wrapper_never_runs_a_grype_from_inside_the_repo_root(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    fakebin, sbom, log = _grype_fixture(tmp_path)
    repo = tmp_path / "repo"
    _plant_grype(repo / "tools", log)
    env = _grype_env(fakebin, str(repo / "tools"), GRYPE_LOG=str(log))
    flag = ("--repo-root", str(repo)) if runner == "bash" else ("-RepoRoot", str(repo))
    cp = _grype(runner, exe, sbom, tmp_path / "out", env, tmp_path, *flag)
    out = _out(cp)
    ran = log.read_text(encoding="utf-8").splitlines() if log.is_file() else []
    assert "planted-grype" not in ran and any(r.startswith("fake-grype") for r in ran), (ran, out)
    assert "TOOL_IN_REPO_IGNORED" in out and cp.returncode == 0, out


def _grype_exe(tmp_path: Path) -> Path:
    """Echte grype.exe (kein .cmd: ein Batch-Programm bekommt '"' vom Kit gar nicht): der pip/distlib-Launcher
    t64.exe startet das angehaengte Zip mit __main__.py (= _FAKE_GRYPE) unter sys.executable."""
    import io
    import zipfile

    try:
        import pip._vendor.distlib as distlib  # noqa: PLC0415
    except ImportError:
        pytest.skip("pip/distlib launcher not available")
    launcher = Path(distlib.__file__).parent / "t64.exe"
    if not launcher.is_file():
        pytest.skip("distlib t64.exe not available")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("__main__.py", _FAKE_GRYPE)
    folder = tmp_path / "exebin"
    folder.mkdir()
    target = folder / "grype.exe"
    target.write_bytes(launcher.read_bytes() + b"#!" + sys.executable.encode("utf-8") + b"\r\n" + buf.getvalue())
    return folder


@pytest.mark.skipif(not WIN, reason="Windows launcher exe")
@pytest.mark.parametrize("runner", PS_RUNNERS)
def test_grype_ps_passes_extra_arguments_unchanged(tmp_path: Path, runner: str) -> None:
    """Windows PowerShell 5.1 gab '"' und einen abschliessenden Backslash in ExtraArgs unescaped an grype weiter."""
    exe = ri._need(runner)
    _, sbom, log = _grype_fixture(tmp_path)
    exebin = _grype_exe(tmp_path)
    values = ['name "with" quotes and spaces', "trailing" + BS, "dir with space" + BS]
    extra: list[str] = []
    for v in values:
        extra += ["--exclude", v]
    cp = _grype(runner, exe, sbom, tmp_path / "out", _grype_env(exebin, GRYPE_LOG=str(log)), tmp_path, *extra)
    assert cp.returncode == 0, _out(cp)
    argv = json.loads(log.read_text(encoding="utf-8").splitlines()[-1].split(" ", 1)[1])
    assert argv[-len(extra):] == extra, argv


def test_grype_wrappers_use_the_kit_environment_libraries() -> None:
    sh = (SCRIPTS_DIR / "invoke_grype_safe.sh").read_text(encoding="utf-8")
    code = "\n".join(ln for ln in sh.splitlines() if not ln.lstrip().startswith("#"))
    assert "sbomkit_env.sh" in code and "sbomkit_harden_env" in code and "sbomkit_resolve_tool" in code
    assert "<<'PY'" not in code and re.search(r'"\$python_bin" -( |$)', code) is None, "python heredoc left"
    assert "sbomkit_step.py" in code and "grype-validate" in code and "grype-failed" in code
    ps = (SCRIPTS_DIR / "Invoke-GrypeSafe.ps1").read_text(encoding="utf-8")
    assert "SbomKitEnv.ps1" in ps and "Initialize-SbomKitEnvironment" in ps and "Resolve-SbomKitTool" in ps
    assert "Get-Command -Name $GrypeExe" not in ps and "Get-SbomKitNativeArguments" in ps
    for pipe, flag in (("run_sbom_pipeline.sh", '--repo-root "$REPO_ROOT"'),
                       ("Invoke-SbomPipeline.ps1", "-RepoRoot $resolvedRepoRoot")):
        text = (SCRIPTS_DIR / pipe).read_text(encoding="utf-8")
        block = text[text.index("GrypeSafe" if pipe.endswith(".ps1") else "invoke_grype_safe.sh\" \\"):][:600]
        assert flag in block, (pipe, block)


def test_grype_validate_and_failed_marker(tmp_path: Path) -> None:
    f = tmp_path / "g.json"
    for doc, ok in (({"matches": []}, True), ({"matches": {}}, False), ([], False),
                    ({"matches": [], "scan_failed": True}, False), ({}, False)):
        f.write_text(json.dumps(doc), encoding="utf-8")
        assert pipeline_helpers.main(["grype-validate", "--path", str(f)]) == (0 if ok else 1), doc
    f.write_text("{not json", encoding="utf-8")
    assert pipeline_helpers.main(["grype-validate", "--path", str(f)]) == 1
    assert pipeline_helpers.main(["grype-validate", "--path", str(tmp_path / "missing.json")]) == 1
    assert pipeline_helpers.main(["grype-failed", "--path", str(f), "--exit-code", "127", "--reason", "r " + chr(0xE4)]) == 0
    raw = f.read_bytes()
    assert raw.endswith(b"\n") and b"\r" not in raw
    assert json.loads(raw.decode("utf-8")) == {"scan_failed": True, "exit_code": 127, "matches": [],
                                               "error": "r " + chr(0xE4)}


# ----------------------------------------------------------------------------------------------
# 7. Testbed gegen die geltenden Vertraege (statisch; die echte Abnahme laeuft im Jenkins-Testbed)
# ----------------------------------------------------------------------------------------------


def _testbed_texts() -> dict[str, str]:
    files = {}
    for p in sorted(TESTBED_DIR.rglob("*")):
        if p.is_file() and ".work" not in p.parts and "__pycache__" not in p.parts and p.name != ".env":
            files[p.relative_to(TESTBED_DIR).as_posix()] = p.read_text(encoding="utf-8", errors="replace")
    return files


def _kit_calls(text: str) -> list[tuple[str, list[str]]]:
    """(Skript, Optionen) je Aufruf eines Kit-Skripts, Fortsetzungszeilen ('\\' am Zeilenende) eingeschlossen."""
    joined = re.sub(r"\\\r?\n", " ", text)
    calls = []
    for line in joined.splitlines():
        for m in re.finditer(r"kit/scripts/([A-Za-z0-9_.-]+\.(?:py|sh))", line):
            rest = line[m.end():]
            rest = re.split(r"[;|]|&&|\$\(|'''", rest)[0]
            calls.append((m.group(1), re.findall(r"(?<![\w-])(--[a-z][a-z0-9-]*)", rest)))
    return calls


def _kit_subcommands(text: str) -> list[str]:
    """Das erste nackte Wort nach jedem Kit-Skript-Aufruf (Unterbefehl wie 'publish-check'), parallel zu _kit_calls."""
    joined = re.sub(r"\\\r?\n", " ", text)
    subs = []
    for line in joined.splitlines():
        for m in re.finditer(r"kit/scripts/([A-Za-z0-9_.-]+\.(?:py|sh))", line):
            sm = re.match(r"\s+([a-z][a-z0-9-]*)(?![\w./-])", line[m.end():])
            subs.append(sm.group(1) if sm else "")
    return subs


def test_testbed_calls_only_options_the_kit_scripts_accept() -> None:
    """Merge 02.12.2026: a script with subcommands (sbom_run_state.py publish-check ...) is checked against the help
    of the called subcommand - its top-level help names no option (before: red for every such call)."""
    texts = _testbed_texts()
    helps: dict[str, str] = {}
    checked = 0
    for name, text in texts.items():
        for (script, opts), sub in zip(_kit_calls(text), _kit_subcommands(text)):
            if script not in helps:
                path = SCRIPTS_DIR / script
                assert path.is_file(), f"{name}: kit script {script} does not exist"
                if script.endswith(".sh"):
                    helps[script] = path.read_text(encoding="utf-8")
                else:
                    cp = subprocess.run([sys.executable, str(path), "--help"], capture_output=True, text=True,
                                        timeout=120)
                    helps[script] = cp.stdout + cp.stderr
            key = script
            choices = re.search(r"\{([a-z0-9,-]+)\}", helps[script]) if script.endswith(".py") else None
            if choices and sub in choices.group(1).split(","):
                key = f"{script} {sub}"
                if key not in helps:
                    cp = subprocess.run([sys.executable, str(SCRIPTS_DIR / script), sub, "--help"],
                                        capture_output=True, text=True, timeout=120)
                    assert cp.returncode == 0, f"{name}: {key} --help: {cp.stderr[-300:]}"
                    helps[key] = cp.stdout + cp.stderr
            for opt in opts:
                checked += 1
                assert re.search(re.escape(opt) + r"(?![a-z0-9-])", helps[key]), f"{name}: {key} {opt}"
    assert checked >= 20, f"only {checked} option(s) of kit calls found in the testbed"


def test_testbed_fall_b_follows_the_current_contracts() -> None:
    build = (TESTBED_DIR / "fall-b" / "Jenkinsfile.build").read_text(encoding="utf-8")
    release = (TESTBED_DIR / "fall-b" / "Jenkinsfile.release").read_text(encoding="utf-8")
    hyg = [opts for s, opts in _kit_calls(build) if s == "verify_ship_hygiene.py"]
    assert hyg and all("--repo-root" in o for o in hyg), hyg
    pipe = [opts for s, opts in _kit_calls(release) if s == "run_sbom_pipeline.sh"]
    assert len(pipe) == 1, pipe
    # Uebergabeteile nur ueber --input-parts-dir, Laufzustand ohne Wiederverwendung (--clean), hartes Gate
    assert {"--input-parts-dir", "--clean", "--skip-subsystem-sbom", "--mode"} <= set(pipe[0]), pipe[0]
    dt = [opts for s, opts in _kit_calls(release) if s == "upload_dependency_track.py"]
    assert dt and all("--allow-insecure-http" in o for o in dt), dt
    for name, text in _testbed_texts().items():
        for script, opts in _kit_calls(text):
            if script == "sync_xray_ignores.py":
                assert "--watch" in opts, f"{name}: sync_xray_ignores.py without --watch"
        # Schalter, die die Kit-Wrapper streng lesen, nur mit gueltigen Werten
        for var, val in re.findall(r"\b(SBOMKIT_(?:GATE_HARD|ALLOW_[A-Z_]+|SKIP_GRYPE|GRYPE_OFFLINE_DB))\s*[=:]\s*['\"]?([^'\"\s,)]*)",
                                   text):
            if val and not val.startswith(("$", "{", "%")):
                assert val.lower() in {"0", "1", "true", "false", "yes", "no", "on", "off"}, f"{name}: {var}={val}"


# ----------------------------------------------------------------------------------------------
# 8. Nachtrag (Empfehlung des Release-Agenten): CDPATH und relative PSModulePath-Eintraege
# ----------------------------------------------------------------------------------------------


def _msys(p: Path) -> str:
    """Git-Bash-Schreibweise /c/... (CDPATH wird an ':' zerlegt; 'C:/...' waere zwei Eintraege)."""
    s = p.as_posix()
    return "/" + s[0].lower() + s[2:] if WIN and len(s) > 2 and s[1] == ":" else s


def test_cdpath_never_redirects_the_forbidden_root(tmp_path: Path) -> None:
    exe = ri._need("bash")
    (tmp_path / "work" / "repo").mkdir(parents=True)
    (tmp_path / "decoy" / "repo").mkdir(parents=True)
    lib = (SCRIPTS_DIR / "sbomkit_env.sh").as_posix()
    script = f'. "{lib}"; sbomkit_harden_env; sbomkit_forbid_root repo; printf "ROOT=%s\n" "${{SBOMKIT_FORBIDDEN_ROOTS[0]}}"'
    env = {**os.environ, "CDPATH": _msys(tmp_path / "decoy")}
    cp = subprocess.run([exe, "-c", script], env=env, cwd=str(tmp_path / "work"), capture_output=True, text=True,
                        timeout=60)
    root = next((ln[5:] for ln in cp.stdout.splitlines() if ln.startswith("ROOT=")), "")
    assert root.lower().rstrip("/").endswith("/work/repo"), (cp.stdout, cp.stderr)
    # Kanarienvogel: ohne die Bereinigung lenkt CDPATH dasselbe cd tatsaechlich um (die Nachstellung greift)
    canary = subprocess.run([exe, "-c", 'cd repo >/dev/null && pwd -P'], env=env, cwd=str(tmp_path / "work"),
                            capture_output=True, text=True, timeout=60)
    assert canary.stdout.strip().lower().rstrip("/").endswith("/decoy/repo"), canary


@pytest.mark.parametrize("entry", [("run_sbom_pipeline.sh", "--help"), ("invoke_grype_safe.sh", "--help"),
                                   ("sbomkit_ci.sh", "")])
def test_cdpath_never_redirects_the_kit_scripts_directory(tmp_path: Path, entry: tuple[str, str]) -> None:
    """Aufruf als 'bash scripts/<x>.sh': SCRIPT_DIR entsteht per 'cd scripts' vor jeder Bereinigung; mit CDPATH kam
    sbomkit_env.sh aus einem fremden Ordner."""
    exe = ri._need("bash")
    kit = tmp_path / "kit"
    shutil.copytree(SCRIPTS_DIR, kit / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
    decoy = tmp_path / "decoy" / "scripts"
    decoy.mkdir(parents=True)
    marker = tmp_path / "DECOY_RAN.txt"
    write_text_nl((decoy / "sbomkit_env.sh"), f'echo decoy >> "{_msys(marker)}"\n', encoding="utf-8", newline=LF)
    env = {**os.environ, "CDPATH": _msys(tmp_path / "decoy")}
    cmd = [exe, "scripts/" + entry[0]] + ([entry[1]] if entry[1] else [])
    cp = subprocess.run(cmd, env=env, cwd=str(kit), capture_output=True, text=True, timeout=120,
                        stdin=subprocess.DEVNULL)
    assert not marker.exists(), (cp.returncode, cp.stdout[-2000:], cp.stderr[-2000:])
    # B4 (Jenkins-Nachlauf): sbomkit_ci.sh without a command is a usage error with exit 2 (before: 64)
    assert cp.returncode == 0 or (cp.returncode == 2 and "SBOMKIT_CI_USAGE" in cp.stderr), (cp.returncode,
                                                                                         cp.stderr[-2000:])


_PSMODULEPATH_SWITCHES = ("-NoProfile", "-ExecutionPolicy", "Bypass", "-File")  # call and probe (ps_env_probe)

_PLANTED_UTILITY = ("Set-Content -LiteralPath $env:PLANT_MARKER -Value 'planted Microsoft.PowerShell.Utility loaded'\n"
                    "function New-Object { 'planted' }\nExport-ModuleMember -Function *\n")


@pytest.mark.parametrize("script", ["Invoke-GrypeSafe.ps1", "Invoke-SbomKitCi.ps1"])
@pytest.mark.parametrize("runner", PS_RUNNERS)
def test_relative_psmodulepath_entries_never_load_a_planted_module(tmp_path: Path, runner: str, script: str) -> None:
    exe = ri._need(runner)
    work = tmp_path / "checkout"
    mod = work / "Microsoft.PowerShell.Utility"
    mod.mkdir(parents=True)
    (mod / "Microsoft.PowerShell.Utility.psm1").write_text(_PLANTED_UTILITY, encoding="utf-8")
    marker = tmp_path / "PLANTED_MODULE.txt"
    original = next((v for k, v in os.environ.items() if k.upper() == "PSMODULEPATH"), "")
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH" and not k.startswith("SBOMKIT_")}
    # relative Eintraege vorn, die absoluten des Systems dahinter (wie ein CI-Agent mit verbogener Variable)
    env["PSModulePath"] = os.pathsep.join([".", "Microsoft.PowerShell.Utility", "", original])
    env["PLANT_MARKER"] = str(marker)
    fakebin, sbom, log = _grype_fixture(tmp_path)
    env["GRYPE_LOG"] = str(log)
    env["PATH"] = str(fakebin) + os.pathsep + os.environ.get("PATH", "")
    if script == "Invoke-GrypeSafe.ps1":
        args = ["-SbomPath", str(sbom), "-OutDir", str(tmp_path / "out"), "-GrypeExe", "grype"]
    else:
        args = ["gate"]
        env["SBOMKIT_OUT_DIR"] = str(tmp_path / "no_run")
    # was kommt beim Skript an? (die Bau-VM verwirft '.'/relative Eintraege schon beim Start von PowerShell); die
    # Sonde startet mit denselben Schaltern wie der Aufruf (_PSMODULEPATH_SWITCHES, ps_file_command)
    dropped = dropped_psmodulepath_entries(exe, env, work, tmp_path / "probe", switches=_PSMODULEPATH_SWITCHES)
    cp = subprocess.run(ps_file_command(exe, _PSMODULEPATH_SWITCHES, SCRIPTS_DIR / script, args),
                        env=env, cwd=str(work), capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL)
    out = _out(cp)
    assert not marker.exists(), out[-3000:]
    assert cp.returncode == (0 if script == "Invoke-GrypeSafe.ps1" else 2), out[-3000:]
    if dropped:
        assert dropped == [".", "Microsoft.PowerShell.Utility"], dropped
        assert "PSMODULEPATH_ENTRIES_IGNORED: 2 empty, '.' or relative PSModulePath entries not used" in out, out[-3000:]
    expect_psmodulepath_line(out, dropped)  # last: without a measured entry a named skip


def test_environment_library_is_read_without_module_cmdlets() -> None:
    """SbomKitEnv.ps1 laeuft beim Einlesen (dot-source) vor jeder Bereinigung: dort nur .NET und Sprachmittel."""
    text = (SCRIPTS_DIR / "SbomKitEnv.ps1").read_text(encoding="utf-8")
    top = "\n".join(ln for ln in text[:text.index("function Initialize-SbomKitEnvironment")].splitlines()
                    if not ln.lstrip().startswith("#"))
    assert not re.search(r"\b(New-Object|Get-Variable|Join-Path|Get-Command|Write-Output|Test-Path)\b", top), top
    for name in ("Invoke-SbomPipeline.ps1", "Invoke-SbomKitCi.ps1", "Invoke-SubsystemSboms.ps1", "Invoke-GrypeSafe.ps1"):
        src = (SCRIPTS_DIR / name).read_text(encoding="utf-8")
        assert "(Join-Path $PSScriptRoot 'SbomKitEnv.ps1')" not in src and "(Join-Path $ScriptDir 'SbomKitEnv.ps1')" \
            not in src, name
        # zwischen dem Einlesen und Initialize-SbomKitEnvironment steht nichts (kein Cmdlet vor der Bereinigung)
        assert re.search(r"'SbomKitEnv\.ps1'\)\)\r?\nInitialize-SbomKitEnvironment\r?\n", src), name
    for name in ("run_sbom_pipeline.sh", "sbomkit_ci.sh", "invoke_grype_safe.sh"):
        src = (SCRIPTS_DIR / name).read_text(encoding="utf-8")
        assert src.index("unset CDPATH") < src.index("SCRIPT_DIR="), name
