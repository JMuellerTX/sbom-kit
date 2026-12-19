"""Nachtrag des Hauptchats (30.11.2026): bootstrap_tools sucht 'tar' nie im Arbeitsverzeichnis (G2-pipeline-01)."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import bootstrap_tools  # noqa: E402


def _plant_tar(directory: Path, marker: Path) -> None:
    """Legt ein 'tar' ab, das beim Start eine Markerdatei schreibt (Windows: tar.cmd, sonst ausfuehrbares Skript)."""
    if os.name == "nt":
        (directory / "tar.cmd").write_text(f'@echo off\r\necho ran> "{marker}"\r\nexit /b 0\r\n', encoding="ascii")
    else:
        script = directory / "tar"
        script.write_text(f'#!/bin/sh\necho ran > "{marker}"\nexit 0\n', encoding="ascii")
        script.chmod(0o755)


@pytest.mark.parametrize("path_value", [".", "", "tools_rel"])
def test_bootstrap_never_runs_tar_from_cwd_or_relative_path_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path_value: str
) -> None:
    checkout = tmp_path / "checkout"
    rel = checkout / "tools_rel"
    rel.mkdir(parents=True)
    marker = tmp_path / "planted_tar_ran.txt"
    _plant_tar(checkout, marker)
    _plant_tar(rel, marker)
    archive = tmp_path / "tool.tar.zst"
    archive.write_bytes(b"\x28\xb5\x2f\xfd" + b"\x00" * 16)

    monkeypatch.chdir(checkout)
    monkeypatch.setenv("PATH", path_value)
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)

    with pytest.raises(RuntimeError) as err:
        bootstrap_tools.safe_extract_archive(archive, tmp_path / "dest")

    assert not marker.exists(), "ein 'tar' aus dem Arbeitsverzeichnis bzw. einem relativen PATH-Eintrag wurde gestartet"
    assert "'tar' is not on PATH" in str(err.value), str(err.value)


def test_canary_planted_tar_would_run_if_called(tmp_path: Path) -> None:
    """Kanarienvogel: das gepflanzte Programm schreibt den Marker wirklich, wenn man es startet."""
    import subprocess

    marker = tmp_path / "marker.txt"
    _plant_tar(tmp_path, marker)
    planted = tmp_path / ("tar.cmd" if os.name == "nt" else "tar")
    subprocess.run([str(planted)], check=False, capture_output=True, shell=(os.name == "nt"))
    assert marker.exists()


# --- Schalter-Variablen der Python-Werkzeuge: eine strenge Lesart wie in den Shells (Nachtrag int3a, 30.11.2026) ---

import subprocess  # noqa: E402

import sbom_common  # noqa: E402

_NBSP = chr(0xA0)
_ZWSP = chr(0x200B)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("1", True), ("true", True), ("yes", True), ("on", True), (" TRUE\t", True), ("\r\nOn\n", True), ("YES", True),
        ("", False), ("0", False), ("false", False), ("no", False), ("off", False), (" Off ", False), ("\t", False),
    ],
)
def test_env_switch_reads_on_and_off_like_the_shells(monkeypatch: pytest.MonkeyPatch, raw: str, expected: bool) -> None:
    monkeypatch.setenv("SBOMKIT_TEST_SWITCH", raw)
    assert sbom_common.env_switch("SBOMKIT_TEST_SWITCH") is expected


def test_env_switch_unset_is_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SBOMKIT_TEST_SWITCH", raising=False)
    assert sbom_common.env_switch("SBOMKIT_TEST_SWITCH") is False


@pytest.mark.parametrize("raw", ["2", "y", "n", "ja", "hard", "yes please", "1" + _NBSP, _ZWSP + "true", "tru", "-1", "o n"])
def test_env_switch_rejects_everything_else(monkeypatch: pytest.MonkeyPatch, raw: str) -> None:
    monkeypatch.setenv("SBOMKIT_TEST_SWITCH", raw)
    with pytest.raises(sbom_common.SwitchValueError) as err:
        sbom_common.env_switch("SBOMKIT_TEST_SWITCH")
    text = str(err.value)
    assert text.startswith("SBOMKIT_SWITCH_INVALID: SBOMKIT_TEST_SWITCH='"), text
    assert "is neither on (1/true/yes/on) nor off (empty/0/false/no/off)" in text, text
    assert text.isascii(), text


def _tool_cases(tmp_path: Path) -> dict[str, tuple[str, list[str]]]:
    out = tmp_path / "ship_check.json"
    return {
        "SBOMKIT_ALLOW_LEGACY_ABSENT": (
            "verify_ship_hygiene.py",
            ["--manifest", str(tmp_path / "m.json"), "--dist-dir", str(tmp_path), "--out", str(out)],
        ),
        "SBOMKIT_XRAY_PRUNE": (
            "sync_xray_ignores.py",
            ["--manifest", str(tmp_path / "m.json"), "--xray-url", "https://xray.invalid", "--watch", "w", "--dry-run"],
        ),
        "SBOMKIT_XRAY_ALLOW_PLATFORM_WIDE": (
            "sync_xray_ignores.py",
            ["--manifest", str(tmp_path / "m.json"), "--xray-url", "https://xray.invalid", "--watch", "w", "--dry-run"],
        ),
        "SBOMKIT_XRAY_ALLOW_INSECURE_HTTP": (
            "sync_xray_ignores.py",
            ["--manifest", str(tmp_path / "m.json"), "--xray-url", "https://xray.invalid", "--watch", "w", "--dry-run"],
        ),
        "SBOMKIT_DT_ALLOW_INSECURE_HTTP": (
            "upload_dependency_track.py",
            ["--sbom", str(tmp_path / "p.cdx.json"), "--project-name", "p", "--project-version", "1",
             "--dt-url", "https://dt.invalid", "--dry-run"],
        ),
    }


_SWITCH_NAMES = [
    "SBOMKIT_ALLOW_LEGACY_ABSENT", "SBOMKIT_XRAY_PRUNE", "SBOMKIT_XRAY_ALLOW_PLATFORM_WIDE",
    "SBOMKIT_XRAY_ALLOW_INSECURE_HTTP", "SBOMKIT_DT_ALLOW_INSECURE_HTTP",
]


def _run_tool(script: str, args: list[str], env_name: str, value: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("SBOMKIT_")}
    env[env_name] = value
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / script), *args], env=env, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=120, check=False,
    )


@pytest.mark.parametrize("env_name", _SWITCH_NAMES)
@pytest.mark.parametrize("value", ["2", "y", "1" + _NBSP])
def test_python_tools_reject_an_unknown_switch_value(tmp_path: Path, env_name: str, value: str) -> None:
    """Vorher: '2' oder 'y' galt still als aus; der Aufrufer glaubte, den Schalter gesetzt zu haben."""
    script, args = _tool_cases(tmp_path)[env_name]
    proc = _run_tool(script, args, env_name, value)
    assert proc.returncode == 2, (proc.returncode, proc.stderr[-1500:])
    assert f"SBOMKIT_SWITCH_INVALID: {env_name}='" in proc.stderr, proc.stderr[-1500:]
    assert "Traceback" not in proc.stderr, proc.stderr[-1500:]


@pytest.mark.parametrize("env_name", _SWITCH_NAMES)
@pytest.mark.parametrize("value", ["0", "off", " TRUE "])
def test_python_tools_accept_known_switch_values(tmp_path: Path, env_name: str, value: str) -> None:
    """Fehlalarm-Waechter: gueltige Werte loesen die Meldung nicht aus (die Laeufe scheitern hier erst an der Eingabe)."""
    script, args = _tool_cases(tmp_path)[env_name]
    proc = _run_tool(script, args, env_name, value)
    assert "SBOMKIT_SWITCH_INVALID" not in proc.stderr, proc.stderr[-1500:]
    assert "Traceback" not in proc.stderr, proc.stderr[-1500:]


def test_no_python_tool_reads_a_switch_variable_with_its_own_lenient_table() -> None:
    """Quell-Waechter: kein Skript vergleicht einen Umgebungswert selbst gegen ('1', 'true', ...)."""
    import re

    pattern = re.compile(r"os\.environ\.get\([^)]*\)\s*\.strip\(\)\s*\.lower\(\)\s*in\b")
    hits = [p.name for p in sorted(SCRIPTS_DIR.glob("*.py")) if pattern.search(p.read_text(encoding="utf-8"))]
    assert hits == [], hits


# --- Ship-Hygiene: Reihenfolge Schalter/Variable und Zaehlung der Zusatz-Ausschluesse ---

import importlib  # noqa: E402
import json  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
hyg = importlib.import_module("test_offen_hygiene")


def test_hygiene_unknown_switch_value_is_exit_2_even_when_the_option_is_given(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    proc, report = hyg._run(repo, "--allow-legacy-absent", env_extra={"SBOMKIT_ALLOW_LEGACY_ABSENT": "2"})
    assert proc.returncode == 2, hyg._all_text(proc)
    assert "SBOMKIT_SWITCH_INVALID: SBOMKIT_ALLOW_LEGACY_ABSENT='2'" in proc.stderr, proc.stderr
    assert "FATAL_NOTHING_VERIFIED" in proc.stderr, proc.stderr
    assert report is not None and report["status"] == "error", report


def test_hygiene_counts_product_files_excluded_only_by_extra_globs(tmp_path: Path) -> None:
    """Zwei Produktdateien fallen nur wegen der Umgebungsvariable heraus; build/ schliesst schon die Grundliste aus."""
    repo = hyg._repo(tmp_path)
    for rel in ("hidden/a.c", "hidden/sub/b.c", "build/gen/index.c"):
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"TESTONLY {rel}\n", encoding="utf-8")
    proc, report = hyg._run(repo, env_extra={"SBOM_EXTRA_EXCLUDE_GLOBS": "hidden/**;build/**"})
    assert report is not None, hyg._all_text(proc)
    assert report["legacy_reference"]["extra_excluded_product_files"] == 2, report["legacy_reference"]
    assert "SBOM_EXTRA_EXCLUDE_GLOBS_EXCLUDED: 2 path(s)" in proc.stderr, proc.stderr
    proc0, report0 = hyg._run(repo)
    assert report0["legacy_reference"]["extra_excluded_product_files"] == 0, report0["legacy_reference"]
    assert "SBOM_EXTRA_EXCLUDE_GLOBS" not in proc0.stderr, proc0.stderr
