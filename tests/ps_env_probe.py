"""Sonde: welche PSModulePath-Eintraege kommen in einem PowerShell-Skript tatsaechlich an?

PowerShell baut PSModulePath beim Start selbst zusammen. Je nach Maschine (gemessen auf der Bau-VM mit Windows Server
2022, PS 5.1 und pwsh 7) verwirft es dabei einen vorn eingetragenen '.'- oder relativen Eintrag, bevor das Skript
laeuft; auf anderen Maschinen kommt er an (gemessen auf dem Entwicklungsrechner, Server 2025: '.', 'rel\\dir' und
'Microsoft.PowerShell.Utility' kommen in 5.1 und 7 an, mit und ohne -NonInteractive). Die Kit-Bereinigung
(PSMODULEPATH_ENTRIES_IGNORED) kann nur melden, was ankommt.

Regel der Tests: Die Sonde startet mit genau den Schaltern des geprueften Aufrufs (``switches``, dieselbe Konstante
baut per ``ps_file_command`` auch den echten Aufruf), gleicher Umgebung und gleichem Arbeitsverzeichnis. Misst sie
einen solchen Eintrag, wird die Zeile mit Anzahl verlangt; misst sie keinen, ist die Bereinigung auf dieser Maschine
nicht pruefbar: ``expect_psmodulepath_line`` prueft dann nur das Fehlen der Zeile und endet mit dem benannten Skip
SKIP_PSMODULEPATH_DROPPED_BY_POWERSHELL (kein stilles Gruen). Dass kein gepflanztes Modul geladen wird, pruefen die
Tests immer, und zwar vor diesem Aufruf.
"""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Sequence, Union

import pytest

_ABS_WINDOWS = re.compile(r"^[A-Za-z]:[\\/]|^[\\/]{2}[^\\/]")

_PROBE = "[Console]::Out.Write([Environment]::GetEnvironmentVariable('PSModulePath'))\n"

SKIP_DROPPED = "SKIP_PSMODULEPATH_DROPPED_BY_POWERSHELL"


def ps_file_command(exe: str, switches: Sequence[str], script: Union[str, Path], args: Sequence[str] = ()) -> list[str]:
    """[exe, *switches, script, *args]; ``switches`` endet mit '-File' (die Sonde nutzt dieselbe Funktion)."""
    assert switches and switches[-1] == "-File", switches
    return [exe, *switches, str(script), *[str(a) for a in args]]


def dropped_psmodulepath_entries(exe: str, env: dict[str, str], cwd: Path, probe_dir: Path,
                                 switches: Sequence[str]) -> list[str]:
    """Die nicht leeren, nicht absoluten PSModulePath-Eintraege, die ein mit ``ps_file_command(exe, switches, ...)``
    gestartetes Skript sieht (Regel der Kit-Bereinigung in SbomKitEnv.ps1 / verify_release_sbom.ps1 /
    Invoke-SbomSigning.ps1: leere Eintraege still, '.'/relative gemeldet).

    Die Sonde nutzt nur .NET (kein Cmdlet, also kein Modul-Autoload aus einem gepflanzten Ordner)."""
    probe_dir.mkdir(parents=True, exist_ok=True)
    probe = probe_dir / "psmodulepath_probe.ps1"
    probe.write_text(_PROBE, encoding="ascii")
    proc = subprocess.run(ps_file_command(exe, switches, probe),
                          env=env, cwd=str(cwd), capture_output=True, text=True, timeout=180,
                          stdin=subprocess.DEVNULL)
    assert proc.returncode == 0, (proc.returncode, proc.stdout, proc.stderr)
    raw = proc.stdout.rstrip("\r\n")
    dropped = []
    for entry in raw.split(os.pathsep) if raw else []:
        bare = entry.strip().strip('"')
        absolute = bool(_ABS_WINDOWS.match(bare)) if os.name == "nt" else bare.startswith("/")
        if bare and not absolute:
            dropped.append(entry)
    return dropped


def expect_psmodulepath_line(output: str, dropped: list[str]) -> None:
    """PSMODULEPATH_ENTRIES_IGNORED genau dann, wenn die Sonde einen solchen Eintrag gemessen hat (mit Anzahl).

    Hat sie keinen gemessen, prueft sie das Fehlen der Zeile und ueberspringt dann benannt: die Bereinigung wurde auf
    dieser Maschine nicht geprueft. Als letzte Pruefung eines Tests aufrufen (der Skip beendet ihn)."""
    if dropped:
        want = "PSMODULEPATH_ENTRIES_IGNORED: %d empty, '.' or relative PSModulePath" % len(dropped)
        assert want in output, ("probe measured %r at script start" % (dropped,), output[-3000:])
        return
    assert "PSMODULEPATH_ENTRIES_IGNORED" not in output, (
        "probe measured no relative PSModulePath entry at script start", output[-3000:])
    pytest.skip("%s: PowerShell dropped the '.'/relative PSModulePath entries before the script ran (probe with the "
                "same switches, environment and working directory); the kit's PSModulePath cleanup was NOT tested on "
                "this machine (no planted module was loaded: checked)" % SKIP_DROPPED)
