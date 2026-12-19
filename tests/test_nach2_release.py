"""Nachbesserung nach der Gegenpruefung (30.11.2026), Bereich release: G2-release-01 .. -09 und die vom
Gegenpruefer gemeldeten ueberlebenden Mutationen (M05, M10, M17, M23, M29).

- Xray-Sync (G2-01/02): Loeschen nur mit --prune; Marke nur am Anfang der Notes; Eigentuemer = Name@Hash oder
  woertliches --owner; eigen nur bei passendem Geltungsbereich (Watches).
- Strenger JSON-Leser in PowerShell (G2-03/04/08, M29): dieselben Entscheidungen wie der Python-Leser der .sh;
  Differenztest ueber einen Korpus in sh-Python, PS 5.1 und pwsh 7.
- cosign-Aufloesung (G2-05), Subjektname (G2-09), Geheimnisse in Serverantworten (G2-06), Links im
  Werkzeug-Cache (G2-07).
Alle Geheimnisse sind erkennbar kuenstlich ("geheim-TEST-..."); Netz nur 127.0.0.1.
"""
from __future__ import annotations

import base64
import hashlib
import importlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any

import pytest

base = importlib.import_module("test_reviewfix_release")
rel1 = importlib.import_module("test_offen_release")
netz = importlib.import_module("test_offen_netz")

runner = base.runner  # Fixture (sh / ps51 / ps7)
mocks = netz.mocks  # Fixture (Mock-Server)
_no_proxy = netz._no_proxy  # autouse: keine Proxys, keine SBOMKIT_*-Schalter aus der Umgebung

sync_xray_ignores = netz.sync_xray_ignores
upload_dependency_track = netz.upload_dependency_track
bootstrap_tools = netz.bootstrap_tools

KIT_ROOT = base.KIT_ROOT
SCRIPTS = base.SCRIPTS_DIR
VERIFY_SH = base.VERIFY_SH
VERIFY_PS1 = base.VERIFY_PS1
SIGN_SH = base.SIGN_SH
SIGN_PS1 = base.SIGN_PS1
ATT = ".cyclonedx.att.jsonl"
REAL_COSIGN = base.REAL_COSIGN
real_cosign = base.real_cosign
BS = chr(92)
_out = base._out


# ==============================================================================================
# Hilfen
# ==============================================================================================


def _cmd(runner_name: str, which: str, args: dict[str, object], switches: tuple[str, ...] = ()) -> list[str]:
    flags = rel1.VFLAGS if which == "verify" else rel1.SFLAGS
    sw_table = rel1.VSWITCH if which == "verify" else rel1.SSWITCH
    script = {"verify": (VERIFY_SH, VERIFY_PS1), "sign": (SIGN_SH, SIGN_PS1)}[which]
    exe = base._RUNNER_EXE[runner_name]()
    assert exe, runner_name
    if runner_name == "sh":
        cmd = [exe, str(script[0])]
    else:
        cmd = [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script[1])]
    idx = 0 if runner_name == "sh" else 1
    for key, value in args.items():
        if value is None:
            continue
        cmd.append(flags[key][idx])
        cmd.append(base._p(runner_name, value) if key in rel1.PATH_KEYS else str(value))
    for sw in switches:
        cmd.append(sw_table[sw][idx])
    return cmd


def _run(runner_name: str, which: str, env: dict[str, str], args: dict[str, object],
         switches: tuple[str, ...] = (), cwd: Path | None = None, timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run(_cmd(runner_name, which, args, switches), env=env, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout, cwd=str(cwd or KIT_ROOT))


def _fake(tmp_path: Path, runner_name: str, **extra: str):
    engine = rel1.FakeEngine(tmp_path, runner_name, **extra)
    rel = rel1._release(tmp_path, engine)
    return engine, rel


def _write_sbom_text(rel, engine, text: str) -> None:
    rel.sbom.write_bytes(text.encode("utf-8", "surrogatepass"))
    engine.sign(rel.key, rel.sbom, rel.sig)


def _mutate_sbom(rel, engine, mutate) -> dict:
    doc = json.loads(rel.sbom.read_text(encoding="utf-8"))
    mutate(doc)
    _write_sbom_text(rel, engine, json.dumps(doc, indent=2))
    return doc


def _statement(rel, predicate_text: str, blob: Path | None = None) -> bytes:
    blob = blob or rel.app
    return ('{"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://cyclonedx.org/bom",'
            '"subject":[{"name":"%s","digest":{"sha256":"%s"}}],"predicate":%s}'
            % (blob.name, hashlib.sha256(blob.read_bytes()).hexdigest(), predicate_text)).encode("utf-8")


def _write_envelope(engine, rel, statement: bytes, att: Path) -> None:
    att.write_text(json.dumps(engine.envelope_for(rel.key, statement), separators=(",", ":")), encoding="ascii")


def _fake_vargs(rel, **over: object) -> dict[str, object]:
    return base._verify_args(rel, **over)


# ==============================================================================================
# G2-release-03/04/08 und M29: strenger JSON-Leser, Differenztest sh-Python / PS 5.1 / pwsh 7
# ==============================================================================================

_PS_READER_RUNNER = r'''
param([string]$Ps1, [string]$Dir)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$isWindowsHost = ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)
$text = [System.IO.File]::ReadAllText($Ps1)
$a = $text.IndexOf('# Strict JSON reader (G2-release-03/04/08)')
$b = $text.IndexOf('# 2. Verify non-empty valid JSON')
if ($a -lt 0 -or $b -lt $a) { throw 'markers not found' }
. ([scriptblock]::Create($text.Substring($a, $b - $a)))
foreach ($f in (Get-ChildItem -LiteralPath $Dir -Filter '*.json' | Sort-Object Name)) {
    try {
        $v = Read-StrictJson -Bytes ([System.IO.File]::ReadAllBytes($f.FullName)) -What 'x'
        $facts = Get-JsonFacts -Value $v
        $enc = foreach ($x in $facts) { ConvertTo-AsciiText -Text $x -Max 100000 }
        $col = Find-JsonCaseCollision -Value $v
        $cs = if ($null -eq $col) { '-' } else { ConvertTo-AsciiText -Text ([string]::Join('|', [string[]]$col)) -Max 1000 }
        [Console]::Out.WriteLine($f.Name + "`tOK`t" + $cs + "`t" + [string]::Join(' | ', [string[]]@($enc)))
    } catch {
        [Console]::Out.WriteLine($f.Name + "`tERR`t" + (ConvertTo-AsciiText -Text ([string]$_.Exception.Message) -Max 200))
    }
}
'''


def _py_reader() -> dict[str, Any]:
    sh = VERIFY_SH.read_text(encoding="utf-8")
    ns: dict[str, Any] = {}
    a = sh.index("MAX_JSON_DEPTH = 512")
    b = sh.index("try:\n    doc = strict_json(raw_bytes")
    c = sh.index("def _u16(text")
    d = sh.index("def first_difference")
    exec("import json, re, os, fnmatch\n" + sh[a:b] + "\n" + sh[c:d], ns)  # noqa: S102 - eigener Quelltext
    return ns


def _asc(s: str) -> str:
    raw = s.encode("utf-16-le", "surrogatepass")
    out = []
    for i in range(0, len(raw), 2):
        u = raw[i] | (raw[i + 1] << 8)
        out.append(chr(u) if 0x20 <= u < 0x7F else "\\u%04x" % u)
    return "".join(out)


def _corpus() -> dict[str, bytes]:
    u = lambda h: BS + "u" + h  # noqa: E731
    c = {
        # Befunde des Gegenpruefers (p05) ...
        "01_typehint_first": '{"__type":"a","b":1}',
        "02_typehint_nested": '{"a":{"__type":"x"}}',
        "03_colon_key": '{"a:b":1}',
        "04_xmlns_key": '{"xmlns":1,"xmlns:a":2}',
        "05_type_item_keys": '{"type":"object","item":1,"root":2}',
        "06_empty_key": '{"":1}',
        "07_space_schema_key": '{" ":1,"1a":2,"$schema":3,"c d":4}',
        "08_nul_key": '{"a' + u("0000") + '":1}',
        "09_umlaut_key": '{"é":1,"größe":2}',
        "10_exp": '{"a":1e2,"b":1E+2,"c":100,"d":100.0,"e":10e1}',
        "11_negzero": '{"a":-0,"b":-0.0,"c":0e5}',
        "12_bigint": '{"a":123456789012345678901234567890}',
        "13_tiny": '{"a":5e-324,"b":1e-400}',
        "14_huge": '{"a":1.7976931348623157e309}',
        "14b_exp_10_digits": '{"a":1e1234567890}',
        "14c_exp_9_digits": '{"a":1e123456789}',
        "15_ls": '{"a":"' + u("2028") + u("0085") + '"}',
        "16_pair": '{"a":"' + u("d83d") + u("de00") + '","b":"\U0001f600"}',
        "17_crlf": '{"a":"x' + BS + "r" + BS + "ny" + BS + 'rz"}',
        "18_raw_tab_in_string": '{"a":"x\ty"}',
        "19_empties": '{"a":[],"b":{},"c":[[]],"d":"","e":null,"f":[null,{}]}',
        "20_nested_dup": '{"a":{"b":1,"b":2}}',
        "21_case_keys": '{"A":1,"a":2}',
        "21b_case_keys_nested": '{"x":[{"Name":1,"name":2}]}',
        "21c_case_nonascii": '{"Ä":1,"ä":2}',
        "22_escaped_keys": '{"a' + BS + '"b":1,"a/b":2,"a' + BS + BS + 'b":3,"a' + BS + '/c":4}',
        "23_ws": ' \r\n{ "a" : 1 }\r\n',
        "24_leading_zero": '{"a":01}',
        "25_plus": '{"a":+1}',
        "26_trailing_comma_arr": '{"a":[1,2,]}',
        "26b_trailing_comma_obj": '{"a":1,}',
        "27_single_quote": "{'a':1}",
        "28_unquoted": '{a:1}',
        "29_hex_escape_upper": '{"a":"' + u("00E9") + '"}',
        "30_raw_ctrl": '{"a":"x\x01y"}',
        "30b_raw_del": '{"a":"x\x7fy"}',
        "31_typehint_obj": '{"__type":{"x":1},"b":1}',
        "32_typehint_num": '{"__type":5,"b":1}',
        "33_two_roots": '{"a":1}{"b":2}',
        "34_root_then_empty": '{"a":1}{}',
        "35_string_root": '"x"',
        "35b_array_root": '[1,"a",null]',
        "35c_number_root": '-1.5e3',
        "36_true_case": '{"a":True}',
        "37_typehint_second": '{"a":1,"__type":"x"}',
        "38_FFFE": '{"a":"' + u("fffe") + '"}',
        "38b_FFFE_raw": '{"a":"￾￿"}',
        "39_lone_low": '{"a":"' + u("dc00") + '"}',
        "39b_lone_high_key": '{"' + u("d800") + '":1}',
        "40_key_dot_dash": '{"a.b-c_d":1,"-a":2,".a":3}',
        "41_key_xml": '{"xml":1,"XmlFoo":2}',
        "42_deep_ok": '{"a":' + "[" * 511 + "]" * 511 + '}',
        "42b_deep_too_much": '{"a":' + "[" * 512 + "]" * 512 + '}',
        "43_comment": '{"a":1/*c*/}',
        "44_nan": '{"a":NaN}',
        "44b_infinity": '{"a":-Infinity}',
        "45_dup_case_typehint": '{"__type":"a","__Type":"b"}',
        # ... und weitere Grenzfaelle
        "46_bad_escape": '{"a":"' + BS + 'x"}',
        "46b_short_u": '{"a":"' + BS + 'u12"}',
        "47_unterminated": '{"a":"abc',
        "48_empty": '',
        "48b_only_ws": ' \n\t ',
        "49_nbsp_ws": ' {"a":1}',
        "49b_vt_ws": '\x0b{"a":1}',
        "50_dup_root": '{"a":1,"a":1}',
        "51_minus_only": '{"a":-}',
        "52_dot_number": '{"a":.5}',
        "53_exp_no_digits": '{"a":1e}',
        "54_frac_no_digits": '{"a":1.}',
        "55_true_suffix": '{"a":truex}',
        "56_colon_missing": '{"a" 1}',
        "57_comma_missing": '{"a":1 "b":2}',
        "58_array_comma_lead": '[,1]',
        "59_nested_ok": '{"a":[{"b":[1,{"c":null}]}],"d":false}',
        "60_big_string": '{"a":"' + "x" * 70000 + '"}',
    }
    out = {k: v.encode("utf-8", "surrogatepass") for k, v in c.items()}
    out["61_bom"] = b"\xef\xbb\xbf{}"
    out["62_invalid_utf8"] = b'{"a":"\xff"}'
    out["63_overlong"] = b'{"a":"\xc0\xaf"}'
    out["64_cesu_surrogate"] = b'{"a":"\xed\xa0\x80"}'
    out["65_truncated_utf8"] = b'{"a":"\xe2\x82"}'
    return out


def _why(message: str) -> str:
    """Grund einer Abweisung (gleiche Woerter in beiden Lesern)."""
    for word in ("duplicate JSON key", "BOM", "UTF-8", "nests deeper", "out of range"):
        if word in message:
            return word
    if "not one complete JSON document" in message or "non-standard JSON number" in message:
        return "grammar"  # NaN/Infinity: Python nennt die Konstante, PowerShell kennt das Token nicht
    return "other: " + message


def test_reader_differential_sh_ps51_ps7_decide_the_same(tmp_path: Path) -> None:
    """Jede Eingabe: gleiche Entscheidung (gueltig/ungueltig) und gleiche Fakten in sh-Python, PS 5.1, pwsh 7."""
    ns = _py_reader()
    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir()
    cases = _corpus()
    for k, v in cases.items():
        (corpus_dir / f"{k}.json").write_bytes(v)
    py: dict[str, tuple[str, str]] = {}
    for k in cases:
        try:
            v = ns["strict_json"]((corpus_dir / f"{k}.json").read_bytes(), "x")
            col = ns["first_case_collision"](v)
            py[k] = ("OK", ("-" if col is None else _asc("|".join(col))) + "\t"
                     + " | ".join(_asc(f) for f in ns["json_facts"](v, "x")))
        except ns["AttestationError"] as exc:
            py[k] = ("ERR", str(exc))
    # Kanarienvogel: der Korpus prueft beide Richtungen
    assert py["01_typehint_first"][0] == "OK" and "__type" in py["01_typehint_first"][1]
    assert py["26b_trailing_comma_obj"][0] == "ERR" and py["33_two_roots"][0] == "ERR"
    assert py["34_root_then_empty"][0] == "ERR" and py["38_FFFE"][0] == "OK" and py["06_empty_key"][0] == "OK"
    script = tmp_path / "reader_runner.ps1"
    script.write_text(_PS_READER_RUNNER, encoding="ascii")
    diffs: list[str] = []
    for exe_name in ("ps51", "ps7"):
        exe = base._RUNNER_EXE[exe_name]()
        if not exe and os.name != "nt":
            pytest.skip("SKIP_RUNNER_MISSING: %s not found on this host, the PowerShell reader was NOT "
                        "compared" % exe_name)
        assert exe, exe_name
        proc = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script),
                               "-Ps1", str(VERIFY_PS1), "-Dir", str(corpus_dir)],
                              capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
        assert proc.returncode == 0, proc.stderr[-2000:]
        got = {}
        for line in proc.stdout.splitlines():
            parts = line.split("\t", 2)
            if len(parts) == 3:
                got[parts[0][:-5]] = (parts[1], parts[2])
        assert len(got) == len(cases), f"{exe_name}: {len(got)} of {len(cases)} inputs answered"
        for k in cases:
            pv, sv = py[k], got[k]
            if pv[0] != sv[0] or (pv[0] == "OK" and pv[1] != sv[1]) or (pv[0] == "ERR" and _why(pv[1]) != _why(sv[1])):
                diffs.append(f"{k} [{exe_name}] py={pv[0]} {pv[1][:160]} | ps={sv[0]} {sv[1][:160]}")
    oks = sum(1 for v in py.values() if v[0] == "OK")
    assert not diffs, f"{len(diffs)} difference(s) on {len(cases)} inputs x 2 PowerShell versions:\n" + "\n".join(diffs)
    assert 20 <= oks <= len(cases) - 20, f"corpus lost its balance: {oks} valid of {len(cases)}"


def test_g2_03_typehint_key_in_predicate_is_a_finding_everywhere(tmp_path: Path, runner: str) -> None:
    """LAB p04 T1/T2: Praedikat = SBOM plus ein '__type'-Schluessel an erster Stelle; frueher PS rc 0."""
    engine, rel = _fake(tmp_path, runner)
    att = rel.release / ("app.bin" + ATT)
    for label, mutate in (("component", lambda d: d["components"].__setitem__(0, {"__type": "evil:#ns", **d["components"][0]})),
                          ("root", None)):
        doc = json.loads(rel.sbom.read_text(encoding="utf-8"))
        if mutate:
            mutate(doc)
        else:
            doc = {"__type": "anything goes here", **doc}
        _write_envelope(engine, rel, _statement(rel, json.dumps(doc, separators=(",", ":"))), att)
        proc = _run(runner, "verify", engine.env, _fake_vargs(rel))
        assert proc.returncode == 1, label + "\n" + _out(proc)
        assert "predicate differs from the release SBOM" in proc.stdout + proc.stderr, label + "\n" + _out(proc)
        assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, label


def test_g2_03_trailing_comma_and_second_root_in_statement_are_findings(tmp_path: Path, runner: str) -> None:
    """LAB p05: der .NET-Leser nahm nachgestellte Kommas und eine zweite Wurzel an."""
    engine, rel = _fake(tmp_path, runner, FAKE_COSIGN_ATT_VERIFY="lax")
    att = rel.release / ("app.bin" + ATT)
    good = _statement(rel, rel.sbom.read_text(encoding="utf-8"))
    for label, st in (("trailing-comma", good[:-1] + b",}"), ("second-root", good + b"{}")):
        _write_envelope(engine, rel, st, att)
        proc = _run(runner, "verify", engine.env, _fake_vargs(rel))
        assert proc.returncode == 1 and "ATTESTATION_INVALID" in proc.stdout + proc.stderr, label + "\n" + _out(proc)
        assert "not one complete JSON document" in proc.stdout + proc.stderr, label + "\n" + _out(proc)


@pytest.mark.parametrize("case", ["duplicate-predicate", "bom"])
def test_m10_statement_is_read_strictly(tmp_path: Path, runner: str, case: str) -> None:
    """M10: json.loads statt strengem Leser fuer die signierte Aussage nahm doppelte Schluessel (letzter gewinnt)
    und ein BOM an. Die Attrappe prueft (wie cosign) nur Signatur, Typ und Digest."""
    engine, rel = _fake(tmp_path, runner)
    att = rel.release / ("app.bin" + ATT)
    sbom_text = rel.sbom.read_text(encoding="utf-8")
    good = _statement(rel, sbom_text)
    if case == "duplicate-predicate":
        other = json.loads(sbom_text)
        other["components"][0]["version"] = "4.5.5"
        st = good[:1] + b'"predicate":' + json.dumps(other).encode() + b"," + good[1:]
    else:
        st = b"\xef\xbb\xbf" + good
    _write_envelope(engine, rel, st, att)
    proc = _run(runner, "verify", engine.env, _fake_vargs(rel))
    assert proc.returncode == 1, _out(proc)
    assert "ATTESTATION_INVALID" in proc.stdout + proc.stderr, _out(proc)
    needle = "duplicate JSON key" if case == "duplicate-predicate" else "BOM"
    assert needle in proc.stdout + proc.stderr, _out(proc)


_ODD_SBOM_TEXT_CASES = {
    # G2-release-08 S09/S07 und M29: Sonderformen, die eine echte Attestierung tragen und ueberall gruen sind
    "fffe": lambda s: s.replace('"bomFormat": "CycloneDX",', '"bomFormat": "CycloneDX", "x_desc": "a' + BS + 'ufffeb",', 1),
    "odd-keys": lambda s: s.replace('"bomFormat": "CycloneDX",',
                                    '"bomFormat": "CycloneDX", "a:b": 1, "": 2, "c d": 3, "item": 4, "$schema": "x", '
                                    '"xmlns": 5, "__type": "t", "a' + BS + '"q": 6, "gr' + BS + 'u00f6' + BS + 'u00dfe": 7,', 1),
    "numbers": lambda s: s.replace('"version": 1,', '"version": 1, "x_big": 12345678901234567891, "x_f": 1.50, "x_e": 1E2,', 1),
    "lone-surrogate": lambda s: s.replace('"bomFormat": "CycloneDX",', '"bomFormat": "CycloneDX", "x_s": "a' + BS + 'ud800b",', 1),
}


@pytest.mark.parametrize("case", sorted(_ODD_SBOM_TEXT_CASES))
def test_g2_08_odd_but_valid_sbom_with_attestation_passes_everywhere(tmp_path: Path, runner: str, case: str) -> None:
    engine, rel = _fake(tmp_path, runner)
    text = rel.sbom.read_text(encoding="utf-8")
    new = _ODD_SBOM_TEXT_CASES[case](text)
    assert new != text
    _write_sbom_text(rel, engine, new)
    att = rel.release / ("app.bin" + ATT)
    _write_envelope(engine, rel, _statement(rel, new), att)
    proc = _run(runner, "verify", engine.env, _fake_vargs(rel))
    assert proc.returncode == 0, _out(proc)
    assert "ATTESTATION_VERIFIED: " in proc.stdout and "RELEASE_SBOM_VERIFIED" in proc.stdout, _out(proc)
    if case == "odd-keys":
        # M29-Ersatz: jeder Schluessel wird als genau dieser Schluessel gelesen ('a"q' ist nicht 'a"Q')
        changed = new.replace('"a' + BS + '"q": 6', '"a' + BS + '"Q": 6')
        assert changed != new
        _write_envelope(engine, rel, _statement(rel, changed), att)
        proc = _run(runner, "verify", engine.env, _fake_vargs(rel))
        assert proc.returncode == 1 and "predicate differs" in proc.stdout + proc.stderr, _out(proc)


_CASE_CASES = {
    "Vulnerabilities": lambda d: d.update({"vulnerabilities": [], "Vulnerabilities": [{"id": "CVE-2026-0001"}]}),
    "Name-and-name": lambda d: d["components"][0].update({"Name": d["components"][0]["name"], "name": "googletest"}),
    "Hashes": lambda d: d["metadata"]["component"].__setitem__("Hashes", list(d["metadata"]["component"]["hashes"])),
}


@pytest.mark.parametrize("case", sorted(_CASE_CASES))
def test_g2_04_keys_that_differ_only_in_case_are_a_finding_everywhere(tmp_path: Path, runner: str, case: str) -> None:
    """LAB p06: frueher sh rc 0 / PS rc 1 ('Vulnerabilities'), sh rc 1 / PS rc 0 ('Hashes'), PS-Abbruch ('Name')."""
    engine, rel = _fake(tmp_path, runner)
    _mutate_sbom(rel, engine, _CASE_CASES[case])
    proc = _run(runner, "verify", engine.env, _fake_vargs(rel, artifact=None, dist_dir=rel.dist))
    assert proc.returncode == 1, _out(proc)
    assert "differ only in upper/lower case" in proc.stdout + proc.stderr, _out(proc)


def test_g2_04_keys_are_read_case_sensitively(tmp_path: Path, runner: str) -> None:
    """LAB p06 C1/C3 ohne Partner-Schluessel: 'Vulnerabilities' ist kein eingebetteter Fund (ueberall rc 0, frueher
    PS rc 1); der Wurzel-Hash nur unter 'Hashes' fehlt (ueberall rc 1, frueher PS rc 0)."""
    engine, rel = _fake(tmp_path, runner)
    _mutate_sbom(rel, engine, lambda d: d.__setitem__("Vulnerabilities", [{"id": "x"}]))
    proc = _run(runner, "verify", engine.env, _fake_vargs(rel))
    assert proc.returncode == 0, _out(proc)
    _mutate_sbom(rel, engine, lambda d: d["metadata"]["component"].__setitem__(
        "Hashes", d["metadata"]["component"].pop("hashes")))
    proc = _run(runner, "verify", engine.env, _fake_vargs(rel, artifact=None, dist_dir=rel.dist))
    assert proc.returncode == 1 and "missing" in (proc.stdout + proc.stderr).lower(), _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout


_PARITY_CASES = {
    # Geschwister von G2-04 (Gegenpruefer nicht gemeldet): Entscheidungen, in denen PowerShell vom Python-Leser abwich
    "tools-empty-list": (lambda d: d["metadata"].__setitem__("tools", []), 1, "metadata.tools"),
    "bomformat-lowercase": (lambda d: d.__setitem__("bomFormat", "cyclonedx"), 1, "bomFormat"),
    "type-FILE-uppercase": (lambda d: d["metadata"]["component"].__setitem__("type", "FILE"), 0, None),
    "name-number": (lambda d: d["components"][0].__setitem__("version", 5), 1, "must be a JSON string"),
    "properties-object": (lambda d: d["components"][0].__setitem__("properties", {"name": "bsi:component:filename",
                                                                                   "value": "conf/cosign.key"}), 1,
                          "must be an array"),
    "prop-name-uppercase": (lambda d: d["components"][0]["properties"].append(
        {"name": "BSI:component:filename", "value": "conf/cosign.key"}), 0, None),
    "glob-star-spans-folders": (lambda d: d["components"][0]["properties"].append(
        {"name": "bsi:component:filename", "value": "legacy/v1_archived/sub/deeper/x.dll"}), 1, "Leaked excluded"),
    "manifest-glob-star": (lambda d: d["components"][0]["properties"].append(
        # case folding of manifest globs is Windows-only (matches_glob/_fnmatch, Test-PyFnmatch: $isWindowsHost)
        {"name": "bsi:component:filename", "value": "Internal/Tools/sub/x.dll" if os.name == "nt"
         else "internal/tools/sub/x.dll"}), 1, "Leaked excluded test/legacy path"),
    "kelvin-key": (lambda d: d["components"][0]["properties"].append(
        {"name": "bsi:component:filename", "value": "conf/cosign.Key"}), 1, "Leaked key material"),
    "long-s-key": (lambda d: d["components"][0]["properties"].append(
        {"name": "bsi:component:filename", "value": "conf/coſign.key"}), 1, "Leaked key material"),
    "manifest-name-padded": (lambda d: d["components"].append({"type": "library", "name": "MockLib",
                                                               "version": "1"}), 1, "Leaked excluded test/legacy component"),
    "spec-version-2": (lambda d: d.__setitem__("specVersion", "2.0"), 0, None),
    "vulnerabilities-zero": (lambda d: d.__setitem__("vulnerabilities", 0), 0, None),
    "vulnerabilities-null-list": (lambda d: d.__setitem__("vulnerabilities", [None, None]), 1, "vulnerabilities"),
}


@pytest.mark.parametrize("case", sorted(_PARITY_CASES))
def test_sbom_rules_decide_the_same_in_sh_and_ps(tmp_path: Path, runner: str, case: str) -> None:
    mutate, rc, needle = _PARITY_CASES[case]
    engine, rel = _fake(tmp_path, runner)
    _mutate_sbom(rel, engine, mutate)
    manifest = tmp_path / "manifest.json"
    manifest.write_bytes(b"\xef\xbb\xbf" + json.dumps({
        "exclude_paths": [{"glob": "internal/tools/*.dll"}],
        "excluded_dependencies": [{"name": "  mocklib  ", "aliases": []}]}).encode("utf-8"))
    proc = _run(runner, "verify", engine.env, _fake_vargs(rel, manifest=manifest))
    assert proc.returncode == rc, _out(proc)
    if needle:
        assert needle in proc.stdout + proc.stderr, _out(proc)


def test_m05_invalid_attestation_outside_dist_is_rc1_even_with_companion_switch(tmp_path: Path, runner: str) -> None:
    """M05: 'if att_invalid and not allow_companions' blieb unentdeckt. Die Attestierung liegt neben der SBOM
    ausserhalb von dist (also kein dist-Fund), ist ungueltig (andere SBOM im Praedikat)."""
    engine, rel = _fake(tmp_path, runner)
    other = rel1._other_sbom(rel, tmp_path / "old")
    engine.attest(rel.key, other, rel.app, rel.release / ("app.bin" + ATT))
    proc = _run(runner, "verify", engine.env, _fake_vargs(rel, artifact=None, dist_dir=rel.dist),
                switches=("allow_companions",))
    assert proc.returncode == 1, _out(proc)
    assert "ATTESTATION_INVALID: " in proc.stdout + proc.stderr, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)


def test_g2_08_large_sbom_with_attestation_runs_in_bounded_time(tmp_path: Path, runner: str) -> None:
    """LAB p09 (verkleinert): 2000 Komponenten mit Attestierung, rc 0 ueberall; Laufzeit wird gemeldet."""
    engine, rel = _fake(tmp_path, runner)

    def grow(d: dict) -> None:
        for i in range(2000):
            d["components"].append({
                "type": "library", "bom-ref": f"pkg:npm/lib{i}@1.{i}.0", "name": f"lib{i}", "version": f"1.{i}.0",
                "purl": f"pkg:npm/lib{i}@1.{i}.0", "licenses": [{"license": {"id": "MIT"}}],
                "hashes": [{"alg": "SHA-512", "content": hashlib.sha512(str(i).encode()).hexdigest()}],
                "properties": [{"name": "sbomkit:source", "value": "lock"}, {"name": "x:idx", "value": str(i)}]})

    _mutate_sbom(rel, engine, grow)
    engine.attest(rel.key, rel.sbom, rel.app, rel.release / ("app.bin" + ATT))
    t0 = time.monotonic()
    proc = _run(runner, "verify", engine.env, _fake_vargs(rel))
    elapsed = time.monotonic() - t0
    print(f"[{runner}] 2001 components + attestation: {elapsed:.1f}s")
    assert proc.returncode == 0, _out(proc)
    assert "ATTESTATION_VERIFIED" in proc.stdout, _out(proc)
    assert elapsed < 300, f"{runner}: {elapsed:.1f}s"


# ----------------------------------------------------------------------------------------------
# Quellbindung: Tabellen der .ps1 = Python
# ----------------------------------------------------------------------------------------------


def _py_lower_runs() -> str:
    """Erzeugt $script:PyLowerRuns (Python str.lower() als Laeufe); bei neuer Python-Fassung neu einsetzen."""
    runs: list[list[int]] = []
    for c in range(0x110000):
        if 0xD800 <= c <= 0xDFFF:
            continue
        low = chr(c).lower()
        if low == chr(c) or len(low) != 1:
            continue
        d = ord(low) - c
        if runs:
            r = runs[-1]
            if r[2] == d and r[0] == r[1] and c - r[1] in (1, 2):
                r[3] = c - r[1]
                r[1] = c
                continue
            if r[2] == d and c - r[1] == r[3]:
                r[1] = c
                continue
        runs.append([c, c, d, 1])
    return ";".join(f"{a:x}:{b:x}:{d}:{st}" for a, b, d, st in runs)


def _ps1_unicode_version(ps: str) -> tuple[int, ...]:
    import re
    m = re.search(r"\$script:PyLowerUnicode = '(\d+)\.(\d+)\.(\d+)'", ps)
    assert m, "$script:PyLowerUnicode (Unicode version of the tables) missing in verify_release_sbom.ps1"
    return tuple(int(x) for x in m.groups())


def _running_unicode_version() -> tuple[int, ...]:
    import unicodedata
    return tuple(int(x) for x in unicodedata.unidata_version.split("."))


def _known_code_points() -> list[int]:
    """Code points the running Python assigns (unicodedata category != 'Cn'), surrogates excluded.

    Python 3.9/3.10 know Unicode 13.0.0, the tables were generated with 16.0.0: a code point assigned later has no
    lower case in the older Python (U+1C89 -> U+1C8A, U+A7CB -> U+0264, U+A7DC -> U+019B only with 16.0.0), so the
    comparison covers exactly the code points both know (finding F11, Python 3.9/3.10 on the build VM)."""
    import unicodedata
    return [c for c in range(0x110000) if not 0xD800 <= c <= 0xDFFF and unicodedata.category(chr(c)) != "Cn"]


def test_ps1_tables_match_python() -> None:
    import re
    ps = VERIFY_PS1.read_text(encoding="ascii")
    runs = re.search(r"\$script:PyLowerRuns = '([^']*)'", ps).group(1)
    same_unicode = _ps1_unicode_version(ps) == _running_unicode_version()
    if same_unicode:
        # the generating Unicode version: the table is exactly what this Python produces (also binds the marker)
        assert runs == _py_lower_runs(), "regenerate $script:PyLowerRuns with _py_lower_runs()"
    decoded: dict[int, int] = {}
    for run in runs.split(";"):
        a, b, d, st = run.split(":")
        for cp in range(int(a, 16), int(b, 16) + 1, int(st)):
            decoded[cp] = cp + int(d)
    checked = range(0x110000) if same_unicode else _known_code_points()
    n = 0
    for c in checked:
        if 0xD800 <= c <= 0xDFFF or c == 0x130:
            continue
        low = chr(c).lower()
        want = ord(low) if len(low) == 1 and low != chr(c) else None
        assert decoded.get(c) == want, hex(c)
        n += 1
    assert n > 280000, n  # no empty comparison: Unicode 16.0.0 assigns 292,531 code points (private use included)
    ws = re.search(r"\$script:PyWs = \[char\[\]\]@\(([^)]*)\)", ps).group(1)
    ps_ws = {int(x.strip(), 16) for x in ws.split(",")}
    known = set(checked)
    assert {c for c in ps_ws if c in known} == {c for c in known if chr(c).isspace()}
    sh = VERIFY_SH.read_text(encoding="utf-8")
    assert "def fold_name" in sh and "ConvertTo-PyLower" in ps and "_KEY_FOLD" in sh and "Test-KeyMaterialPath" in ps
    for marker in ("MAX_JSON_DEPTH = 512", "MAX_EXPONENT_DIGITS = 9"):
        assert marker in sh
    assert "$script:JsonMaxDepth = 512" in ps and "$script:JsonMaxExponentDigits = 9" in ps
    assert "| ConvertFrom-Json" not in ps and "JsonReaderWriterFactory]::" not in ps and "Add-Type -" not in ps
    assert ps.isascii() and b"\r\n" not in VERIFY_SH.read_bytes()


def test_ps1_tables_are_not_older_than_the_running_python() -> None:
    """Die .ps1-Tabellen duerfen neuer sein als der laufende Python (dann vergleicht test_ps1_tables_match_python nur
    die gemeinsam bekannten Codepunkte), nie aelter: ein neuerer Python kennt Kleinbuchstaben, die der .ps1 fehlten."""
    ps = VERIFY_PS1.read_text(encoding="ascii")
    table, running = _ps1_unicode_version(ps), _running_unicode_version()
    assert table >= running, ("verify_release_sbom.ps1 tables are Unicode %s, this Python knows %s: regenerate "
                              "$script:PyLowerRuns/$script:PyWs with _py_lower_runs() and update $script:PyLowerUnicode"
                              % (".".join(map(str, table)), ".".join(map(str, running))))


def test_ps_lower_matches_python_lower_in_both_powershells(tmp_path: Path) -> None:
    """ConvertTo-PyLower (PS 5.1 und pwsh 7) = fold_name (Python) fuer alle BMP-Zeichen und einige ausserhalb
    (bei aelterem Unicode des laufenden Python nur die Codepunkte, die er kennt, siehe _known_code_points)."""
    known = set(_known_code_points())
    if _ps1_unicode_version(VERIFY_PS1.read_text(encoding="ascii")) == _running_unicode_version():
        known = set(range(0x110000))
    sample = "".join(chr(c) for c in range(0x80, 0x10000) if not 0xD800 <= c <= 0xDFFF and c in known)
    sample += "\U00010400\U0001E900ΣxΣ İ"
    src = tmp_path / "sample.txt"
    src.write_text(sample, encoding="utf-8")
    script = tmp_path / "lower.ps1"
    script.write_text(r'''
param([string]$Ps1, [string]$In, [string]$Out)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$isWindowsHost = $true
$text = [System.IO.File]::ReadAllText($Ps1)
$a = $text.IndexOf('# Strict JSON reader (G2-release-03/04/08)')
$b = $text.IndexOf('# 2. Verify non-empty valid JSON')
. ([scriptblock]::Create($text.Substring($a, $b - $a)))
$s = [System.IO.File]::ReadAllText($In, (New-Object System.Text.UTF8Encoding($false)))
[System.IO.File]::WriteAllText($Out, (ConvertTo-PyLower -Text $s), (New-Object System.Text.UTF8Encoding($false)))
''', encoding="ascii")
    want = sample.lower().replace("ς", "σ")
    for exe_name in ("ps51", "ps7"):
        if not base._RUNNER_EXE[exe_name]() and os.name != "nt":
            pytest.skip("SKIP_RUNNER_MISSING: %s not found on this host, ConvertTo-PyLower was NOT "
                        "compared" % exe_name)
        out = tmp_path / f"{exe_name}.txt"
        proc = subprocess.run([base._RUNNER_EXE[exe_name](), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                               "-File", str(script), "-Ps1", str(VERIFY_PS1), "-In", str(src), "-Out", str(out)],
                              capture_output=True, text=True, timeout=600)
        assert proc.returncode == 0, proc.stderr
        got = out.read_text(encoding="utf-8")
        assert got == want, exe_name + ": " + next(f"{hex(ord(a))}->{hex(ord(b))}" for a, b in zip(got, want) if a != b)


# ==============================================================================================
# G2-release-05: eine Aufloesungsregel fuer cosign (nie aus dem Arbeitsverzeichnis, keine .ps1)
# ==============================================================================================


def test_g2_05_resolver_is_the_same_rule_in_all_four_scripts() -> None:
    for path in (VERIFY_SH, SIGN_SH):
        text = path.read_text(encoding="utf-8")
        assert "resolve_program() {" in text and 'resolve_program "$COSIGN_BIN"' in text, path.name
        assert "type -P" not in text and "export NoDefaultCurrentDirectoryInExePath=1" in text, path.name
        assert b"\r\n" not in path.read_bytes()
    for path in (VERIFY_PS1, SIGN_PS1):
        text = path.read_text(encoding="ascii")
        assert "function Resolve-CosignPath {" in text and "Resolve-CosignPath -Name $CosignExe" in text, path.name
        assert "Get-Command -" not in text and "$env:NoDefaultCurrentDirectoryInExePath = '1'" in text, path.name
    # dieselbe Funktion in beiden .sh und beiden .ps1
    def body(text: str, start: str, end: str) -> str:
        a = text.index(start)
        return text[a:text.index(end, a)]
    assert body(VERIFY_SH.read_text(encoding="utf-8"), "resolve_program() {", "\n}\n") == \
        body(SIGN_SH.read_text(encoding="utf-8"), "resolve_program() {", "\n}\n")
    assert body(VERIFY_PS1.read_text(encoding="ascii"), "function Resolve-CosignPath {", "\n}\n") == \
        body(SIGN_PS1.read_text(encoding="ascii"), "function Resolve-CosignPath {", "\n}\n")


def test_g2_05_cosign_in_the_working_directory_is_never_taken(tmp_path: Path, runner: str) -> None:
    """PATH enthaelt '.' und das Arbeitsverzeichnis eine cosign-Attrappe: frueher in Bash (und PS) gefunden."""
    engine, rel = _fake(tmp_path, runner)
    cwd = tmp_path / "workdir"
    cwd.mkdir()
    shim_dir = Path(engine.env["PATH"].split(os.pathsep)[0])
    for f in shim_dir.iterdir():
        shutil.copy2(f, cwd / f.name)
    env = dict(engine.env)
    env["PATH"] = "." + os.pathsep + os.pathsep.join(env["PATH"].split(os.pathsep)[1:])
    proc = _run(runner, "verify", env, _fake_vargs(rel), cwd=cwd)
    assert proc.returncode == 2, _out(proc)
    assert "cosign binary not found" in proc.stderr and "never the working directory" in proc.stderr, _out(proc)
    assert engine.calls() == [], "a cosign from the working directory was run"


@real_cosign
def test_g2_05_cosign_ps1_next_to_cosign_exe_is_not_taken(tmp_path: Path, runner: str) -> None:
    """LAB p08 P1: cosign.ps1 im Ordner von cosign.exe; Pin der echten exe -> ueberall rc 0 (frueher PS rc 2)."""
    if os.name != "nt":
        pytest.skip("SKIP_NOT_WINDOWS: cosign.exe/cosign.ps1 and PATHEXT exist on Windows only")
    rel, env = base._real_release(tmp_path)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    shutil.copyfile(REAL_COSIGN, bindir / "cosign.exe")
    (bindir / "cosign.ps1").write_text("Write-Error 'wrong cosign'\nexit 3\n", encoding="ascii")
    env["PATH"] = str(bindir) + os.pathsep + env["PATH"]
    pin = hashlib.sha256(Path(REAL_COSIGN).read_bytes()).hexdigest()
    proc = _run(runner, "verify", env, base._verify_args(rel, cosign="cosign", cosign_sha256=pin))
    assert proc.returncode == 0, _out(proc)
    assert "COSIGN_BINARY_PINNED: " in proc.stdout and "cosign.exe" in proc.stdout.lower(), _out(proc)


@real_cosign
def test_g2_05_earlier_cosign_cmd_is_taken_by_every_shell(tmp_path: Path, runner: str) -> None:
    """LAB p08 P2: cosign.cmd in einem frueheren PATH-Eintrag: frueher Bash -> exe (rc 0), PS -> cmd (rc 2).
    Jetzt nehmen alle die cmd (PATH-Reihenfolge, PATHEXT) und der Pin der exe passt nicht: ueberall rc 2."""
    if os.name != "nt":
        pytest.skip("SKIP_NOT_WINDOWS: cosign.cmd/cosign.exe and PATHEXT exist on Windows only")
    rel, env = base._real_release(tmp_path)
    early = tmp_path / "early"
    late = tmp_path / "late"
    early.mkdir()
    late.mkdir()
    shutil.copyfile(REAL_COSIGN, late / "cosign.exe")
    (early / "cosign.cmd").write_text(f'@"{late / "cosign.exe"}" %*\r\n', encoding="ascii")
    env["PATH"] = str(early) + os.pathsep + str(late) + os.pathsep + env["PATH"]
    pin = hashlib.sha256(Path(REAL_COSIGN).read_bytes()).hexdigest()
    proc = _run(runner, "verify", env, base._verify_args(rel, cosign="cosign", cosign_sha256=pin))
    assert proc.returncode == 2, _out(proc)
    assert "COSIGN_BINARY_SHA256_MISMATCH" in proc.stderr and "cosign.cmd" in proc.stderr.lower(), _out(proc)


# ==============================================================================================
# G2-release-09: Subjektname = Dateiname, nicht der Pfad des Build-Agenten; M17
# ==============================================================================================


def test_g2_09_signing_passes_only_the_file_name_as_subject(tmp_path: Path, runner: str) -> None:
    engine = rel1.FakeEngine(tmp_path, runner, COSIGN_PASSWORD="pw")
    key, _ = engine.keypair(tmp_path / "keys")
    deep = tmp_path / "agent" / "work" / "1" / "s" / "dist"
    deep.mkdir(parents=True)
    art = deep / "app.bin"
    art.write_bytes(b"payload\n")
    out = tmp_path / "out"
    out.mkdir()
    sbom = out / "product.cdx.json"
    base._write_sbom(sbom, root_hashes=[base._sha512(art)], components=[{"type": "library", "name": "x", "version": "1"}])
    proc = _run(runner, "sign", engine.env, {"sbom": sbom, "key": key, "out_dir": out, "artifact": art})
    assert proc.returncode == 0, _out(proc)
    calls = [c for c in engine.calls() if c[:1] == ["attest-blob"]]
    assert len(calls) == 1 and calls[0][-1] == "app.bin", calls
    env_doc = json.loads((out / ("app.bin" + ATT)).read_text(encoding="ascii"))
    st = json.loads(base64.b64decode(env_doc["payload"]))
    assert st["subject"][0]["name"] == "app.bin", st["subject"]
    for flag in ("--key", "--predicate", "--output-signature"):
        assert Path(base._opt(calls[0], flag) or "").is_absolute() or base._opt(calls[0], flag).startswith("/"), calls[0]


@real_cosign
def test_g2_09_real_cosign_subject_name_is_the_file_name_and_verifies(tmp_path: Path, runner: str) -> None:
    env = base._real_env(tmp_path)
    key, pub = base._real_keypair(tmp_path / "realkeys", env)
    deep = tmp_path / "agent" / "work" / "dist"
    deep.mkdir(parents=True)
    art = deep / "app.bin"
    art.write_bytes(b"real payload\n")
    out = tmp_path / "out"
    out.mkdir()
    sbom = out / "product.cdx.json"
    base._write_sbom(sbom, root_hashes=[base._sha512(art)], components=[{"type": "library", "name": "x", "version": "1"}])
    shim = base._install_shim(tmp_path, base.VERSION_SHIM_PY, "version_shim")
    senv = base._env_with_shim(tmp_path, runner, shim, REAL_COSIGN_EXE=REAL_COSIGN, COSIGN_PASSWORD=env["COSIGN_PASSWORD"])
    proc = _run(runner, "sign", senv, {"sbom": sbom, "key": key, "out_dir": out, "artifact": art, "pubkey": pub})
    assert proc.returncode == 0, _out(proc)
    assert "VERIFIED_ATTESTATION:" in proc.stdout, _out(proc)
    env_doc = json.loads((out / ("app.bin" + ATT)).read_text(encoding="utf-8"))
    st = json.loads(base64.b64decode(env_doc["payload"]))
    assert st["subject"][0]["name"] == "app.bin", st["subject"]


_SILENT_ATTEST_PY = r'''
import base64, hashlib, json, os, pathlib, sys
args = sys.argv[1:]
def opt(name):
    for i, a in enumerate(args):
        if a == name and i + 1 < len(args):
            return args[i + 1]
    return None
if args[:1] == ["version"]:
    print(json.dumps({"gitVersion": "v2.5.3"})); sys.exit(0)
if args[:1] == ["sign-blob"]:
    pathlib.Path(opt("--output-signature")).write_text("c2ln", encoding="ascii"); sys.exit(0)
if args[:1] == ["attest-blob"]:
    sys.exit(0)  # "Erfolg", schreibt aber nichts
sys.exit(64)
'''


def test_m17_stale_attestation_never_passes_as_new_output(tmp_path: Path, runner: str) -> None:
    """M17: remove_stale_output fuer die Attestierung entfernt -> die alte Datei galt als neu (rc 0)."""
    shim = base._install_shim(tmp_path, _SILENT_ATTEST_PY, "silent_attest")
    env = base._env_with_shim(tmp_path, runner, shim, COSIGN_PASSWORD="pw")
    key, _ = base._fake_keypair(tmp_path / "keys")
    out = tmp_path / "out"
    out.mkdir()
    art = out / "app.bin"
    art.write_bytes(b"payload\n")
    sbom = out / "product.cdx.json"
    base._write_sbom(sbom, root_hashes=[base._sha512(art)], components=[{"type": "library", "name": "x", "version": "1"}])
    stale = out / ("app.bin" + ATT)
    stale.write_text('{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"keyid":"","sig":"x"}]}',
                     encoding="ascii")
    proc = _run(runner, "sign", env, {"sbom": sbom, "key": key, "out_dir": out, "artifact": art})
    assert proc.returncode == 1, _out(proc)
    assert "REMOVED_STALE_OUTPUT" in proc.stdout and "ATTESTED_ARTIFACT" not in proc.stdout, _out(proc)
    assert "did not produce a non-empty attestation file" in proc.stdout + proc.stderr, _out(proc)


# ==============================================================================================
# G2-release-01/02: Xray-Sync - Loeschen nur mit --prune, eindeutiger Eigentuemer, Marke nur am Anfang
# ==============================================================================================

_TOKEN = netz._XR_TOKEN


@pytest.fixture()
def xray(mocks, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("JF_ACCESS_TOKEN", _TOKEN)
    state = netz._Xray()
    srv = netz._Mock(state.route)
    mocks.append(srv)
    return state, srv


def _xmanifest(tmp_path: Path, product: str | None, cves: list[str]) -> Path:
    doc: dict[str, Any] = {"schema_version": "1.0", "waivers": {"security_vex": [
        {"cve": c, "purl_prefix": "pkg:npm/left-pad", "status": "not_affected", "justification": "code_not_reachable",
         "impact_statement": "not used", "ticket": "T-1", "approver": "sec", "created_at": "2026-11-01",
         "expires_at": "2028-12-31"} for c in cves], "licenses": [], "operational_risks": []}}
    if product is not None:
        doc["product"] = {"name": product}
    path = tmp_path / f"xm-{len(list(tmp_path.glob('xm-*')))}.json"
    path.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return path


def _xsync(manifest: Path, url: str, *extra: str, watch: str | None = "prod-watch") -> int:
    args = ["--manifest", str(manifest), "--xray-url", url, "--today", "2026-11-29", "--allow-insecure-http", *extra]
    if watch:
        args += ["--watch", watch]
    return sync_xray_ignores.main(args)


def test_g2_01_rule_that_quotes_the_marker_is_not_owned(tmp_path: Path, xray, capsys) -> None:
    """LAB p10 X1: Handregel zitiert die Marke im Freitext und wurde geloescht."""
    state, srv = xray
    owner = sync_xray_ignores.owner_from_name("DemoApp")
    foreign = state.seed(f"Manual exception by security team, mirrors {sync_xray_ignores.owner_marker(owner)} (SEC-9)",
                         {"cves": ["CVE-2026-9999"], "watches": ["prod-watch"]})
    rc = _xsync(_xmanifest(tmp_path, "DemoApp", ["CVE-2026-0001"]), srv.base, "--prune")
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    assert foreign in state.rules, "hand-made rule quoting the marker was deleted"
    assert "DELETE" not in {r["method"] for r in srv.requests}


@pytest.mark.parametrize("names", [("Größe", "Grüße"), ("My App", "My_App")], ids=["umlaut", "space"])
@pytest.mark.parametrize("same_watch", [False, True], ids=["other-watch", "same-watch"])
def test_g2_02_product_names_that_map_to_the_same_token_do_not_collide(tmp_path: Path, xray, capsys, names,
                                                                         same_watch: bool) -> None:
    """LAB p10 X2/X2b: 'Groesse'/'Gruesse' und 'My App'/'My_App' wurden zum selben Eigentuemer."""
    state, srv = xray
    assert sync_xray_ignores.owner_from_name(names[0]) != sync_xray_ignores.owner_from_name(names[1])
    assert _xsync(_xmanifest(tmp_path, names[0], ["CVE-2026-0101"]), srv.base, "--prune", watch="watch-a") == 0
    first = set(state.rules)
    capsys.readouterr()
    rc = _xsync(_xmanifest(tmp_path, names[1], ["CVE-2026-0202"]), srv.base, "--prune",
                watch="watch-a" if same_watch else "watch-b")
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    assert first <= set(state.rules), "rules of the other product were deleted"


def test_g2_02_same_owner_other_watch_is_not_owned(tmp_path: Path, xray, capsys) -> None:
    """Der Watch gehoert zur Eigentuemerschaft: gleicher Produktname, anderer Watch -> nicht anfassen, melden."""
    state, srv = xray
    assert _xsync(_xmanifest(tmp_path, "DemoApp", ["CVE-2026-0001"]), srv.base, watch="watch-a") == 0
    first = set(state.rules)
    capsys.readouterr()
    rc = _xsync(_xmanifest(tmp_path, "DemoApp", ["CVE-2026-0002"]), srv.base, "--prune", watch="watch-b")
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    assert first <= set(state.rules)
    assert "1 rule(s) with this owner's marker but another scope left untouched" in out, out


def test_g2_02_explicit_owner_is_literal_and_checked(tmp_path: Path, xray, capsys) -> None:
    state, srv = xray
    man = _xmanifest(tmp_path, None, ["CVE-2026-0001"])
    assert _xsync(man, srv.base, "--owner", " team-a") == 2
    assert "used literally" in capsys.readouterr().err
    assert srv.requests == []
    assert _xsync(man, srv.base, "--owner", "team-a") == 0
    assert all(r["notes"].startswith("[sbomkit:waiver-sync:2 owner=team-a] ") for r in state.rules.values())


def test_g2_02_old_marker_form_is_never_owned(tmp_path: Path, xray, capsys) -> None:
    state, srv = xray
    old = state.seed("[sbomkit:waiver-sync owner=team-a] [Ticket: T-1] [Approver: sec] status=not_affected",
                     {"cves": ["CVE-2026-0001"], "components": [{"name": "npm://left-pad"}], "watches": ["prod-watch"]})
    rc = _xsync(_xmanifest(tmp_path, None, []), srv.base, "--owner", "team-a", "--prune")
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    assert old in state.rules
    assert "0 owned by 'team-a', 1 unmarked kit-looking rule(s)" in out, out


def test_g2_01_stale_rules_are_only_reported_without_prune(tmp_path: Path, xray, capsys) -> None:
    state, srv = xray
    man = _xmanifest(tmp_path, "DemoApp", ["CVE-2026-0001", "CVE-2026-0002"])
    assert _xsync(man, srv.base) == 0
    before = set(state.rules)
    capsys.readouterr()
    rc = _xsync(_xmanifest(tmp_path, "DemoApp", ["CVE-2026-0001"]), srv.base)
    out, err = capsys.readouterr()
    assert rc == 1, out + err
    assert set(state.rules) == before and "DELETE" not in {r["method"] for r in srv.requests}
    assert "STALE_IGNORE_RULE id=" in out and "pass --prune" in out, out
    assert "1 stale owned rule(s) NOT deleted (no --prune)" in out, out
    capsys.readouterr()
    rc = _xsync(_xmanifest(tmp_path, "DemoApp", ["CVE-2026-0001"]), srv.base, "--prune")
    out, err = capsys.readouterr()
    assert rc == 0 and len(state.rules) == 1 and "deleted 1 of 1 stale owned rule(s)" in out, out + err


def test_g2_01_changed_expiry_without_prune_creates_new_and_reports_old(tmp_path: Path, xray, capsys) -> None:
    state, srv = xray
    man = _xmanifest(tmp_path, "DemoApp", ["CVE-2026-0001"])
    assert _xsync(man, srv.base) == 0
    old = set(state.rules)
    doc = json.loads(man.read_text(encoding="utf-8"))
    doc["waivers"]["security_vex"][0]["expires_at"] = "2027-01-31"
    man2 = tmp_path / "xm-short.json"
    man2.write_text(json.dumps(doc), encoding="utf-8")
    capsys.readouterr()
    rc = _xsync(man2, srv.base)
    out, err = capsys.readouterr()
    assert rc == 1, out + err
    assert old < set(state.rules) and len(state.rules) == 2, "new rule not created or old one deleted"
    assert "SYNCED_IGNORE_RULE" in out and "STALE_IGNORE_RULE" in out, out


def test_g2_01_prune_switch_env_and_alias(tmp_path: Path, xray, capsys, monkeypatch: pytest.MonkeyPatch) -> None:
    state, srv = xray
    assert _xsync(_xmanifest(tmp_path, "DemoApp", ["CVE-2026-0001"]), srv.base) == 0
    capsys.readouterr()
    empty = _xmanifest(tmp_path, "DemoApp", [])
    assert _xsync(empty, srv.base, "--no-prune") == 1
    err = capsys.readouterr().err
    assert "--no-prune has no effect" in err and len(state.rules) == 1
    assert _xsync(empty, srv.base, "--no-prune", "--prune") == 2
    assert "contradicts" in capsys.readouterr().err
    monkeypatch.setenv("SBOMKIT_XRAY_PRUNE", "1")
    assert _xsync(empty, srv.base) == 0 and state.rules == {}


def test_g2_01_dry_run_states_both_outcomes(tmp_path: Path, xray, capsys) -> None:
    state, srv = xray
    assert _xsync(_xmanifest(tmp_path, "DemoApp", ["CVE-2026-0001", "CVE-2026-0002"]), srv.base) == 0
    dump = tmp_path / "dump.json"
    dump.write_text(json.dumps({"data": list(state.rules.values()), "total_count": len(state.rules)}), encoding="utf-8")
    man = _xmanifest(tmp_path, "DemoApp", ["CVE-2026-0001"])
    capsys.readouterr()
    assert _xsync(man, srv.base, "--dry-run", "--existing-rules", str(dump)) == 0
    out = capsys.readouterr().out
    assert "would report 1 of 2 owned rule(s) as stale and delete none (exit 1; with --prune" in out, out
    assert _xsync(man, srv.base, "--dry-run", "--existing-rules", str(dump), "--prune") == 0
    out = capsys.readouterr().out
    assert "would delete 1 of 2 owned rule(s) (--prune; without it they would only be reported, exit 1)" in out, out


def test_m23_repeated_page_with_a_matching_total_is_refused(tmp_path: Path, mocks, monkeypatch, capsys) -> None:
    """M23: der Server ueberhoert page_num und liefert immer dieselbe volle Seite; total_count passt zufaellig
    (2 Seiten). Ohne Dubletten-ID-Pruefung wuerde auf einer halben Liste entschieden."""
    monkeypatch.setenv("JF_ACCESS_TOKEN", _TOKEN)
    rows = [{"id": str(uuid.uuid4()), "notes": f"manual {i}", "ignore_filters": {"cves": [f"CVE-2020-{i:04d}"]},
             "expires_at": "2028-12-31T23:59:59Z"} for i in range(sync_xray_ignores.PAGE_ROWS)]

    def route(method, path, query, body):
        if method == "GET":
            return netz._json(200, {"data": rows, "total_count": 2 * len(rows)})
        return netz._json(500, {"error": "no writes expected"})

    srv = netz._Mock(route)
    mocks.append(srv)
    rc = _xsync(_xmanifest(tmp_path, "DemoApp", ["CVE-2026-0001"]), srv.base, "--prune")
    out, err = capsys.readouterr()
    assert rc == 2 and "FATAL_XRAY_LIST_INCOMPLETE" in err and "same rule on several pages" in err, out + err
    assert {r["method"] for r in srv.requests} == {"GET"}


# ==============================================================================================
# G2-release-06: Schluessel/Token in Serverantworten geschwaerzt
# ==============================================================================================


def _echo_forms(secret: str) -> str:
    raw = secret.encode()
    return " | ".join([secret, urllib.parse.quote(secret, safe=""), base64.b64encode(raw).decode(),
                       base64.b64encode(b"api:" + raw).decode(), base64.b64encode(b"xy" + raw).decode(), raw.hex(),
                       secret.upper()])


def _assert_no_secret(text: str, secret: str) -> None:
    raw = secret.encode()
    for form in (secret, urllib.parse.quote(secret, safe=""), base64.b64encode(raw).decode().rstrip("="), raw.hex(),
                 base64.b64encode(b"api:" + raw).decode()[6:-4], base64.b64encode(b"xy" + raw).decode()[3:-4]):
        assert form.lower() not in text.lower(), f"secret form {form!r} in output:\n{text}"


def test_g2_06_dt_key_echoed_by_the_server_is_redacted(tmp_path: Path, mocks, monkeypatch, capsys) -> None:
    """LAB p11 '401 Echo': der Schluessel stand im Fehlertext."""
    key = "geheim-TEST-G206-dtkey-0815"
    monkeypatch.setenv("DT_API_KEY", key)
    srv = netz._Mock(lambda m, p, q, b: netz._json(401, {"error": "bad key " + _echo_forms(key), "pad": "z" * 900}))
    mocks.append(srv)
    rc = netz._dt(tmp_path, srv.base, "--allow-insecure-http")
    out, err = capsys.readouterr()
    assert rc == 2 and "FATAL_DT_HTTP_ERROR" in err, out + err
    assert "<redacted>" in err, err
    _assert_no_secret(out + err, key)
    assert len(err) < 2000, "server answer not limited"


def test_g2_06_dt_key_in_a_non_json_answer_is_redacted(tmp_path: Path, mocks, monkeypatch, capsys) -> None:
    key = "geheim-TEST-G206-dtkey-4711"
    monkeypatch.setenv("DT_API_KEY", key)
    srv = netz._Mock(lambda m, p, q, b: (200, {"Content-Type": "text/plain"}, ("echo " + _echo_forms(key)).encode()))
    mocks.append(srv)
    rc = netz._dt(tmp_path, srv.base, "--allow-insecure-http")
    out, err = capsys.readouterr()
    assert rc == 2, out + err
    _assert_no_secret(out + err, key)


@pytest.mark.parametrize("where", ["get", "post"])
def test_g2_06_xray_token_echoed_by_the_server_is_redacted(tmp_path: Path, mocks, monkeypatch, capsys, where: str) -> None:
    token = "geheim-TEST-G206-xray-token-42"
    monkeypatch.setenv("JF_ACCESS_TOKEN", token)

    def route(method, path, query, body):
        if method == "GET" and where == "post":
            return netz._json(200, {"data": [], "total_count": 0})
        return netz._json(500, {"error": "Bearer " + _echo_forms(token)})

    srv = netz._Mock(route)
    mocks.append(srv)
    rc = _xsync(_xmanifest(tmp_path, "DemoApp", ["CVE-2026-0001"]), srv.base)
    out, err = capsys.readouterr()
    assert rc == 2 and "FATAL_XRAY_HTTP_ERROR" in err and "<redacted>" in err, out + err
    _assert_no_secret(out + err, token)


def test_g2_06_redaction_is_the_same_in_both_scripts() -> None:
    import inspect
    for name in ("_secret_forms", "redact_secrets", "register_secret"):
        a = inspect.getsource(getattr(sync_xray_ignores, name))
        b = inspect.getsource(getattr(upload_dependency_track, name))
        assert a.replace("upload_dependency_track.py", "X").replace("sync_xray_ignores.py", "X") == \
            b.replace("upload_dependency_track.py", "X").replace("sync_xray_ignores.py", "X"), name


# ==============================================================================================
# G2-release-07: Link im Werkzeug-Cache ist nie ein Treffer
# ==============================================================================================

_GOOD = netz._GOOD
_EVIL = netz._EVIL


def _can_symlink(tmp_path: Path) -> bool:
    try:
        (tmp_path / "probe_target").write_bytes(b"x")
        os.symlink(tmp_path / "probe_target", tmp_path / "probe_link")
        return True
    except OSError:
        return False


def _bootstrapped(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    mirror, lock = netz._tar_mirror(tmp_path)
    cache = tmp_path / "cache"
    assert netz._boot_main(lock, cache, "--source", "local-dir", "--local-mirror", str(mirror)) == 0
    return mirror, lock, cache, cache / "syft" / "1.45.1"


def test_g2_07_binary_symlink_to_a_foreign_file_is_restored_as_regular_file(tmp_path: Path, capsys) -> None:
    """LAB p12 B4: dest_path = Symlink auf eine fremd beschreibbare Datei mit passendem Inhalt galt als Treffer."""
    if not _can_symlink(tmp_path):
        pytest.skip("symbolic links not permitted for this account: link case NOT tested")
    mirror, lock, cache, tool_dir = _bootstrapped(tmp_path)
    binary = tool_dir / "syft"
    outside = tmp_path / "outside" / "syft"
    outside.parent.mkdir()
    outside.write_bytes(_GOOD)
    binary.unlink()
    os.symlink(outside, binary)
    capsys.readouterr()
    rc = netz._boot_main(lock, cache, "--source", "artifactory", "--offline")
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    assert not binary.is_symlink() and binary.read_bytes() == _GOOD, "link was kept"
    assert "TOOL_CACHE_MISMATCH" in err and "symbolic link" in err, err
    outside.write_bytes(_EVIL)
    assert binary.read_bytes() == _GOOD, "the cache still depends on the foreign file"


def test_g2_07_archive_folder_junction_is_replaced(tmp_path: Path, capsys) -> None:
    mirror, lock, cache, tool_dir = _bootstrapped(tmp_path)
    archive_dir = tool_dir / ".archive"
    foreign = tmp_path / "foreign_archive"
    shutil.copytree(archive_dir, foreign)
    shutil.rmtree(archive_dir)
    if os.name == "nt":
        import _winapi
        _winapi.CreateJunction(str(foreign), str(archive_dir))
    else:
        os.symlink(foreign, archive_dir, target_is_directory=True)
    capsys.readouterr()
    rc = netz._boot_main(lock, cache, "--source", "artifactory", "--offline")
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    assert "TOOL_CACHE_MISMATCH" in err and ("reparse point" in err or "symbolic link" in err), err
    st = os.lstat(archive_dir)
    assert not (getattr(st, "st_file_attributes", 0) & 0x400) and not archive_dir.is_symlink(), "link kept"
    assert foreign.is_dir() and any(foreign.iterdir()), "the link target was touched"


def test_g2_07_hardlinked_archive_is_replaced_by_an_own_copy(tmp_path: Path, capsys) -> None:
    mirror, lock, cache, tool_dir = _bootstrapped(tmp_path)
    archive = tool_dir / ".archive" / "syft.tar.gz"
    other = tmp_path / "other_name.tar.gz"
    os.link(archive, other)
    capsys.readouterr()
    rc = netz._boot_main(lock, cache, "--source", "artifactory", "--offline")
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    assert os.stat(archive).st_nlink == 1 and "hard link" in err, err


def test_g2_07_non_extracted_tool_link_is_never_a_cache_hit(tmp_path: Path, capsys) -> None:
    if not _can_symlink(tmp_path):
        pytest.skip("symbolic links not permitted for this account: link case NOT tested")
    mirror = tmp_path / "mirror"
    mirror.mkdir()
    (mirror / "plain").write_bytes(_GOOD)
    lock = tmp_path / "lock.json"
    lock.write_text(json.dumps({"schema_version": "1.0", "tools": {"plain": {"version": "1", "artifacts": {
        "linux_amd64": {"relative_path": "plain", "binary_name": "plain",
                        "sha256": hashlib.sha256(_GOOD).hexdigest()}}}}}), encoding="utf-8")
    cache = tmp_path / "cache"
    assert netz._boot_main(lock, cache, "--source", "local-dir", "--local-mirror", str(mirror)) == 0
    dest = cache / "plain" / "1" / "plain"
    outside = tmp_path / "outside_plain"
    outside.write_bytes(_GOOD)
    dest.unlink()
    os.symlink(outside, dest)
    capsys.readouterr()
    rc = netz._boot_main(lock, cache, "--source", "artifactory", "--offline")
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    assert not dest.is_symlink() and dest.read_bytes() == _GOOD and "TOOL_CACHE_MISMATCH" in err, err
    assert outside.read_bytes() == _GOOD
