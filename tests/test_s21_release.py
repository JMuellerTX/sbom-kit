"""Paket 6b der zweiten Fix-Welle (s21): Release-Reste und Bootstrap.

- CR-L11: Ausschlussmuster mit Punktnamen (`**/.github/**`): `lstrip("./")` / `TrimStart('.', '/')` frass den Punkt
  von `.github`, das Muster griff beim Empfaenger nie (der Erzeuger schliesst `.github` aus).
- CR-L14: KMS-Erkennung beim Signieren in sh und ps1 gleich, mit Gross-/Kleinschreibung wie cosign.
- CR-L15: `.tar.zst` ueber das System-tar: Links und Sonderdateien werden abgewiesen wie bei `.tar.gz`.
- Zusatz 1: `_locate_extracted_binary` folgte einer Junction (Schleife bzw. Datei ausserhalb des entpackten Baums).
- Festgehalten, nicht geaendert (offene Fragen an den Anwender): fehlende Signaturdatei = Exit 1; Ausschlussmuster
  falten Gross-/Kleinschreibung nur auf einem Windows-Host, und `*` ueberspannt beim Empfaenger `/`, beim Erzeuger nicht.
Jeder Shell-Test laeuft gegen bash, Windows PowerShell 5.1 und pwsh 7 (Fixture `runner`).
"""
from __future__ import annotations

import base64
import importlib
import json
import os
import re
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import pytest

base = importlib.import_module("test_reviewfix_release")
rel1 = importlib.import_module("test_offen_release")
n2 = importlib.import_module("test_nach2_release")

runner = base.runner  # Fixture (sh / ps51 / ps7)
_out = base._out
SCRIPTS = base.SCRIPTS_DIR
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import bootstrap_tools  # noqa: E402
import sbom_common  # noqa: E402
from discover_environment import resolve_tool  # noqa: E402

LEAK = "Leaked excluded test/legacy path"


def _verify_with(tmp_path: Path, runner_name: str, path_value: str, glob: str | None) -> subprocess.CompletedProcess:
    """Gueltige, signierte Lieferung; die erste Komponente traegt zusaetzlich den Dateipfad path_value."""
    engine, rel = n2._fake(tmp_path, runner_name)
    n2._mutate_sbom(rel, engine, lambda d: d["components"][0]["properties"].append(
        {"name": "bsi:component:filename", "value": path_value}))
    args = n2._fake_vargs(rel)
    if glob is not None:
        manifest = tmp_path / "manifest.json"
        manifest.write_text(json.dumps({"exclude_paths": [{"glob": glob}]}), encoding="utf-8")
        args["manifest"] = manifest
    return n2._run(runner_name, "verify", engine.env, args)


# ==============================================================================================
# CR-L11: Punktnamen in Ausschlussmustern
# ==============================================================================================

_L11_CASES = {
    # Fall: (Pfad in der SBOM, Ausschlussmuster im Manifest oder None, rc, Pfad in der Befundzeile)
    "dot-dir-double-star": (".github/workflows/release.yml", "**/.github/**", 1, ".github/workflows/release.yml"),
    "dot-dir-dot-slash": ("./.github/workflows/release.yml", ".github/**", 1, ".github/workflows/release.yml"),
    "dot-dir-nested": ("src/.github/ci.yml", "**/.github/**", 1, "src/.github/ci.yml"),
    "dot-dir-backslash": (".github\\workflows\\release.yml", "**/.github/**", 1, ".github/workflows/release.yml"),
    # Gegenprobe: '.github/**' meint nicht 'github/' (vorher ein Fehlalarm, weil beide Seiten den Punkt verloren)
    "plain-dir-is-not-the-dot-dir": ("github/workflows/release.yml", ".github/**", 0, None),
    # Ein echter Fund bleibt: fuehrende '../' und '/' fallen weiter weg wie vorher
    "parent-prefix-still-stripped": ("../legacy/v1_archived/old.dll", None, 1, "legacy/v1_archived/old.dll"),
    "rooted-prefix-still-stripped": ("/tests/third_party/googletest/gtest.h", None, 1,
                                     "tests/third_party/googletest/gtest.h"),
}


@pytest.mark.parametrize("case", sorted(_L11_CASES))
def test_l11_dot_names_in_exclusion_globs_match_in_every_shell(tmp_path: Path, runner: str, case: str) -> None:
    value, glob, rc, shown = _L11_CASES[case]
    proc = _verify_with(tmp_path, runner, value, glob)
    assert proc.returncode == rc, _out(proc)
    if shown is None:
        assert LEAK not in proc.stdout + proc.stderr, _out(proc)
        assert "RELEASE_SBOM_VERIFIED" in proc.stdout, _out(proc)
    else:
        assert f"{LEAK} in component 'helper': {shown}" in proc.stdout + proc.stderr, _out(proc)
        assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)


def test_l11_dot_slash_rule_is_one_regex_in_sh_and_ps1() -> None:
    """Quellbindung: dieselbe Regel (fuehrende '/', './', '../' weg, nie der Punkt eines Namens) in beiden Skripten;
    kein lstrip('./') bzw. TrimStart mit Punkt mehr."""
    sh = base.VERIFY_SH.read_text(encoding="utf-8")
    ps = base.VERIFY_PS1.read_text(encoding="utf-8")
    sh_rx = re.findall(r'_DOT_SLASH_PREFIX = re\.compile\(r"([^"]+)"\)', sh)
    ps_rx = re.findall(r"\$script:DotSlashPrefix = New-Object System\.Text\.RegularExpressions\.Regex \('([^']+)'", ps)
    assert sh_rx == [r"\A(?:\.*/)+"] and ps_rx == sh_rx, (sh_rx, ps_rx)
    assert 'lstrip("./")' not in sh and "DotSlash)" not in ps
    assert sh.count("strip_dot_slash(") == 6, "definition + 5 call sites (2 manifest globs, matches_glob x2, value)"
    assert ps.count("$script:DotSlashPrefix.Replace(") == 5


# ==============================================================================================
# Festgehalten (nicht geaendert, Frage an den Anwender): Ausschlussmuster je Plattform
# ==============================================================================================

_GLOB_TODAY = {
    # Fall: (Pfad, Manifest-Muster, rc beim Empfaenger auf einem Windows-Host, rc anderswo, Erzeuger schliesst aus?)
    "case-folding": ("Internal/Tools/x.dll", "internal/tools/*.dll", 1, 0, os.name == "nt"),
    "star-spans-slash": ("internal/tools/sub/x.dll", "internal/tools/*.dll", 1, 1, False),
}


@pytest.mark.parametrize("case", sorted(_GLOB_TODAY))
def test_today_exclusion_globs_differ_by_platform_and_from_the_producer(tmp_path: Path, runner: str,
                                                                         case: str) -> None:
    """HEUTIGES Verhalten, bewusst festgehalten (Frage an den Anwender, s21 Paket 6b): Der Empfaenger
    (verify_release_sbom.sh _fnmatch / .ps1 Test-PyFnmatch) faltet Gross-/Kleinschreibung nur, wenn er auf Windows
    laeuft, und sein '*' ueberspannt '/' (Python fnmatch). Der Erzeuger (sbom_common.matches_any_glob) faltet
    ebenfalls nur auf Windows, sein '*' bleibt in einem Ordner. Wer das aendert, aendert diesen Test bewusst mit."""
    value, glob, rc_windows, rc_other, producer = _GLOB_TODAY[case]
    assert sbom_common.matches_any_glob(value, [glob]) is producer
    proc = _verify_with(tmp_path, runner, value, glob)
    assert proc.returncode == (rc_windows if os.name == "nt" else rc_other), _out(proc)
    assert (LEAK in proc.stdout + proc.stderr) is (proc.returncode == 1), _out(proc)


# ==============================================================================================
# Festgehalten (nicht geaendert, Frage an den Anwender): fehlende Signaturdatei = Exit 1
# ==============================================================================================


def test_today_missing_signature_file_is_exit_1_although_nothing_was_verified(tmp_path: Path, runner: str) -> None:
    """HEUTIGES Verhalten, bewusst festgehalten (Frage an den Anwender, s21 Paket 6b): --signature nennt eine
    Datei, die es nicht gibt -> Exit 1 ('Befund'), obwohl cosign nie lief und nichts geprueft wurde (Vertrag: 2 =
    nichts geprueft). verify_release_sbom.sh: 'if [ -n "$SIGNATURE" ] && [ ! -f "$SIGNATURE" ]' -> exit 1;
    .ps1: 'throw "Signature file not found: ..."' -> trap -> exit 1. Wer das aendert, aendert diesen Test mit."""
    rel = base.Release(tmp_path, sign=False)
    env, log = base._fake_env(tmp_path, runner)
    proc = base._run(runner, "verify", env, base._verify_args(rel))
    assert proc.returncode == 1, _out(proc)
    assert f"ERROR: Signature file not found: {base._p(runner, rel.sig)}" in proc.stderr.splitlines(), _out(proc)
    assert base.FATAL not in proc.stdout + proc.stderr, _out(proc)
    assert base._calls(log) == [], "cosign ran although the signature file is missing"


# ==============================================================================================
# CR-L14: KMS-Erkennung beim Signieren
# ==============================================================================================


@pytest.mark.parametrize("key_ref", ["AWSKMS://alias/sbomkit-test", "Pkcs11:token=sbomkit-test"])
def test_l14_kms_scheme_in_other_case_is_a_key_file_in_every_shell(tmp_path: Path, runner: str, key_ref: str) -> None:
    """cosign erkennt KMS-Schemata nur klein geschrieben (Praefixvergleich); 'AWSKMS://' ist fuer cosign ein
    Dateipfad. Vorher: bash 'Signing key not found' (rc 1), PowerShell -match nahm es als KMS und rief cosign ohne
    COSIGN_PASSWORD-Pruefung auf."""
    engine = rel1.FakeEngine(tmp_path, runner)
    _key, _pub, out, art, sbom = rel1._sign_release(tmp_path, engine)
    env = dict(engine.env)
    env.pop("COSIGN_PASSWORD", None)
    proc = rel1._run(runner, "sign", env, {"sbom": sbom, "key": key_ref, "out_dir": out, "artifact": art})
    assert proc.returncode == 1, _out(proc)
    # bash: 'ERROR: Signing key not found: ...'; the signing .ps1 has no trap, PowerShell frames the same text
    assert f"Signing key not found: {key_ref}" in proc.stderr, _out(proc)
    assert engine.calls() == [], "cosign ran for a key reference that is neither a file nor a KMS URI"


def test_l14_lower_case_kms_uri_is_passed_to_cosign_without_password_in_every_shell(tmp_path: Path,
                                                                                    runner: str) -> None:
    """Gegenprobe: ein echter KMS-URI braucht keine Schluesseldatei und kein COSIGN_PASSWORD und erreicht cosign."""
    engine = rel1.FakeEngine(tmp_path, runner)
    _key, _pub, out, art, sbom = rel1._sign_release(tmp_path, engine)
    env = dict(engine.env)
    env.pop("COSIGN_PASSWORD", None)
    proc = rel1._run(runner, "sign", env, {"sbom": sbom, "key": "awskms://alias/sbomkit-test", "out_dir": out,
                                            "artifact": art})
    assert "Signing key not found" not in proc.stderr and "COSIGN_PASSWORD" not in proc.stderr, _out(proc)
    sign_calls = [c for c in engine.calls() if c[:1] == ["sign-blob"]]
    assert sign_calls and base._opt(sign_calls[0], "--key") == "awskms://alias/sbomkit-test", engine.calls()


def test_l14_kms_rule_is_the_same_case_sensitive_pattern_in_sh_and_ps1() -> None:
    sh = base.SIGN_SH.read_text(encoding="utf-8")
    ps = base.SIGN_PS1.read_text(encoding="utf-8")
    sh_rx = re.findall(r'"\$KEY_PATH" =~ (\S+) \]\]', sh)
    ps_rx = re.findall(r"\$KeyPath -cmatch '([^']+)'", ps)
    assert len(sh_rx) == 1 and len(ps_rx) == 1, (sh_rx, ps_rx)
    assert ps_rx[0].replace("(?:", "(") == sh_rx[0], (sh_rx, ps_rx)
    assert "-match '^(?:awskms" not in ps, "case-insensitive -match is back"


# ==============================================================================================
# CR-L15: .tar.zst ueber das System-tar
# ==============================================================================================

# Mit Python 3.14 (compression.zstd, tarfile 'w:zst') erzeugt: Ordner tool/, Datei tool/cosign (20 Bytes) und je
# ein Zusatzglied: sym = Symlink tool/evil -> ../../outside, hard = Hardlink tool/hard -> tool/cosign,
# fifo = FIFO tool/pipe.
_ZST = {
    "clean": "KLUv/QBYVQMA4oQQFpCnOhIqO2gE2O3uoFJk2WT8gvWzkgKD/UmuEmGodsUaHAEw6cHiEsAWhdWejv1ZuwZBtkMNKSI6dm0bg2y7x/4MDgCZ"
             "A/BAA5SBAZUDGQeIMRSY0hxQB4B0sOLnA1gBwLFymZ1AEQ==",
    "sym": "KLUv/QBY7QQAkkYVF5CnOiahYoTrh6BtdweVm2WLjXdcP1spjNDeHorGoDFZvI46CCnXDow41S1aEIwUD402QEDgxSrPD0obhfaUQKe6/m0Q"
           "7DucijOX+v0/pfX/Rqe6ARsA6Qt6aAUqNEAB0JAOVAA0MAUUAwcXZhgAG2ABoq6hAXILmUAFGqAMDKgcyDhAjKHAlOaAOgCkgxU/H8AKAI6V"
           "y+wEig==",
    "hard": "KLUv/QBYrQQAwgUTF5C3OQTZHmsE/I6760tEBCWR8SXumFop5ZqCVIxBhKRQxPrbXRkFQjFEjgECAr6iLC4mixgOdgPX32o3KRo79FwzE7Jr"
            "+5xk28X1txoAYA0yPWgABWBABQ2ggA8oEEDJyYCDCzMMgA2wAFHX0AC5hUygAg1QBgZUDmQcIMZQYEpzQB0A0sGKnw9gBQDHymV2AkU=",
    "fifo": "KLUv/QBYpQQA0gUTF6C1OeSdmVHk27ADQPiVW7sx+soPfSIFec2Eks9JI1FJWX+7H4VRDoaIEuAA8DUNYeKYIgPFXuD6W+0SAo0Viq7GpLRr"
            "G6Fk28X1txsA6Qt6aAUqNEAB0JAOVAA0AAOKAY4L8waADbAAUdfQALmFTKACDVAGBlQOZBwgxlBgSnNAHQDSwYqfD2AFAMfKZXYCRQ==",
}


def _zst(tmp_path: Path, kind: str) -> Path:
    archive = tmp_path / f"{kind}.tar.zst"
    archive.write_bytes(base64.b64decode(_ZST[kind]))
    return archive


@pytest.fixture
def zstd_tar(tmp_path: Path) -> None:
    """Das System-tar muss zstd lesen koennen, sonst ist dieser Weg auf dem Rechner nicht pruefbar (benannt)."""
    tar = resolve_tool("tar")
    if not tar:
        pytest.skip("SKIP_NO_TAR: no 'tar' on PATH: the .tar.zst path was NOT tested")
    probe = subprocess.run([tar, "--zstd", "-tf", str(_zst(tmp_path, "clean"))], capture_output=True, text=True)
    if probe.returncode != 0 or "tool/cosign" not in probe.stdout:
        pytest.skip(f"SKIP_NO_TAR_ZSTD: '{tar}' cannot list zstd archives: the .tar.zst path was NOT tested")


def _entries(root: Path) -> list[str]:
    if not root.exists():
        return []
    return sorted(f"{p.relative_to(root).as_posix()}:{bootstrap_tools._link_kind(p) or 'plain'}"
                  for p in root.rglob("*"))


def test_l15_clean_tar_zst_still_extracts(tmp_path: Path, zstd_tar: None) -> None:
    dest = tmp_path / "dest"
    bootstrap_tools.safe_extract_archive(_zst(tmp_path, "clean"), dest)
    assert (dest / "tool" / "cosign").read_bytes() == b"#!/bin/sh\necho tool\n"
    assert bootstrap_tools._locate_extracted_binary(dest, "cosign") == dest / "tool" / "cosign"


@pytest.mark.parametrize("kind", ["sym", "hard", "fifo"])
def test_l15_tar_zst_link_or_special_member_is_refused_before_extraction(tmp_path: Path, zstd_tar: None,
                                                                         kind: str) -> None:
    dest = tmp_path / "dest"
    with pytest.raises(ValueError, match="Refusing unsafe link/special member in TAR archive"):
        bootstrap_tools.safe_extract_archive(_zst(tmp_path, kind), dest)
    assert _entries(dest) == [], "something was extracted although the archive was refused"


@pytest.mark.parametrize("kind", ["sym", "hard"])
def test_l15_link_that_tar_extracted_is_refused_after_extraction(tmp_path: Path, zstd_tar: None,
                                                                 monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    """Zweite Sperre: liest ein tar-Dialekt seine Liste anders (Typ nicht erkennbar), faengt der Gang ueber den
    entpackten Baum den Link trotzdem."""
    monkeypatch.setattr(bootstrap_tools, "_refuse_unsafe_tar_listing", lambda listing: None)
    dest = tmp_path / "dest"
    try:
        bootstrap_tools.safe_extract_archive(_zst(tmp_path, kind), dest)
    except RuntimeError as exc:  # tar could not create the link here (e.g. no symlink right): nothing to refuse
        assert not any(":plain" not in e for e in _entries(dest)), (exc, _entries(dest))
        pytest.skip(f"SKIP_TAR_CANNOT_CREATE_{kind.upper()}: {exc}")
    except ValueError as exc:
        assert "inside extracted archive directory" in str(exc), exc
    else:
        pytest.fail(f"a {kind} link member was extracted and accepted: {_entries(dest)}")


# ==============================================================================================
# Zusatz 1: Junctions beim Suchen der entpackten Binaerdatei und beim Entpacken
# ==============================================================================================


def _dir_link(link: Path, target: Path) -> None:
    """Windows: Junction (braucht kein Symlink-Recht); sonst ein Verzeichnis-Symlink."""
    if os.name == "nt":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)
    else:
        os.symlink(target, link, target_is_directory=True)


def test_zusatz1_junction_to_a_folder_outside_is_refused_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "cosign.exe").write_bytes(b"ATTACKER")
    extract = tmp_path / "extract"
    (extract / "bin").mkdir(parents=True)
    _dir_link(extract / "aaa", outside)
    with pytest.raises(ValueError, match="Refusing (junction|symbolic link).* inside extracted archive directory"):
        bootstrap_tools._locate_extracted_binary(extract, "cosign.exe")
    assert (outside / "cosign.exe").read_bytes() == b"ATTACKER"


def test_zusatz1_junction_loop_is_refused_at_once(tmp_path: Path) -> None:
    extract = tmp_path / "extract"
    (extract / "d").mkdir(parents=True)
    (extract / "d" / "cosign.exe").write_bytes(b"real")
    _dir_link(extract / "d" / "loop", extract)
    t0 = time.monotonic()
    with pytest.raises(ValueError, match="inside extracted archive directory"):
        bootstrap_tools._locate_extracted_binary(extract, "cosign.exe")
    assert time.monotonic() - t0 < 5


def test_zusatz1_extracted_root_that_is_a_link_is_refused(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    dest = tmp_path / "extract"
    _dir_link(dest, outside)
    archive = tmp_path / "tool.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("cosign.exe", b"tool")
    with pytest.raises(ValueError, match="Refusing to extract into"):
        bootstrap_tools.safe_extract_archive(archive, dest)
    assert list(outside.iterdir()) == [], "the archive was extracted through the link"
    with pytest.raises(ValueError, match="Refusing extracted archive directory"):
        bootstrap_tools._locate_extracted_binary(dest, "cosign.exe")


def test_zusatz1_plain_tree_still_finds_the_shallowest_binary(tmp_path: Path) -> None:
    extract = tmp_path / "extract"
    (extract / "a" / "b").mkdir(parents=True)
    (extract / "z").mkdir()
    (extract / "a" / "b" / "cosign.exe").write_bytes(b"deep")
    (extract / "z" / "cosign.exe").write_bytes(b"shallow")
    assert bootstrap_tools._locate_extracted_binary(extract, "cosign.exe") == extract / "z" / "cosign.exe"
    (extract / "cosign.exe").write_bytes(b"exact")
    assert bootstrap_tools._locate_extracted_binary(extract, "cosign.exe") == extract / "cosign.exe"
    with pytest.raises(FileNotFoundError):
        bootstrap_tools._locate_extracted_binary(extract, "syft.exe")
