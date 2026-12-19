"""Nachbesserung 29./30.11. nach der Gegenpruefung: verify_ship_hygiene.py (G2-hygiene-01 ... -15, Mutationen).

Alle Schluessel und Geheimnisse hier sind erkennbar kuenstlich (TESTONLY-Fuellbytes); echte Dateien dieser
Maschine (signierte PE-Dateien, die Python-Installation aus SBOMKIT_TEST_PYTHON_TREE bzw. sys.base_prefix) werden nur gelesen bzw. in tmp_path kopiert.
"""

from __future__ import annotations

import base64
import datetime
import gzip
import hashlib
import importlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import zipfile
import zlib
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import validate_manifest  # noqa: E402
import verify_ship_hygiene as vsh  # noqa: E402

hyg = importlib.import_module("test_offen_hygiene")

ALLOW = "--allow-unchecked-containers"
KEY = hyg.KEY  # OpenSSH-PEM mit TESTONLY-Koerper
LEGACY = hyg.LEGACY_DLL
B64LINE = "TESTONLYTESTONLYTESTONLYTESTONLYTESTONLYTESTONLYTESTONLYTESTONLY"  # 64 Zeichen
DER_KEY = hyg.KEY_CASES["key.der"]
SEVENZIP = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "7-Zip" / "7z.exe"
# A real Python installation scanned for false positives: SBOMKIT_TEST_PYTHON_TREE, else the interpreter that runs
# the tests (sys.base_prefix). Missing files are skipped by name, never counted as passed.
PY315 = Path(os.environ.get("SBOMKIT_TEST_PYTHON_TREE") or sys.base_prefix)


# ---------------------------------------------------------------------------------------------
# Bausteine: gueltige Minimalkoepfe der nicht unterstuetzten Formate, PE/ELF/Mach-O
# ---------------------------------------------------------------------------------------------


def _7z(extra: bytes = b"") -> bytes:
    body = struct.pack("<QQI", 0, 0, 0)  # leeres Archiv: Next-Header-Offset/-Groesse/-CRC
    return b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", zlib.crc32(body)) + body + extra


def _rar5() -> bytes:
    hdr = b"\x03\x01\x00\x00"  # Groesse 3, Typ 1 (Hauptkopf), Flags 0, Archiv-Flags 0
    return b"Rar!\x1a\x07\x01\x00" + struct.pack("<I", zlib.crc32(hdr)) + hdr + b"\x00" * 32


def _rar4() -> bytes:
    rest = b"\x73" + struct.pack("<HH", 0, 13) + b"\x00" * 6
    return b"Rar!\x1a\x07\x00" + struct.pack("<H", zlib.crc32(rest) & 0xFFFF) + rest + b"\x00" * 32


def _cab() -> bytes:
    total = 36 + 8 + 64
    hdr = struct.pack("<4sIIIIIBBHHHHH", b"MSCF", 0, total, 0, 44, 0, 3, 1, 1, 1, 0, 0, 0)
    return hdr + b"\x00" * (total - len(hdr))


def _xar() -> bytes:
    toc = zlib.compress(b'<?xml version="1.0" encoding="UTF-8"?><xar><toc/></xar>')
    return b"xar!" + struct.pack(">HHQQI", 28, 1, len(toc), 60, 1) + toc + b"\x00" * 20


def _rpm() -> bytes:
    lead = b"\xed\xab\xee\xdb\x03\x00" + struct.pack(">HH", 0, 1) + b"testonly".ljust(66, b"\x00") + struct.pack(">HH", 1, 5) + b"\x00" * 16
    assert len(lead) == 96
    return lead + b"\x8e\xad\xe8\x01" + b"\x00" * 4 + struct.pack(">II", 0, 0) + b"\x00" * 64


def _squashfs() -> bytes:
    sb = b"hsqs" + struct.pack("<IIIIHHHHHH", 1, 0, 131072, 0, 1, 17, 0, 1, 4, 0)
    return sb + b"\x00" * (96 - len(sb)) + b"\x00" * 64


def _cpio() -> bytes:
    name = b"TRAILER!!!\x00"
    fields = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(name), 0]
    return b"070701" + b"".join(b"%08X" % f for f in fields) + name + b"\x00" * 64


def _iso() -> bytes:
    return b"\x00" * 32768 + b"\x01CD001\x01" + b"\x00" * 2041


def _dmg() -> bytes:
    return b"TESTONLY-compressed-data" * 10 + b"koly" + struct.pack(">II", 4, 512) + b"\x00" * 500


VALID_UNSUPPORTED = {
    "7z": _7z(), "rar5": _rar5(), "rar4": _rar4(), "cab": _cab(), "xar": _xar(), "rpm": _rpm(),
    "squashfs": _squashfs(), "cpio": _cpio(), "iso": _iso(), "dmg": _dmg(),
}


def _align(n: int, a: int = 0x200) -> int:
    return (n + a - 1) // a * a


def _pe(sections: tuple[tuple[bytes, bytes], ...] = ((b".text", b"\xc3" * 64),), cert: bytes | None = None) -> bytes:
    """Minimales PE32+ (Kopf, Abschnittstabelle, Rohdaten); cert = Inhalt eines WIN_CERTIFICATE am Ende."""
    e_lfanew, opt_size = 0x40, 240
    size_of_headers = _align(e_lfanew + 24 + opt_size + 40 * len(sections))
    img = bytearray(size_of_headers)
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, e_lfanew)
    img[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", img, e_lfanew + 4, 0x8664, len(sections), 0, 0, 0, opt_size, 0x22)
    opt = e_lfanew + 24
    struct.pack_into("<H", img, opt, 0x20B)
    struct.pack_into("<I", img, opt + 60, size_of_headers)
    struct.pack_into("<I", img, opt + 108, 16)
    raw_ptr = size_of_headers
    blobs = []
    for idx, (name, data) in enumerate(sections):
        raw_size = _align(len(data))
        sec = opt + opt_size + 40 * idx
        img[sec : sec + 8] = name.ljust(8, b"\x00")
        struct.pack_into("<IIII", img, sec + 8, len(data), 0x1000 * (idx + 1), raw_size, raw_ptr)
        blobs.append(data.ljust(raw_size, b"\x00"))
        raw_ptr += raw_size
    out = bytes(img) + b"".join(blobs)
    if cert is not None:
        win_cert = struct.pack("<IHH", 8 + len(cert), 0x0200, 0x0002) + cert
        win_cert += b"\x00" * ((8 - len(win_cert) % 8) % 8)
        buf = bytearray(out)
        struct.pack_into("<II", buf, opt + 112 + 4 * 8, len(out), len(win_cert))
        out = bytes(buf) + win_cert
    return out


def _elf(extra_tail: bytes = b"") -> bytes:
    code = b"\x90" * 200
    total = 64 + 56 + len(code)
    hdr = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x400000, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    ph = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, total, total, 0x1000)
    return hdr + ph + code + extra_tail


def _macho() -> bytes:
    body = b"\x90" * 200
    total = 32 + 72 + len(body)
    hdr = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 1, 72, 0, 0)
    seg = struct.pack("<II16sQQQQiiII", 0x19, 72, b"__TEXT", 0, total, 0, total, 5, 5, 0, 0)
    return hdr + seg + body


def _zip(members: dict[str, bytes], stored: bool = False) -> bytes:
    return hyg._zip_bytes(members, zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED)


INNER = {"conf/server.pem": KEY, "lib/renamed.dll": LEGACY, "readme.txt": b"hello TESTONLY"}
SHELL_JAR = b"#!/bin/bash\n# launch script TESTONLY\nexec java -jar \"$0\" \"$@\"\nexit 0\n" + _zip(INNER)


def _tar(members: dict[str, bytes], fmt: int = tarfile.GNU_FORMAT) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=fmt) as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _v7tar(members: dict[str, bytes]) -> bytes:
    out = b""
    for n, d in members.items():
        h = bytearray(512)
        h[0 : len(n)] = n.encode()
        h[100:108] = b"0000644\x00"
        h[108:116] = b"0000000\x00"
        h[116:124] = b"0000000\x00"
        h[124:136] = ("%011o" % len(d)).encode() + b"\x00"
        h[136:148] = b"00000000000\x00"
        h[148:156] = b" " * 8
        h[156:157] = b"0"
        h[148:156] = ("%06o\x00 " % sum(h)).encode()
        out += bytes(h) + d + b"\x00" * ((512 - len(d) % 512) % 512)
    return out + b"\x00" * 1024


def _write(repo: Path, rel: str, data: bytes, dist: Path | None = None) -> Path:
    path = (dist or repo / "dist") / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _keys(report: dict) -> set[str]:
    return set(report["leaked_private_keys"])


def _unchecked(report: dict) -> dict[str, str]:
    return {u["file"]: u["reason"] for u in report["files_unchecked"]}


# ---------------------------------------------------------------------------------------------
# G2-hygiene-01: "nicht unterstuetzt" ist eine Erlaubnis -> gegen Verkleidung gehaertet
# ---------------------------------------------------------------------------------------------

DISGUISES = {
    "cpio": b"070701",
    "7z": b"7z\xbc\xaf\x27\x1c",
    "rar": b"Rar!\x1a\x07\x00",
    "xar": b"xar!",
    "cab": b"MSCF\x00\x00\x00\x00",
    "squashfs": b"hsqs",
    "rpm": b"\xed\xab\xee\xdb",
    "msi_magic": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
}


@pytest.mark.parametrize("tag", sorted(DISGUISES))
def test_g01_zip_with_format_magic_in_front_is_opened_even_with_switch(tmp_path: Path, tag: str) -> None:
    repo = hyg._repo(tmp_path)
    blob = DISGUISES[tag] + _zip(INNER)
    assert zipfile.ZipFile(io.BytesIO(blob)).read("conf/server.pem") == KEY
    _write(repo, "app.bin" if tag != "msi_magic" else "setup.msi", blob)
    name = "app.bin" if tag != "msi_magic" else "setup.msi"
    proc, report = hyg._run(repo, ALLOW)
    assert proc.returncode == 1, hyg._all_text(proc)
    assert f"{name}!conf/server.pem" in _keys(report), report["leaked_private_keys"]
    ev = {e["file"]: e["evidence"] for e in report["leaked_legacy_evidence"]}
    assert any(x.startswith("content_hash:") for x in ev.get(f"{name}!lib/renamed.dll", [])), ev


@pytest.mark.parametrize("tag", sorted(DISGUISES))
def test_g01_magic_without_header_structure_is_no_unsupported_container(tmp_path: Path, tag: str) -> None:
    repo = hyg._repo(tmp_path)
    _write(repo, "data.bin", DISGUISES[tag] + b"\x00" * 600 + b"TESTONLY plain data\n")
    proc, report = hyg._run(repo, ALLOW)
    assert proc.returncode == 0, hyg._all_text(proc)
    assert report["unchecked_allowed"] == 0 and report["files_unchecked"] == [], report["files_unchecked"]


@pytest.mark.parametrize("fmt", sorted(VALID_UNSUPPORTED))
def test_g01_valid_header_is_unsupported_and_allowed_only_with_switch(tmp_path: Path, fmt: str) -> None:
    repo = hyg._repo(tmp_path)
    _write(repo, f"pkg.{fmt}", VALID_UNSUPPORTED[fmt])
    strict, sreport = hyg._run(repo)
    assert strict.returncode == 2, hyg._all_text(strict)
    assert list(_unchecked(sreport)) == [f"pkg.{fmt}"], sreport["files_unchecked"]
    proc, report = hyg._run(repo, ALLOW)
    assert proc.returncode == 0, hyg._all_text(proc)
    assert [u["file"] for u in report["files_unchecked_allowed"]] == [f"pkg.{fmt}"]
    assert f"SHIP_HYGIENE_UNCHECKED_ALLOWED: pkg.{fmt}: " in proc.stdout


def test_g01_valid_unsupported_header_with_appended_zip_opens_the_zip_too(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    _write(repo, "tools.7z", _7z(_zip(INNER)))
    proc, report = hyg._run(repo, ALLOW)
    assert proc.returncode == 1, hyg._all_text(proc)
    assert "tools.7z!conf/server.pem" in _keys(report), report["leaked_private_keys"]
    assert "tools.7z" in _unchecked(report)  # der 7z-Teil selbst bleibt ungeprueft (mit Schalter zugelassen)


def test_g01_v7_tar_named_like_cpio_is_tar(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    _write(repo, "x.dat", _v7tar({"070701.txt": b"x", "etc/key.pem": KEY}))
    proc, report = hyg._run(repo, ALLOW)
    assert proc.returncode == 1 and "x.dat!etc/key.pem" in _keys(report), hyg._all_text(proc)


# ---------------------------------------------------------------------------------------------
# G2-hygiene-02: Zip mit Vorspann auf jeder Ebene
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name, payload, inner",
    [
        ("app.jar", lambda: SHELL_JAR, "app.jar!conf/server.pem"),
        ("bundle.tar.gz", lambda: hyg._tar_gz_bytes({"opt/app/app.jar": SHELL_JAR}), "bundle.tar.gz!bundle.tar!opt/app/app.jar!conf/server.pem"),
        ("bundle.zip", lambda: _zip({"app/app.jar": SHELL_JAR}), "bundle.zip!app/app.jar!conf/server.pem"),
        ("pe.zip", lambda: _zip({"setup.exe": _pe() + _zip(INNER)}), "pe.zip!setup.exe!conf/server.pem"),
        ("deep.zip", lambda: _zip({"a.tar": _tar({"b/app.jar": SHELL_JAR})}), "deep.zip!a.tar!b/app.jar!conf/server.pem"),
    ],
    ids=["toplevel", "in_targz", "in_zip", "pe_zip_in_zip", "jar_in_tar_in_zip"],
)
def test_g02_prefixed_zip_is_opened_at_every_depth(tmp_path: Path, name: str, payload, inner: str) -> None:
    repo = hyg._repo(tmp_path)
    _write(repo, name, payload())
    proc, report = hyg._run(repo)
    assert proc.returncode == 1, hyg._all_text(proc)
    assert inner in _keys(report), report["leaked_private_keys"]
    assert report["files_unchecked"] == [], report["files_unchecked"]


# ---------------------------------------------------------------------------------------------
# G2-hygiene-03: angehaengte Daten (SFX/Installer) und Ressourcen
# ---------------------------------------------------------------------------------------------


def test_g03_pe_with_appended_7z_is_not_checked_and_allowed_with_switch(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    _write(repo, "setup.exe", _pe() + _7z(b"\x11" * 300))
    proc, report = hyg._run(repo)
    assert proc.returncode == 2, hyg._all_text(proc)
    reasons = _unchecked(report)
    assert any(f.startswith("setup.exe!overlay@0x") and "7z" in r for f, r in reasons.items()), reasons
    proc2, report2 = hyg._run(repo, ALLOW)
    assert proc2.returncode == 0, hyg._all_text(proc2)
    assert report2["unchecked_allowed"] == 1, report2["files_unchecked_allowed"]


def test_g03_pe_with_unknown_appended_data_is_not_checked(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    _write(repo, "installer.exe", _pe() + b"\xef\xbe\xad\xdeNullsoftInst" + os.urandom(2000))
    proc, report = hyg._run(repo)
    assert proc.returncode == 2, hyg._all_text(proc)
    reasons = _unchecked(report)
    assert any("appended" in r and "NSIS" in r for r in reasons.values()), reasons
    proc2, _ = hyg._run(repo, ALLOW)
    assert proc2.returncode == 0, hyg._all_text(proc2)


def test_g03_pe_with_appended_zip_and_authenticode_is_opened(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    _write(repo, "sfx.exe", _pe() + _zip(INNER))
    _write(repo, "signed.exe", _pe(cert=b"TESTONLY-PKCS7" * 40))
    proc, report = hyg._run(repo)
    assert proc.returncode == 1, hyg._all_text(proc)
    assert "sfx.exe!conf/server.pem" in _keys(report)
    assert report["files_unchecked"] == [], report["files_unchecked"]


def test_g03_zero_padding_and_signature_are_not_containers(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    _write(repo, "padded.exe", _pe() + b"\x00" * 4096)
    _write(repo, "signed.dll", _pe(sections=((b".text", b"\xc3" * 64), (b".rsrc", b"RT_VERSION TESTONLY" * 10)), cert=b"C" * 600))
    sig = b"\x30\x82" + b"S" * 300
    _write(repo, "mod.ko", _elf(sig + struct.pack(">BBBBB3xI", 0, 0, 2, 0, 0, len(sig)) + b"~Module signature appended~\n"))
    _write(repo, "lib.so", _elf())
    _write(repo, "tool", _macho())
    proc, report = hyg._run(repo)
    assert proc.returncode == 0, hyg._all_text(proc)
    assert report["files_unchecked"] == []


@pytest.mark.parametrize(
    "name, payload, fmt",
    [
        ("App.AppImage", lambda: _elf(_squashfs()), "squashfs"),
        ("tool", lambda: _macho() + os.urandom(512), "Mach-O"),
        ("prog", lambda: _elf(os.urandom(512)), "ELF"),
    ],
    ids=["appimage", "macho_unknown", "elf_unknown"],
)
def test_g03_elf_and_macho_appended_data_is_not_checked(tmp_path: Path, name: str, payload, fmt: str) -> None:
    repo = hyg._repo(tmp_path)
    _write(repo, name, payload())
    proc, report = hyg._run(repo)
    assert proc.returncode == 2, hyg._all_text(proc)
    reasons = _unchecked(report)
    assert any(f.startswith(f"{name}!overlay@") and fmt in r for f, r in reasons.items()), reasons


def test_g03_containers_in_pe_resource_section(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    rsrc_cab = b"RCDATA CABINET " + _cab() + b"\x00" * 64
    _write(repo, "iexpress.exe", _pe(sections=((b".text", b"\xc3" * 64), (b".rsrc", rsrc_cab))))
    # hinter dem Zip noch > 64 KiB Ressourcendaten: nur die Suche im Ressourcenabschnitt findet es
    rsrc_zip = b"RCDATA " + _zip({"payload/id_rsa": KEY}) + b"\x01" * (70 * 1024)
    _write(repo, "embedded.exe", _pe(sections=((b".text", b"\xc3" * 64), (b".rsrc", rsrc_zip))))
    proc, report = hyg._run(repo)
    assert proc.returncode == 1, hyg._all_text(proc)
    keys = [k for k in _keys(report) if k.startswith("embedded.exe!")]
    assert len(keys) == 1 and keys[0].startswith("embedded.exe!resource@0x") and keys[0].endswith("!payload/id_rsa"), keys
    reasons = _unchecked(report)
    assert any(f.startswith("iexpress.exe!resource@0x") and "cab" in r for f, r in reasons.items()), reasons


@pytest.mark.skipif(not SEVENZIP.is_file(), reason="7-Zip nicht installiert")
def test_g03_real_7z_sfx_is_not_checked(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    src = tmp_path / "sfx_src"
    src.mkdir()
    (src / "server.pem").write_bytes(KEY)
    out = repo / "dist" / "setup.exe"
    res = subprocess.run([str(SEVENZIP), "a", "-sfx", "-bd", "-y", str(out), str(src / "server.pem")], capture_output=True, text=True)
    assert res.returncode == 0, res.stdout + res.stderr
    proc, report = hyg._run(repo)
    assert proc.returncode == 2, hyg._all_text(proc)
    assert any(f.startswith("setup.exe!overlay@") and "7z" in r for f, r in _unchecked(report).items()), report["files_unchecked"]
    proc2, report2 = hyg._run(repo, ALLOW)
    assert proc2.returncode == 0 and report2["unchecked_allowed"] == 1, hyg._all_text(proc2)


def _signed_pe_files(limit: int = 6) -> list[Path]:
    pf = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    roots = [*sorted(pf.glob("Microsoft/jdk-*/bin")), pf / "dotnet", pf / "7-Zip", pf / "Git" / "cmd",
             Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"]
    found: list[Path] = []
    for root in roots:
        if not root.is_dir():
            continue
        for path in sorted(root.glob("*.exe"))[:400]:
            try:
                if path.stat().st_size > 8 * 1024 * 1024:
                    continue
                with open(path, "rb") as fh:
                    head = fh.read(4096)
                    lay = vsh._pe_layout(fh, path.stat().st_size, head)
            except (OSError, struct.error):
                continue
            if lay is not None and lay.excluded:
                found.append(path)
                if len(found) >= limit:
                    return found
    return found


@pytest.mark.skipif(os.name != "nt", reason="signierte PE-Dateien dieser Maschine")
def test_g03_real_signed_pe_files_are_not_flagged(tmp_path: Path) -> None:
    files = _signed_pe_files()
    if not files:
        pytest.skip("keine eingebettet signierte PE-Datei gefunden")
    repo = hyg._repo(tmp_path)
    for idx, path in enumerate(files):
        shutil.copyfile(path, repo / "dist" / f"{idx}_{path.name}")
    proc, report = hyg._run(repo)
    assert not any("overlay" in u["file"] for u in report["files_unchecked"]), (files, report["files_unchecked"])
    assert proc.returncode in (0, 1), hyg._all_text(proc)


# ---------------------------------------------------------------------------------------------
# G2-hygiene-04: wer "Produktdatei" ist; verworfene Inhaltstreffer werden genannt
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "copy_rel, dist_rel, dist_file",
    [
        ("bin/Debug/obsolete_sdk.dll", "bin/Release", "obsolete_sdk.dll"),
        ("out/obj/obsolete_sdk.dll", "out/package", "lib/obsolete_sdk.dll"),
        ("bin/Debug/obsolete_sdk.dll", "bin/Release", "renamed.dll"),
        ("package/app/obsolete_sdk.dll", None, "app/obsolete_sdk.dll"),
    ],
    ids=["L7_bin_debug", "L7b_out_obj", "L7_renamed", "L9_staging_outside"],
)
def test_g04_copy_in_another_build_output_is_no_product_file(tmp_path: Path, copy_rel: str, dist_rel: str | None, dist_file: str) -> None:
    repo = hyg._repo(tmp_path)
    _write(repo, copy_rel, LEGACY, dist=repo)
    dist = repo.joinpath(*dist_rel.split("/")) if dist_rel else tmp_path / "outside_dist"
    _write(repo, dist_file, LEGACY, dist=dist)
    proc, report = hyg._run(repo, dist=dist)
    assert proc.returncode == 1, hyg._all_text(proc)
    assert dist_file in report["leaked_legacy_files"], report["leaked_legacy_evidence"]


def test_g04_content_shared_with_product_file_is_named_not_silent(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    _write(repo, "src/vendor/obsolete_sdk_copy.dll", LEGACY, dist=repo)
    _write(repo, "bin/helper.dll", LEGACY)
    proc, report = hyg._run(repo)
    assert proc.returncode == 0, hyg._all_text(proc)
    shared = report["legacy_content_shared"]
    assert [s["file"] for s in shared] == ["bin/helper.dll"], shared
    assert shared[0]["product_files"] == ["src/vendor/obsolete_sdk_copy.dll"]
    assert "SHIP_HYGIENE_LEGACY_CONTENT_SHARED: bin/helper.dll" in proc.stdout, proc.stdout


def _git(repo: Path, *args: str) -> None:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    res = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, env=env)
    assert res.returncode == 0, res.stdout + res.stderr


@pytest.mark.skipif(shutil.which("git") is None, reason="git fehlt")
def test_g04_git_tracked_files_are_the_product_files(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    _write(repo, "src/obsolete_sdk_vendored.dll", LEGACY, dist=repo)   # versioniert: echte Quelle
    _write(repo, "tools/obsolete_sdk_build.dll", b"MZ other TESTONLY", dist=repo)
    _git(repo, "init", "-q")
    _git(repo, "add", "src", "legacy", "README.md", "LICENSE", ".sbom")
    _write(repo, "x64/obsolete_sdk.dll", LEGACY, dist=repo)  # unversioniert: Build-Ausgabe
    _write(repo, "bin/helper.dll", LEGACY)
    proc, report = hyg._run(repo, env_extra={"GIT_DIR": str(tmp_path / "nowhere.git"), "GIT_WORK_TREE": str(tmp_path)})
    assert proc.returncode == 0, hyg._all_text(proc)
    assert report["legacy_reference"]["owner_source"] == "git", report["legacy_reference"]
    assert report["legacy_content_shared"][0]["product_files"] == ["src/obsolete_sdk_vendored.dll"]
    # nur unversioniert: kein Eigentuemer -> Befund
    (repo / "src" / "obsolete_sdk_vendored.dll").unlink()
    _git(repo, "rm", "-q", "--cached", "src/obsolete_sdk_vendored.dll")
    proc2, report2 = hyg._run(repo)
    assert proc2.returncode == 1, hyg._all_text(proc2)
    assert "bin/helper.dll" in report2["leaked_legacy_files"]


# ---------------------------------------------------------------------------------------------
# G2-hygiene-05: Schluessel nur mit Koerper; Ausnahme nur ueber Pfad + sha256
# ---------------------------------------------------------------------------------------------

NOT_KEYS = {
    "ssh.py": b'_SK_START = b"-----BEGIN OPENSSH PRIVATE KEY-----"\n_SK_END = b"-----END OPENSSH PRIVATE KEY-----"\n',
    "_python_rsa.py": b'_PKCS1_MARKER = ("-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----")\n',
    "gdch.py": b'    "private_key": "-----BEGIN EC PRIVATE KEY-----\\n<key bytes>\\n-----END EC PRIVATE KEY-----\\n",\n',
    "examples-1.json": b'{"x": "-----BEGIN DSA PRIVATE KEY-----<a very long private key string>-----END DSA PRIVATE KEY-----"}',
    "arrow.dll": b"MZ\x00\x00" + b"\x00" * 60 + b"-----BEGIN PRIVATE KEY-----\x00-----END PRIVATE KEY-----\x00" + b"\x01" * 200,
    "doc.txt": b"-----BEGIN PRIVATE KEY----- starts the block and is followed by the key material in base sixty four\n",
    "putty.py": b'header = "PuTTY-User-Key-File-%d: %s\\n" % (version, algorithm)\n',
    "jwk_public.json": b'{"kty": "RSA", "n": "' + b"A" * 300 + b'", "e": "AQAB"}',
    "pub.xml": b"<RSAKeyValue><Modulus>" + b"QUFB" * 60 + b"</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>",
    "cert_secret.yaml": b"data:\n  tls.crt: " + base64.b64encode(hyg.CERT_PEM.encode()) + b"\n",
}

KEY_FORMS = {
    "json_escaped.json": json.dumps({"key": KEY.decode()}).encode(),
    "single_line.env": b"KEY=-----BEGIN RSA PRIVATE KEY----- " + B64LINE.encode() + b" " + B64LINE.encode() + b" -----END RSA PRIVATE KEY-----\n",
    "encrypted.pem": b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,TESTONLY\n\nTESTONLY\n",
    "pgp.asc": b"-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: TESTONLY\n\n" + B64LINE.encode() + b"\n" + B64LINE.encode() + b"\n",
    "concat.py": b'K = ("-----BEGIN RSA PRIVATE KEY-----\\n"\n     "' + B64LINE.encode() + b'\\n"\n     "' + B64LINE.encode() + b'\\n")\n',
    "utf32le.txt": KEY.decode().encode("utf-32-le"),
    "utf32be.txt": KEY.decode().encode("utf-32-be"),
    "ssh2.txt": b"---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nComment: \"TESTONLY\"\n" + B64LINE.encode() + b"\n" + B64LINE.encode() + b"\n",
}


@pytest.mark.parametrize("name", sorted(NOT_KEYS))
def test_g05_key_header_without_body_is_no_finding(tmp_path: Path, name: str) -> None:
    repo = hyg._repo(tmp_path)
    _write(repo, f"site-packages/{name}", NOT_KEYS[name])
    proc, report = hyg._run(repo)
    assert proc.returncode == 0, hyg._all_text(proc)
    assert report["leaked_private_keys"] == []


@pytest.mark.parametrize("name", sorted(KEY_FORMS))
def test_g05_key_with_body_in_other_notations_stays_a_finding(tmp_path: Path, name: str) -> None:
    repo = hyg._repo(tmp_path)
    _write(repo, f"cfg/{name}", KEY_FORMS[name])
    proc, report = hyg._run(repo)
    assert proc.returncode == 1, hyg._all_text(proc)
    assert f"cfg/{name}" in _keys(report), report["private_key_evidence"]


@pytest.mark.skipif(not PY315.is_dir(), reason=f"Python-Installation {PY315} fehlt (SBOMKIT_TEST_PYTHON_TREE)")
def test_g05_known_python315_constants_are_no_key_findings() -> None:
    rels = [
        "Lib/site-packages/cryptography/hazmat/primitives/serialization/ssh.py",
        "Lib/site-packages/google/auth/crypt/_python_rsa.py",
        "Lib/site-packages/google/oauth2/gdch_credentials.py",
        "Lib/site-packages/botocore/data/iam/2010-05-08/examples-1.json",
        "Lib/site-packages/pyarrow/arrow.dll",
    ]
    rels += [str(p.relative_to(PY315)) for p in (PY315 / "Lib" / "site-packages" / "imageio_ffmpeg" / "binaries").glob("*.exe")]
    seen = 0
    for rel in rels:
        path = PY315 / rel
        if not path.is_file():
            continue
        seen += 1
        scanner = vsh._ContentScanner(rel, vsh._Budget(), count_bytes=False)
        with open(path, "rb") as fh:
            while chunk := fh.read(vsh._IO_CHUNK):
                scanner.feed(chunk)
        scanner.finish()
        assert not scanner.key_labels, (rel, scanner.key_labels)
    if seen == 0:
        pytest.skip("keine der bekannten Dateien vorhanden")


def _waiver_manifest(entries: list[dict]) -> dict:
    return hyg._manifest(extra={"waivers": {"security_vex": [], "licenses": [], "operational_risks": [],
                                            "shipped_private_keys": entries}})


def _waiver(path: str, data: bytes, **over) -> dict:
    entry = {"path": path, "sha256": hashlib.sha256(data).hexdigest(), "justification": "test key of a third-party test suite",
             "ticket": "SEC-1", "approver": "security-lead", "created_at": "2026-11-01", "expires_at": "2027-02-01"}
    entry.update(over)
    return entry


def test_g05_key_waiver_needs_path_and_sha256_and_is_printed(tmp_path: Path) -> None:
    data = KEY
    rel = "vendor/pkg/tests/test_key.pem"
    repo = hyg._repo(tmp_path, _waiver_manifest([_waiver(rel, data)]))
    _write(repo, rel, data)
    proc, report = hyg._run(repo, "--today", "2026-11-30")
    assert proc.returncode == 0, hyg._all_text(proc)
    assert [w["file"] for w in report["private_keys_waived"]] == [rel], report
    assert report["private_keys_waived"][0]["ticket"] == "SEC-1"
    assert f"SHIP_HYGIENE_KEY_WAIVED: {rel} sha256:{hashlib.sha256(data).hexdigest()} ticket=SEC-1" in proc.stdout
    assert "1 private key(s) waived" in proc.stdout
    # anderer Inhalt am selben Pfad: Befund, Zeile nennt den Grund
    _write(repo, rel, data.replace(b"TESTONLY", b"TESTTWOO", 1))
    proc2, report2 = hyg._run(repo, "--today", "2026-11-30")
    assert proc2.returncode == 1, hyg._all_text(proc2)
    assert "SHIP_HYGIENE_KEY_WAIVER_NOT_APPLIED: " + rel in proc2.stderr
    # gleicher Inhalt an anderem Pfad: Befund + ungenutzte Ausnahme
    (repo / "dist" / rel).unlink()
    _write(repo, "vendor/pkg/other.pem", data)
    proc3, report3 = hyg._run(repo, "--today", "2026-11-30")
    assert proc3.returncode == 1 and "vendor/pkg/other.pem" in _keys(report3), hyg._all_text(proc3)
    assert f"SHIP_HYGIENE_KEY_WAIVER_UNUSED: {rel}" in proc3.stderr


def test_g05_expired_key_waiver_is_not_applied(tmp_path: Path) -> None:
    rel = "k/test.pem"
    repo = hyg._repo(tmp_path, _waiver_manifest([_waiver(rel, KEY, expires_at="2026-11-29")]))
    _write(repo, rel, KEY)
    assert hyg._run(repo, "--today", "2026-11-29")[0].returncode == 0
    proc, report = hyg._run(repo, "--today", "2026-11-30")
    assert proc.returncode == 1, hyg._all_text(proc)
    assert "expired" in report["private_key_waiver_problems"][0]["problem"]


@pytest.mark.parametrize(
    "bad",
    [{"sha256": "abc"}, {"ticket": ""}, {"expires_at": "2026-13-01"}, {"created_at": "2027-03-01"}, {"scope": "all"}],
    ids=["sha", "ticket", "date", "range", "unknown_key"],
)
def test_g05_invalid_key_waiver_is_rc2_and_rejected_by_validate_manifest(tmp_path: Path, bad: dict) -> None:
    entry = _waiver("k/test.pem", KEY, **bad)
    repo = hyg._repo(tmp_path, _waiver_manifest([entry]))
    proc, _ = hyg._run(repo)
    assert proc.returncode == 2 and "FATAL_MANIFEST_INVALID" in proc.stderr, hyg._all_text(proc)
    example = json.loads((KIT_ROOT / "templates" / "manifest.example.json").read_text(encoding="utf-8"))
    example["waivers"]["shipped_private_keys"] = [entry]
    assert validate_manifest.validate_manifest_data(example), "validate_manifest muss die Ausnahme abweisen"
    good = dict(example)
    good["waivers"] = dict(example["waivers"], shipped_private_keys=[_waiver("k/test.pem", KEY)])
    assert validate_manifest.validate_manifest_data(good) == []
    assert vsh.parse_key_waivers(good)[1] == [] and len(vsh.parse_key_waivers(good)[0]) == 1


def test_g05_schema_knows_the_key_waiver_fields() -> None:
    schema = json.loads((KIT_ROOT / "schema" / "sbom-manifest.schema.json").read_text(encoding="utf-8"))
    item = schema["properties"]["waivers"]["properties"]["shipped_private_keys"]["items"]
    assert set(item["required"]) == set(vsh.KEY_WAIVER_FIELDS) == set(item["properties"])
    assert validate_manifest.KEY_WAIVER_KEYS == set(vsh.KEY_WAIVER_FIELDS)


# ---------------------------------------------------------------------------------------------
# G2-hygiene-06: Legacy-Globs ohne Treffer; Ordnerschreibweise
# ---------------------------------------------------------------------------------------------


def test_g06_globs_selecting_no_file_are_rc2_unless_allowed(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    proc, report = hyg._run(repo, "--repo-root", str(other))
    assert proc.returncode == 2, hyg._all_text(proc)
    assert report["status"] == "incomplete" and report["legacy_absent"] is True
    assert "SHIP_HYGIENE_LEGACY_ABSENT" in proc.stderr and "--allow-legacy-absent" in proc.stderr
    proc2, report2 = hyg._run(repo, "--repo-root", str(other), "--allow-legacy-absent")
    assert proc2.returncode == 0 and report2["allow_legacy_absent"] is True, hyg._all_text(proc2)
    assert "WARNING: SHIP_HYGIENE_LEGACY_ABSENT" in proc2.stderr
    proc3, _ = hyg._run(repo, "--repo-root", str(other), env_extra={"SBOMKIT_ALLOW_LEGACY_ABSENT": "1"})
    assert proc3.returncode == 0, hyg._all_text(proc3)


def test_g06_one_glob_without_files_among_others_is_named(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path, hyg._manifest(legacy_globs=("legacy/v1_archived/**", "legacy/typo_dir/**")))
    proc, report = hyg._run(repo)
    assert proc.returncode == 0, hyg._all_text(proc)
    assert report["legacy_reference"]["globs_without_files"] == ["legacy/typo_dir/**"]
    assert "WARNING: SHIP_HYGIENE_LEGACY_GLOB_EMPTY: 'legacy/typo_dir/**'" in proc.stderr


@pytest.mark.parametrize("glob", ["legacy", "legacy/", "legacy/v1_archived"])
def test_g06_directory_notation_selects_everything_below(tmp_path: Path, glob: str) -> None:
    repo = hyg._repo(tmp_path, hyg._manifest(legacy_globs=(glob,)))
    _write(repo, "plugins/renamed.dll", LEGACY)
    _write(repo, "legacy/v1_archived/notes.txt", b"old TESTONLY")
    proc, report = hyg._run(repo)
    assert proc.returncode == 1, hyg._all_text(proc)
    ev = {e["file"]: e["evidence"] for e in report["leaked_legacy_evidence"]}
    assert any(x.startswith("content_hash:") for x in ev.get("plugins/renamed.dll", [])), ev
    assert "dist_path" in ev.get("legacy/v1_archived/notes.txt", []), ev
    assert report["legacy_reference"]["legacy_files"] == 3


# ---------------------------------------------------------------------------------------------
# G2-hygiene-07: grosses verschachteltes Zip wird ausgelagert, nicht abgewiesen
# ---------------------------------------------------------------------------------------------


def test_g07_nested_zip_larger_than_memory_is_spooled_and_checked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = hyg._repo(tmp_path)
    big = _zip({"filler.bin": os.urandom(3 * 1024 * 1024), "deep/id_rsa": KEY}, stored=True)
    _write(repo, "bundle.tar", _tar({"wheels/big-1.0-py3-none-any.whl": big}))
    monkeypatch.setattr(vsh, "_MAX_NESTED_BUFFER", 1024 * 1024, raising=False)  # alte Grenze (vor dem Fix)
    monkeypatch.setattr(vsh, "_SPOOL_MEMORY", 64 * 1024, raising=False)
    before = set(os.listdir(vsh.tempfile.gettempdir()))
    report = vsh.check_dist_hygiene(repo / "dist", hyg._manifest(), repo_root=repo)
    assert report["status"] == "fail", report["files_unchecked"]
    assert "bundle.tar!wheels/big-1.0-py3-none-any.whl!deep/id_rsa" in _keys(report)
    assert report["files_unchecked"] == []
    after = set(os.listdir(vsh.tempfile.gettempdir()))
    assert not [n for n in after - before if "id_rsa" in n or "whl" in n], after - before


# ---------------------------------------------------------------------------------------------
# G2-hygiene-10: weitere Schluesselformen
# ---------------------------------------------------------------------------------------------

JWK_PRIVATE = json.dumps({"keys": [{"kty": "RSA", "n": "A" * 300, "e": "AQAB", "d": "TESTONLY_private_exponent_" + "B" * 64}]}).encode()
XML_PRIVATE = (b'<configuration><add key="k" value="&lt;RSAKeyValue&gt;"/><RSAKeyValue><Modulus>' + b"QUFB" * 60
               + b"</Modulus><Exponent>AQAB</Exponent><P>" + b"UFBQ" * 20 + b"</P><D>" + b"REREx" * 20 + b"=</D></RSAKeyValue></configuration>")
B64_PEM = base64.b64encode(KEY)

MORE_KEYS = {
    "secret.yaml": (b"apiVersion: v1\nkind: Secret\ndata:\n  tls.key: " + B64_PEM + b"\n", "base64_encoded_private_key"),
    "wrapped.txt": (b"key: |\n  " + b"\n  ".join(B64_PEM[i : i + 76] for i in range(0, len(B64_PEM), 76)) + b"\n", "base64_encoded_private_key"),
    "bundle.yaml": (b"tls.pem: " + base64.b64encode(b"x" + hyg.CERT_PEM.encode() + KEY) + b"\n", "base64_encoded_private_key"),
    "jwks.json": (JWK_PRIVATE, "jwk_private_key"),
    "escaped_jwk.json": (json.dumps({"jwk": JWK_PRIVATE.decode()}).encode(), "jwk_private_key"),
    "app.config": (XML_PRIVATE, "xml_private_key"),
    "k.bin": (DER_KEY + b"\n", "der_pkcs8_private_key"),
    "k2.bin": (DER_KEY + b"\r\n", "der_pkcs8_private_key"),
    "utf32.txt": (KEY.decode().encode("utf-32"), "private_key_header"),
}


@pytest.mark.parametrize("name", sorted(MORE_KEYS))
def test_g10_more_key_forms_are_found(tmp_path: Path, name: str) -> None:
    repo = hyg._repo(tmp_path)
    data, evidence = MORE_KEYS[name]
    _write(repo, f"cfg/{name}", data)
    _write(repo, "z.zip", _zip({f"in/{name}": data}))
    proc, report = hyg._run(repo)
    assert proc.returncode == 1, hyg._all_text(proc)
    ev = {e["file"]: e["evidence"] for e in report["private_key_evidence"]}
    assert evidence in ev.get(f"cfg/{name}", []), ev
    assert evidence in ev.get(f"z.zip!in/{name}", []), ev


# ---------------------------------------------------------------------------------------------
# G2-hygiene-11: v7-tar, Hardlink unter Legacy-Pfad
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("gz", [False, True], ids=["tar", "tar_gz"])
def test_g11_v7_tar_is_opened(tmp_path: Path, gz: bool) -> None:
    repo = hyg._repo(tmp_path)
    v7 = _v7tar({"legacy/v1_archived/obsolete_sdk.dll": LEGACY, "k.der": DER_KEY})
    with tarfile.open(fileobj=io.BytesIO(v7)) as tf:
        assert [m.name for m in tf.getmembers()] == ["legacy/v1_archived/obsolete_sdk.dll", "k.der"]
    name = "pkg.tar.gz" if gz else "pkg.tar"
    _write(repo, name, gzip.compress(v7) if gz else v7)
    proc, report = hyg._run(repo)
    assert proc.returncode == 1, hyg._all_text(proc)
    prefix = f"{name}!pkg.tar!" if gz else f"{name}!"
    assert prefix + "k.der" in _keys(report), report["leaked_private_keys"]
    assert prefix + "legacy/v1_archived/obsolete_sdk.dll" in report["leaked_legacy_files"], report["leaked_legacy_files"]


def test_g11_tar_hardlink_under_legacy_path_is_found(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo("bin/core.dll")
        info.size = 5
        tf.addfile(info, io.BytesIO(b"hello"))
        link = tarfile.TarInfo("legacy/v1_archived/obsolete_sdk.dll")
        link.type = tarfile.LNKTYPE
        link.linkname = "bin/core.dll"
        tf.addfile(link)
    _write(repo, "pkg.tar", buf.getvalue())
    proc, report = hyg._run(repo)
    assert proc.returncode == 1, hyg._all_text(proc)
    assert "pkg.tar!legacy/v1_archived/obsolete_sdk.dll" in report["leaked_legacy_files"], report["leaked_legacy_files"]


# ---------------------------------------------------------------------------------------------
# G2-hygiene-12: Junction im Legacy-Bereich
# ---------------------------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "nt", reason="Junctions nur unter Windows")
def test_g12_junction_inside_legacy_is_followed(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    archived = tmp_path / "archived_sdk"
    archived.mkdir()
    payload = b"MZ" + b"ARCHIVED-TESTONLY" * 100
    (archived / "zz.dll").write_bytes(payload)
    link = repo / "legacy" / "v1_archived" / "sdk"
    res = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(archived)], capture_output=True)
    if res.returncode != 0:
        pytest.skip(f"mklink /J fehlgeschlagen: {res.stdout!r}")
    try:
        _write(repo, "bin/renamed_zz.dll", payload)
        proc, report = hyg._run(repo)
        assert proc.returncode == 1, hyg._all_text(proc)
        ev = {e["file"]: e["evidence"] for e in report["leaked_legacy_evidence"]}
        assert ev.get("bin/renamed_zz.dll") == ["content_hash:legacy/v1_archived/sdk/zz.dll"], ev
        assert report["legacy_reference"]["links_followed"] == ["legacy/v1_archived/sdk"]
    finally:
        os.rmdir(link)


# ---------------------------------------------------------------------------------------------
# G2-hygiene-15: Grenze erreicht -> der Baum zaehlt nicht als geprueft
# ---------------------------------------------------------------------------------------------


def test_g15_members_read_before_a_limit_are_not_counted_as_checked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = hyg._repo(tmp_path)
    _write(repo, "many.zip", _zip({f"f{i}.txt": b"x" for i in range(15)}))
    monkeypatch.setattr(vsh, "_MAX_TREE_MEMBERS", 12)
    report = vsh.check_dist_hygiene(repo / "dist", hyg._manifest(), repo_root=repo)
    assert report["status"] == "incomplete"
    assert report["files_checked"] == 1, (report["files_checked"], report["files_total"])  # nur Product.exe
    assert report["files_total"] >= 13


# ---------------------------------------------------------------------------------------------
# Ueberlebende Mutationen der Gegenpruefung (je ein Test)
# ---------------------------------------------------------------------------------------------


def test_mut_h05_dist_inside_repo_is_not_a_product_file(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    dist = repo / "deliverables"
    _write(repo, "plugins/renamed_helper.dll", LEGACY, dist=dist)
    proc, report = hyg._run(repo, dist=dist)
    assert proc.returncode == 1, hyg._all_text(proc)
    assert "plugins/renamed_helper.dll" in report["leaked_legacy_files"]


def test_mut_h13_shell_prefixed_zip_at_top_level_is_opened(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    _write(repo, "app.jar", SHELL_JAR)
    proc, report = hyg._run(repo)
    assert proc.returncode == 1, hyg._all_text(proc)
    assert "app.jar!conf/server.pem" in _keys(report)


def test_mut_h08_bytes_of_first_level_members_count_against_the_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = hyg._repo(tmp_path)
    _write(repo, "zeros.zip", _zip({"zeros.bin": b"\x00" * (24 * 1024 * 1024)}))
    monkeypatch.setattr(vsh, "_MAX_TREE_BYTES", 16 * 1024 * 1024)
    report = vsh.check_dist_hygiene(repo / "dist", hyg._manifest(), repo_root=repo)
    assert report["status"] == "incomplete", report
    assert any(u["file"] == "zeros.zip" and "limit" in u["reason"] for u in report["files_unchecked"])


def test_mut_h23_unreadable_repo_directory_is_a_reference_gap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = hyg._repo(tmp_path)
    real_scandir = os.scandir
    bad = os.path.normcase(str(repo / "src"))

    def scandir(path):
        if os.path.normcase(str(path)) == bad:
            raise PermissionError(13, "Zugriff verweigert (Test)", str(path))
        return real_scandir(path)

    monkeypatch.setattr(vsh.os, "scandir", scandir)
    monkeypatch.setattr(vsh, "_git_tracked_files", lambda _root: (None, "test: kein git"))
    report = vsh.check_dist_hygiene(repo / "dist", hyg._manifest(), repo_root=repo)
    assert report["status"] == "incomplete", report["legacy_reference"]
    assert any(e.startswith("src") for e in report["legacy_reference"]["errors"]), report["legacy_reference"]["errors"]


def test_mut_h03_container_keeps_its_own_key_evidence_next_to_the_member(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    _write(repo, "backup.key", _zip({"id_rsa": KEY}, stored=True))
    proc, report = hyg._run(repo)
    assert proc.returncode == 1, hyg._all_text(proc)
    ev = {e["file"]: e["evidence"] for e in report["private_key_evidence"]}
    assert "file_extension" in ev.get("backup.key", []), ev
    assert "backup.key!id_rsa" in ev, ev
    assert "private_key_header" not in ev["backup.key"], ev  # der Text gehoert dem Mitglied


# ---------------------------------------------------------------------------------------------
# Bericht bleibt fuer den Gate-Leser verstaendlich
# ---------------------------------------------------------------------------------------------


def test_report_new_fields_keep_status_values_and_gate_reads_them(tmp_path: Path) -> None:
    rel = "k/test.pem"
    repo = hyg._repo(tmp_path, _waiver_manifest([_waiver(rel, KEY)]))
    _write(repo, rel, KEY)
    proc, report = hyg._run(repo, "--today", "2026-11-30")
    assert proc.returncode == 0 and report["status"] == "pass", hyg._all_text(proc)
    for field in ("private_keys_waived", "private_key_waiver_problems", "private_key_waivers_unused",
                  "legacy_content_shared", "allow_legacy_absent", "legacy_absent"):
        assert field in report, field
    ship = repo.parent / "ship_check.json"
    manifest = tmp_path / "gate_manifest.json"
    manifest.write_text(json.dumps(hyg._manifest(extra={"waivers": {"security_vex": [], "licenses": [], "operational_risks": []}})), encoding="utf-8")
    grype = tmp_path / "grype.json"
    grype.write_text(json.dumps({"matches": [], "descriptor": {"name": "grype", "version": "0.104.0"}}), encoding="utf-8")
    ev = subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / "evaluate_gate.py"), "--manifest", str(manifest),
                         "--grype", str(grype), "--ship-check", str(ship), "--out-vex", str(tmp_path / "v.json"),
                         "--out-report", str(tmp_path / "r.json"), "--today", "2026-11-30"],
                        capture_output=True, text=True, timeout=120)
    assert ev.returncode == 0, ev.stdout + ev.stderr


def test_mut_h12_jceks_secret_key_entry_is_named_as_key_entry(tmp_path: Path) -> None:
    repo = hyg._repo(tmp_path)
    _write(repo, "store.dat", hyg._jks([3], magic=b"\xce\xce\xce\xce"))
    report = vsh.check_dist_hygiene(repo / "dist", hyg._manifest(), repo_root=repo)
    ev = {e["file"]: e["evidence"] for e in report["private_key_evidence"]}
    assert ev == {"store.dat": ["jceks_private_key_entry"]}, ev


def _pe_with_coff_symbols() -> bytes:
    pe = bytearray(_pe())
    symbols = b"\x01" * 18 * 3
    strings = b"crtdll.c\x00TESTONLY_symbol\x00"
    struct.pack_into("<II", pe, 0x40 + 12, len(pe), 3)
    return bytes(pe) + symbols + struct.pack("<I", 4 + len(strings)) + strings


def test_g03_launcher_shebang_and_coff_symbols_are_no_appended_container(tmp_path: Path) -> None:
    """Gegenlauf ueber eine echte Python-Installation: distlib-Starter (PE + '#!python.exe' + zip) und MinGW-.pyd mit
    COFF-Symboltabelle hinter den Abschnitten sind keine Installer-Nutzlast."""
    repo = hyg._repo(tmp_path)
    _write(repo, "Scripts/black.exe", _pe() + b"#!C:/tools/python/python.exe\n" + _zip({"__main__.py": b"import black TESTONLY\n"}))
    _write(repo, "lib/_message.pyd", _pe_with_coff_symbols())
    proc, report = hyg._run(repo)
    assert proc.returncode == 0, hyg._all_text(proc)
    assert report["files_unchecked"] == []
    # Gegenprobe: dieselben Stellen mit Binaerdaten bleiben "nicht geprueft"
    _write(repo, "Scripts/black.exe", _pe() + os.urandom(64) + _zip({"__main__.py": b"x"}))
    proc2, report2 = hyg._run(repo)
    assert proc2.returncode == 2 and any("overlay" in u["file"] for u in report2["files_unchecked"]), hyg._all_text(proc2)
