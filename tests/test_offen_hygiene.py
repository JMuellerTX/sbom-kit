"""Offene Punkte 29.11.: verify_ship_hygiene.py (CR-H01, CR-H02, CR-H03 + Abdeckung/rc 2).

Alle Schluessel und Geheimnisse hier sind erkennbar kuenstlich (TESTONLY-Fuellbytes).
"""

from __future__ import annotations

import builtins
import gzip
import io
import json
import lzma
import os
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
SCRIPT = SCRIPTS_DIR / "verify_ship_hygiene.py"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_ship_hygiene as vsh  # noqa: E402

LEGACY_DLL = b"MZ" + b"\x90" * 62 + b"LEGACY-OBSOLETE-SDK-TESTONLY-" * 40
PEM_BODY = "\n".join(["TESTONLYTESTONLYTESTONLYTESTONLYTESTONLYTESTONLYTESTONLY"] * 4)


def _pem(label: str) -> str:
    return f"-----BEGIN {label}-----\n{PEM_BODY}\n-----END {label}-----\n"


CERT_PEM = _pem("CERTIFICATE")

# Nachbesserung 30.11. (G2-hygiene-01): "nicht unterstuetztes Format" gilt erst nach gepruefter Kopfstruktur,
# die Magie allein reicht nicht mehr -> gueltige Minimalkoepfe (leeres 7z mit Kopf-CRC, RAR5-Hauptkopf, CAB-Kopf)
_7Z_NEXT = struct.pack("<QQI", 0, 0, 0)
SEVEN_Z_MIN = b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", zlib.crc32(_7Z_NEXT)) + _7Z_NEXT + b"\x00" * 44
RAR5_MIN = b"Rar!\x1a\x07\x01\x00" + struct.pack("<I", zlib.crc32(b"\x03\x01\x00\x00")) + b"\x03\x01\x00\x00" + b"\x00" * 56
CAB_MIN = struct.pack("<4sIIIIIBBHHHHH", b"MSCF", 0, 108, 0, 44, 0, 3, 1, 1, 1, 0, 0, 0) + b"\x00" * 72


# ---------------------------------------------------------------------------------------------
# Hilfen
# ---------------------------------------------------------------------------------------------


def _manifest(legacy_globs: tuple[str, ...] = ("legacy/v1_archived/**",), extra: dict | None = None) -> dict:
    data: dict = {
        "schema_version": "1.0",
        "product": {"name": "HygieneTest", "group": "example.invalid"},
        "exclude_paths": [
            {
                "glob": g,
                "reason": "UNMAINTAINED_LEGACY_NOT_SHIPPED",
                "ticket": "TEST-1",
                "owner": "team-test",
                "review_date": "2099-01-01",
                "verify_not_shipped": True,
            }
            for g in legacy_globs
        ],
        "excluded_dependencies": [
            {
                "name": "googletest",
                "aliases": ["gtest", "gmock", "google-test"],
                "scope": "excluded",
                "justification": "TEST_ONLY_FRAMEWORK",
                "verify_binary_absent": True,
                "ticket": "TEST-2",
                "owner": "team-test",
            }
        ],
        "waivers": [],
    }
    if extra:
        data.update(extra)
    return data


def _repo(tmp_path: Path, manifest: dict | None = None) -> Path:
    repo = tmp_path / "repo"
    (repo / ".sbom").mkdir(parents=True)
    (repo / "legacy" / "v1_archived").mkdir(parents=True)
    (repo / "legacy" / "v1_archived" / "obsolete_sdk.dll").write_bytes(LEGACY_DLL)
    (repo / "legacy" / "v1_archived" / "README.md").write_text("legacy readme TESTONLY\n", encoding="utf-8")
    (repo / "legacy" / "v1_archived" / "LICENSE").write_text("Same license text TESTONLY\n", encoding="utf-8")
    (repo / "README.md").write_text("product readme TESTONLY\n", encoding="utf-8")
    (repo / "LICENSE").write_text("Same license text TESTONLY\n", encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "main.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
    (repo / ".sbom" / "manifest.json").write_text(json.dumps(manifest or _manifest()), encoding="utf-8")
    (repo / "dist").mkdir()
    (repo / "dist" / "Product.exe").write_bytes(b"MZ-clean-release-binary-TESTONLY")
    return repo


def _run(repo: Path, *extra: str, dist: Path | None = None, manifest: Path | None = None, env_extra: dict | None = None):
    out = repo.parent / "ship_check.json"
    if out.exists():
        out.unlink()
    cmd = [
        sys.executable,
        str(SCRIPT),
        "--manifest",
        str(manifest or (repo / ".sbom" / "manifest.json")),
        "--dist-dir",
        str(dist or (repo / "dist")),
        "--out",
        str(out),
        *extra,
    ]
    env = dict(os.environ)
    env.pop("SBOM_EXTRA_EXCLUDE_GLOBS", None)
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=300)
    report = json.loads(out.read_text(encoding="utf-8")) if out.exists() else None
    return proc, report


def _all_text(proc) -> str:
    return (proc.stdout or "") + "\n" + (proc.stderr or "")


def _zip_bytes(members: dict[str, bytes], compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _tar_gz_bytes(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _tar_xz_bytes(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:xz") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _ar_bytes(members: dict[str, bytes]) -> bytes:
    out = [b"!<arch>\n"]
    for name, data in members.items():
        hdr = f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(data):<10}".encode("ascii") + b"`\n"
        assert len(hdr) == 60
        out.append(hdr)
        out.append(data)
        if len(data) % 2:
            out.append(b"\n")
    return b"".join(out)


def _der(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        ln = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + ln + content


def _seq(*parts: bytes) -> bytes:
    return _der(0x30, b"".join(parts))


def _int(v: int) -> bytes:
    return _der(0x02, v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big"))


def _oid(hexstr: str) -> bytes:
    return _der(0x06, bytes.fromhex(hexstr))


OID_DATA = "2A864886F70D010701"
OID_ENCRYPTED_DATA = "2A864886F70D010706"
OID_SHROUDED_KEY_BAG = "2A864886F70D010C0A0102"
OID_CERT_BAG = "2A864886F70D010C0A0103"
OID_RSA = "2A864886F70D010101"


def _pkcs12(bag_oid: str | None, encrypted: bool = False) -> bytes:
    if encrypted:
        ci = _seq(_oid(OID_ENCRYPTED_DATA), _der(0xA0, _seq(_int(0), _der(0x04, b"TESTONLY" * 8))))
    else:
        bag = _seq(_oid(bag_oid or OID_CERT_BAG), _der(0xA0, _seq(_der(0x04, b"TESTONLY" * 8))))
        ci = _seq(_oid(OID_DATA), _der(0xA0, _der(0x04, _seq(bag))))
    auth_safe = _seq(ci)
    mac = _seq(_seq(_seq(_oid("2B0E03021A"), _der(0x05, b"")), _der(0x04, b"\x00" * 20)), _der(0x04, b"S" * 8), _int(2048))
    return _seq(_int(3), _seq(_oid(OID_DATA), _der(0xA0, _der(0x04, auth_safe))), mac)


def _jks(entries: list[int], magic: bytes = b"\xfe\xed\xfe\xed") -> bytes:
    out = [magic, struct.pack(">II", 2, len(entries))]
    for idx, tag in enumerate(entries):
        alias = f"alias{idx}".encode("ascii")
        out.append(struct.pack(">I", tag))
        out.append(struct.pack(">H", len(alias)) + alias)
        out.append(struct.pack(">Q", 0))
        if tag == 1:
            key = b"TESTONLY-PROTECTED-KEY" * 4
            out.append(struct.pack(">I", len(key)) + key)
            out.append(struct.pack(">I", 0))
        elif tag == 2:
            out.append(struct.pack(">H", 5) + b"X.509")
            cert = b"TESTONLY-CERT" * 4
            out.append(struct.pack(">I", len(cert)) + cert)
    out.append(b"\x00" * 20)
    return b"".join(out)


def _snk_private() -> bytes:
    # PRIVATEKEYBLOB: bType=7, bVersion=2, reserved, aiKeyAlg=CALG_RSA_SIGN, then RSAPUBKEY magic "RSA2"
    return b"\x07\x02\x00\x00\x00\x24\x00\x00RSA2" + struct.pack("<II", 1024, 65537) + b"\x11" * 300


def _snk_public() -> bytes:
    blob = b"\x06\x02\x00\x00\x00\x24\x00\x00RSA1" + struct.pack("<II", 1024, 65537) + b"\x22" * 128
    return struct.pack("<III", 0x2400, 0x8004, len(blob)) + blob


# ---------------------------------------------------------------------------------------------
# CR-H01: Legacy-Dateien unabhaengig vom Ablageort
# ---------------------------------------------------------------------------------------------


def test_h01_legacy_dll_copied_to_bin_is_found(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "dist" / "bin").mkdir()
    (repo / "dist" / "bin" / "obsolete_sdk.dll").write_bytes(LEGACY_DLL)
    proc, report = _run(repo)
    assert proc.returncode == 1, _all_text(proc)
    assert "bin/obsolete_sdk.dll" in report["leaked_legacy_files"], report
    ev = {e["file"]: e for e in report["leaked_legacy_evidence"]}["bin/obsolete_sdk.dll"]
    assert any(x.startswith("content_hash:") for x in ev["evidence"]), ev
    assert "filename" in ev["evidence"], ev


def test_h01_renamed_legacy_dll_is_found_by_content_hash(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "dist" / "plugins").mkdir()
    (repo / "dist" / "plugins" / "renamed_helper.dll").write_bytes(LEGACY_DLL)
    proc, report = _run(repo)
    assert proc.returncode == 1, _all_text(proc)
    ev = {e["file"]: e for e in report["leaked_legacy_evidence"]}["plugins/renamed_helper.dll"]
    assert ev["evidence"] == ["content_hash:legacy/v1_archived/obsolete_sdk.dll"], ev


def test_h01_rebuilt_legacy_name_is_a_finding_unless_allowed(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "dist" / "obsolete_sdk.dll").write_bytes(b"MZ rebuilt with other bytes TESTONLY")
    proc, report = _run(repo)
    assert proc.returncode == 1, _all_text(proc)
    assert "obsolete_sdk.dll" in report["leaked_legacy_files"]
    proc2, report2 = _run(repo, "--allow-legacy-name-only")
    assert proc2.returncode == 0, _all_text(proc2)
    assert report2["status"] == "pass"
    assert [w["file"] for w in report2["legacy_name_only_allowed"]] == ["obsolete_sdk.dll"]
    assert "SHIP_HYGIENE_LEGACY_NAME_ONLY_ALLOWED: obsolete_sdk.dll" in _all_text(proc2)


def test_h01_allow_name_only_never_hides_a_content_match(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "dist" / "obsolete_sdk.dll").write_bytes(LEGACY_DLL)
    proc, report = _run(repo, "--allow-legacy-name-only")
    assert proc.returncode == 1, _all_text(proc)
    assert "obsolete_sdk.dll" in report["leaked_legacy_files"]


def test_h01_names_and_content_shared_with_product_files_are_not_findings(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "dist" / "README.md").write_text("product readme TESTONLY\n", encoding="utf-8")
    (repo / "dist" / "LICENSE").write_text("Same license text TESTONLY\n", encoding="utf-8")
    proc, report = _run(repo)
    assert proc.returncode == 0, _all_text(proc)
    ref = report["legacy_reference"]
    assert ref["status"] == "ok" and ref["legacy_files"] == 3, ref
    assert ref["names_shared_with_product_files"] == 2, ref
    assert ref["content_shared_with_product_files"] == 1, ref


def test_h01_copy_in_build_output_does_not_make_the_name_ambiguous(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "build" / "bin").mkdir(parents=True)
    (repo / "build" / "bin" / "obsolete_sdk.dll").write_bytes(LEGACY_DLL)
    (repo / "dist" / "obsolete_sdk.dll").write_bytes(b"MZ rebuilt TESTONLY")
    (repo / "dist" / "x.dll").write_bytes(LEGACY_DLL)
    proc, report = _run(repo)
    assert proc.returncode == 1, _all_text(proc)
    assert {"obsolete_sdk.dll", "x.dll"} <= set(report["leaked_legacy_files"]), report


def test_h01_legacy_inside_archive_by_hash_and_by_inner_path(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "dist" / "bundle.zip").write_bytes(
        _zip_bytes({"lib/helper.dll": LEGACY_DLL, "legacy/v1_archived/notes.txt": b"old TESTONLY"})
    )
    proc, report = _run(repo)
    assert proc.returncode == 1, _all_text(proc)
    leaked = set(report["leaked_legacy_files"])
    assert "bundle.zip!lib/helper.dll" in leaked, report
    assert "bundle.zip!legacy/v1_archived/notes.txt" in leaked, report


def test_h01_legacy_paths_section_with_verify_not_shipped_is_checked(tmp_path: Path) -> None:
    manifest = _manifest(
        legacy_globs=(),
        extra={"legacy_paths": [{"glob": "legacy/v1_archived/**", "verify_not_shipped": True}, "old/**"]},
    )
    repo = _repo(tmp_path, manifest)
    (repo / "dist" / "renamed.dll").write_bytes(LEGACY_DLL)
    proc, report = _run(repo)
    assert proc.returncode == 1, _all_text(proc)
    assert "renamed.dll" in report["leaked_legacy_files"]
    assert report["legacy_reference"]["globs"] == ["legacy/v1_archived/**"]


def test_h01_unknown_repo_root_is_not_green(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    outside = tmp_path / "elsewhere" / "manifest.json"
    outside.parent.mkdir()
    outside.write_text(json.dumps(_manifest()), encoding="utf-8")
    proc, report = _run(repo, manifest=outside)
    assert proc.returncode == 2, _all_text(proc)
    assert report["status"] == "incomplete"
    assert report["legacy_reference"]["status"] == "unavailable"
    assert "FATAL_SHIP_HYGIENE_INCOMPLETE" in proc.stderr
    # explicit --repo-root makes it complete again
    proc2, report2 = _run(repo, "--repo-root", str(repo), manifest=outside)
    assert proc2.returncode == 0, _all_text(proc2)
    # no legacy globs: nothing to compare, no repo root needed
    outside.write_text(json.dumps(_manifest(legacy_globs=())), encoding="utf-8")
    proc3, report3 = _run(repo, manifest=outside)
    assert proc3.returncode == 0, _all_text(proc3)
    assert report3["legacy_reference"]["status"] == "no_legacy_globs"


def test_h01_missing_repo_root_is_rc2(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    proc, _ = _run(repo, "--repo-root", str(tmp_path / "nope"))
    assert proc.returncode == 2, _all_text(proc)
    assert "FATAL_" in proc.stderr and "Traceback" not in proc.stderr


# ---------------------------------------------------------------------------------------------
# CR-H02: private Schluessel am Inhalt
# ---------------------------------------------------------------------------------------------

KEY_CASES = {
    "id_rsa": _pem("OPENSSH PRIVATE KEY").encode(),
    "deploy_key": _pem("OPENSSH PRIVATE KEY").encode(),
    "server.pem": (CERT_PEM + _pem("RSA PRIVATE KEY")).encode(),
    "chain.crt": (CERT_PEM + CERT_PEM + _pem("EC PRIVATE KEY")).encode(),
    "conf.txt": ("config\n" * 200 + _pem("PRIVATE KEY")).encode(),
    "enc.bin": _pem("ENCRYPTED PRIVATE KEY").encode(),
    "dsa.dat": _pem("DSA PRIVATE KEY").encode(),
    "pgp.asc": _pem("PGP PRIVATE KEY BLOCK").encode(),
    "putty.dat": b"PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nTESTONLY\n",
    "ssh2.dat": b"---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\n" + b"TESTONLY" * 8 + b"\n---- END SSH2 ENCRYPTED PRIVATE KEY ----\n",
    "utf16.txt": ("notes\r\n" + _pem("RSA PRIVATE KEY")).encode("utf-16"),
    "utf16be.txt": _pem("PRIVATE KEY").encode("utf-16-be"),
    "signing.snk": _snk_private(),
    "renamed_snk.bin": _snk_private(),
    "store.jks": _jks([2, 1]),
    "store.jceks": _jks([3], magic=b"\xce\xce\xce\xce"),
    "app.keystore": _jks([1]),
    "renamed_store.dat": _jks([1]),
    "client.p12": _pkcs12(OID_SHROUDED_KEY_BAG),
    "client.pfx": _pkcs12(None, encrypted=True),
    "renamed_p12.bin": _pkcs12(OID_SHROUDED_KEY_BAG),
    "key.der": _seq(_int(0), _seq(_oid(OID_RSA), _der(0x05, b"")), _der(0x04, b"TESTONLYKEY" * 8)),
    "legacy.pvk": b"\x1e\xf1\xb5\xb0" + b"\x00" * 60,
    "renamed_pvk.bin": b"\x1e\xf1\xb5\xb0" + b"\x00" * 60,
    "plain.key": b"anything TESTONLY",
}


@pytest.mark.parametrize("name", sorted(KEY_CASES))
def test_h02_private_key_is_found(tmp_path: Path, name: str) -> None:
    repo = _repo(tmp_path)
    (repo / "dist" / "cfg").mkdir()
    (repo / "dist" / "cfg" / name).write_bytes(KEY_CASES[name])
    proc, report = _run(repo)
    assert proc.returncode == 1, _all_text(proc)
    assert f"cfg/{name}" in report["leaked_private_keys"], report


@pytest.mark.parametrize("offset", [512, 4 * 1024 * 1024 - 10, 1024 * 1024 - 7, 5 * 1024 * 1024 + 3])
def test_h02_key_anywhere_in_large_file_is_found(tmp_path: Path, offset: int) -> None:
    repo = _repo(tmp_path)
    data = bytearray(CERT_PEM.encode())
    data.extend(b"A" * (offset - len(data)))
    data.extend(_pem("RSA PRIVATE KEY").encode())
    data.extend(b"B" * 1000)
    (repo / "dist" / "bundle.pem").write_bytes(bytes(data))
    proc, report = _run(repo)
    assert proc.returncode == 1, _all_text(proc)
    assert "bundle.pem" in report["leaked_private_keys"]


NO_KEY_CASES = {
    "ca.pem": CERT_PEM.encode(),
    "pub.pem": _pem("PUBLIC KEY").encode(),
    "id_rsa.pub": b"ssh-ed25519 AAAATESTONLY user@example.invalid\n",
    "README.txt": b"Never ship a PRIVATE KEY or a BEGIN line in the docs.\n",
    "truststore.jks": _jks([2, 2]),
    "cacerts": _pkcs12(OID_CERT_BAG),
    "public.snk": _snk_public(),
}


@pytest.mark.parametrize("name", sorted(NO_KEY_CASES))
def test_h02_public_material_is_not_a_key_finding(tmp_path: Path, name: str) -> None:
    repo = _repo(tmp_path)
    (repo / "dist" / name).write_bytes(NO_KEY_CASES[name])
    proc, report = _run(repo)
    assert proc.returncode == 0, _all_text(proc)
    assert report["leaked_private_keys"] == []


def test_h02_trust_store_is_reported_as_such(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "dist" / "truststore.jks").write_bytes(_jks([2]))
    proc, report = _run(repo)
    assert proc.returncode == 0, _all_text(proc)
    assert report["trust_stores"] == [{"file": "truststore.jks", "format": "jks"}]


def test_h02_each_regular_file_is_read_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _repo(tmp_path)
    target = repo / "dist" / "gtest_like.exe"
    target.write_bytes(b"MZ" + b"\x00" * (3 * 1024 * 1024) + b"testing::Test")
    opened: list[str] = []
    real_open = builtins.open
    real_path_open = Path.open

    def counting_open(file, *a, **kw):
        if str(file).endswith("gtest_like.exe"):
            opened.append("open")
        return real_open(file, *a, **kw)

    def counting_path_open(self, *a, **kw):
        if self.name == "gtest_like.exe":
            opened.append("path.open")
        return real_path_open(self, *a, **kw)

    monkeypatch.setattr(builtins, "open", counting_open)
    monkeypatch.setattr(Path, "open", counting_path_open)
    monkeypatch.setattr(vsh, "resolve_tool", lambda _name, *_a, **_k: None)  # int3b: resolve_tool statt shutil.which
    report = vsh.check_dist_hygiene(repo / "dist", _manifest(), repo_root=repo)
    assert report["status"] == "fail" and report["leaked_excluded_deps"], report
    assert len(opened) == 1, opened


# ---------------------------------------------------------------------------------------------
# CR-H03: Archive am Inhalt, rekursiv, mit Grenzen
# ---------------------------------------------------------------------------------------------

KEY = _pem("OPENSSH PRIVATE KEY").encode()


@pytest.mark.parametrize(
    "name, payload, inner",
    [
        ("Pkg.1.0.0.nupkg", lambda: _zip_bytes({"lib/net8.0/signing.snk": _snk_private()}), "lib/net8.0/signing.snk"),
        ("app.jar", lambda: _zip_bytes({"META-INF/id_rsa": KEY}), "META-INF/id_rsa"),
        ("web.war", lambda: _zip_bytes({"WEB-INF/server.pem": CERT_PEM.encode() + KEY}), "WEB-INF/server.pem"),
        ("pkg-1.0-py3-none-any.whl", lambda: _zip_bytes({"pkg/k.txt": KEY}), "pkg/k.txt"),
        ("payload.bin", lambda: _zip_bytes({"secret.cfg": KEY}), "secret.cfg"),
        ("bundle.tar.gz", lambda: _tar_gz_bytes({"etc/key": KEY}), "bundle.tar!etc/key"),
        ("data.tar.xz", lambda: _tar_xz_bytes({"etc/key": KEY}), "data.tar!etc/key"),
        ("single.cfg.gz", lambda: gzip.compress(KEY), "single.cfg"),
        ("outer.zip", lambda: _zip_bytes({"inner/inner.zip": _zip_bytes({"deep/id_rsa": KEY})}), "inner/inner.zip!deep/id_rsa"),
        (
            "mixed.tgz",
            lambda: _tar_gz_bytes({"lib/plugin.jar": _zip_bytes({"keys/k.pem": KEY})}),
            "mixed.tar!lib/plugin.jar!keys/k.pem",
        ),
        ("pkg.deb", lambda: _ar_bytes({"debian-binary": b"2.0\n", "data.tar.xz": _tar_xz_bytes({"opt/k": KEY})}), "data.tar.xz!data.tar!opt/k"),
    ],
)
def test_h03_key_inside_archive_is_found(tmp_path: Path, name: str, payload, inner: str) -> None:
    repo = _repo(tmp_path)
    (repo / "dist" / name).write_bytes(payload())
    proc, report = _run(repo)
    assert proc.returncode == 1, _all_text(proc)
    assert f"{name}!{inner}" in report["leaked_private_keys"], report["leaked_private_keys"]
    assert report["files_unchecked"] == [], report["files_unchecked"]


@pytest.mark.parametrize(
    "name, payload, reason",
    [
        ("tools.7z", SEVEN_Z_MIN, "7z"),
        ("renamed7z.dat", SEVEN_Z_MIN, "7z"),
        ("old.rar", RAR5_MIN, "rar"),
        ("setup.cab", CAB_MIN, "cab"),
        ("broken.zip", b"PK\x03\x04" + b"\x00" * 64, "zip"),
    ],
)
def test_h03_unopenable_container_is_not_checked_and_not_green(tmp_path: Path, name: str, payload: bytes, reason: str) -> None:
    repo = _repo(tmp_path)
    (repo / "dist" / name).write_bytes(payload)
    proc, report = _run(repo)
    assert proc.returncode == 2, _all_text(proc)
    assert report["status"] == "incomplete"
    assert [u["file"] for u in report["files_unchecked"]] == [name], report["files_unchecked"]
    assert reason in report["files_unchecked"][0]["reason"]
    assert "FATAL_SHIP_HYGIENE_INCOMPLETE" in proc.stderr
    assert f"SHIP_HYGIENE_UNCHECKED: {name}:" in proc.stderr


def test_h03_msi_is_not_checked(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    head = bytearray(1024)
    head[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    head[0x1E:0x20] = struct.pack("<H", 9)
    head[0x30:0x34] = struct.pack("<I", 0)
    head[512 + 0x50 : 512 + 0x60] = b"\x84\x10\x0c\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
    (repo / "dist" / "setup.bin").write_bytes(bytes(head))
    proc, report = _run(repo)
    assert proc.returncode == 2, _all_text(proc)
    assert "msi" in report["files_unchecked"][0]["reason"]


def test_h03_finding_wins_over_unchecked(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "dist" / "tools.7z").write_bytes(SEVEN_Z_MIN)
    (repo / "dist" / "id_rsa").write_bytes(KEY)
    proc, report = _run(repo)
    assert proc.returncode == 1, _all_text(proc)
    assert report["status"] == "fail" and report["files_unchecked"], report


def test_h03_encrypted_member_is_not_checked(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    data = bytearray(_zip_bytes({"plain.txt": b"ok", "secret.bin": b"pretend-encrypted TESTONLY"}, zipfile.ZIP_STORED))
    # zipfile clears flag_bits on write: set the "encrypted" bit in the local and the central header
    for sig, flag_off, len_off, name_off in ((b"PK\x03\x04", 6, 26, 30), (b"PK\x01\x02", 8, 28, 46)):
        pos = data.find(sig)
        while pos >= 0:
            (nlen,) = struct.unpack_from("<H", data, pos + len_off)
            if bytes(data[pos + name_off : pos + name_off + nlen]) == b"secret.bin":
                data[pos + flag_off] |= 0x1
            pos = data.find(sig, pos + 4)
    assert zipfile.ZipFile(io.BytesIO(bytes(data))).getinfo("secret.bin").flag_bits & 0x1
    (repo / "dist" / "enc.zip").write_bytes(bytes(data))
    proc, report = _run(repo)
    assert proc.returncode == 2, _all_text(proc)
    assert [u["file"] for u in report["files_unchecked"]] == ["enc.zip!secret.bin"]
    assert report["files_unchecked"][0]["reason"].startswith("encrypted archive member"), report["files_unchecked"]


def test_h03_zip_bomb_stops_at_byte_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _repo(tmp_path)
    inner = _zip_bytes({"zeros.bin": b"\x00" * (40 * 1024 * 1024)})
    (repo / "dist" / "bomb.zip").write_bytes(_zip_bytes({f"z{i}.zip": inner for i in range(4)}))
    monkeypatch.setattr(vsh, "_MAX_TREE_BYTES", 64 * 1024 * 1024)
    report = vsh.check_dist_hygiene(repo / "dist", _manifest(), repo_root=repo)
    assert report["status"] == "incomplete", report
    assert any(u["file"] == "bomb.zip" and "limit" in u["reason"] for u in report["files_unchecked"]), report


def test_h03_member_count_and_depth_limits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _repo(tmp_path)
    (repo / "dist" / "many.zip").write_bytes(_zip_bytes({f"f{i}.txt": b"x" for i in range(20)}))
    nested = _zip_bytes({"id_rsa": KEY})
    for _ in range(6):
        nested = _zip_bytes({"n.zip": nested})
    (repo / "dist" / "deep.zip").write_bytes(nested)
    monkeypatch.setattr(vsh, "_MAX_TREE_MEMBERS", 10)
    monkeypatch.setattr(vsh, "_MAX_DEPTH", 3)
    report = vsh.check_dist_hygiene(repo / "dist", _manifest(), repo_root=repo)
    reasons = {u["file"]: u["reason"] for u in report["files_unchecked"]}
    assert "limit" in reasons.get("many.zip", ""), reasons
    assert any(f.startswith("deep.zip!") and "depth" in r for f, r in reasons.items()), reasons
    assert report["status"] == "incomplete"
    assert report["files_checked"] < report["files_total"]


def test_h03_zip_slip_names_are_read_in_memory_only(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "dist" / "slip.zip").write_bytes(_zip_bytes({"../../escaped_id_rsa": KEY, "/abs/evil.key": b"x"}))
    before = sorted(p.name for p in tmp_path.rglob("*"))
    proc, report = _run(repo)
    after = sorted(p.name for p in tmp_path.rglob("*") if p.name != "ship_check.json")
    assert proc.returncode == 1, _all_text(proc)
    assert "escaped_id_rsa" not in after and "evil.key" not in after
    assert set(after) <= set(before) | {"ship_check.json"}
    assert any(k.endswith("escaped_id_rsa") for k in report["leaked_private_keys"])
    assert any(k.endswith("evil.key") for k in report["leaked_private_keys"])


def test_h03_gtest_inside_nested_archive_is_found(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "dist" / "pkg.nupkg").write_bytes(
        _zip_bytes({"runtimes/win/native/runner.dll": b"MZ....::testing::InitGoogleTest...."})
    )
    proc, report = _run(repo)
    assert proc.returncode == 1, _all_text(proc)
    assert any(d["file"] == "pkg.nupkg!runtimes/win/native/runner.dll" for d in report["leaked_excluded_deps"])


# ---------------------------------------------------------------------------------------------
# Abdeckung, leeres/fehlendes dist, Ausgabe
# ---------------------------------------------------------------------------------------------


def test_cov_output_names_n_of_m(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "dist" / "lib.zip").write_bytes(_zip_bytes({"a.txt": b"a", "b.txt": b"b"}))
    proc, report = _run(repo)
    assert proc.returncode == 0, _all_text(proc)
    assert report["files_total"] == 4 and report["files_checked"] == 4, report
    assert "SHIP_HYGIENE_COVERAGE: 4 of 4 files checked (2 dist files, 2 archive members), 0 not checked" in proc.stdout
    assert "inspected_files=4" in proc.stdout


def test_cov_missing_dist_is_rc2(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    for flag in ([], ["--allow-empty-dist"]):
        proc, report = _run(repo, *flag, dist=tmp_path / "does_not_exist")
        assert proc.returncode == 2, _all_text(proc)
        assert "FATAL_NOTHING_VERIFIED" in proc.stderr and "Traceback" not in proc.stderr
        assert report["status"] == "error"


def test_cov_empty_dist_is_rc2_unless_allowed(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    empty = tmp_path / "empty_dist"
    empty.mkdir()
    proc, report = _run(repo, dist=empty)
    assert proc.returncode == 2, _all_text(proc)
    assert "FATAL_NOTHING_VERIFIED" in proc.stderr and "0 files" in proc.stderr
    assert report["status"] == "error"
    proc2, report2 = _run(repo, "--allow-empty-dist", dist=empty)
    assert proc2.returncode == 0, _all_text(proc2)
    assert "0 of 0 files checked" in proc2.stdout and "--allow-empty-dist" in proc2.stdout
    assert report2["empty_dist_allowed"] is True


def test_cov_unreadable_manifest_is_rc2(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / ".sbom" / "manifest.json").write_text("{not json", encoding="utf-8")
    proc, _ = _run(repo)
    assert proc.returncode == 2, _all_text(proc)
    assert "FATAL_" in proc.stderr and "Traceback" not in proc.stderr


def test_cov_non_ascii_names_do_not_break_output(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    name = "werkzeug_" + chr(0x4E2D) + chr(0x00E4) + ".7z"
    (repo / "dist" / name).write_bytes(SEVEN_Z_MIN)
    proc, report = _run(repo, env_extra={"PYTHONIOENCODING": "cp1252"})
    assert proc.returncode == 2, _all_text(proc)
    assert "Traceback" not in proc.stderr
    assert report["files_unchecked"][0]["file"] == name
    assert all(ord(c) < 128 for c in proc.stdout + proc.stderr)


@pytest.mark.skipif(os.name != "nt", reason="junctions are Windows-only")
def test_cov_linked_directory_in_dist_is_not_followed_and_not_green(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    target = tmp_path / "outside"
    target.mkdir()
    (target / "id_rsa").write_bytes(KEY)
    link = repo / "dist" / "linked"
    res = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True)
    if res.returncode != 0:
        pytest.skip(f"mklink /J failed: {res.stdout!r} {res.stderr!r}")
    try:
        proc, report = _run(repo)
        assert proc.returncode == 2, _all_text(proc)
        assert [u["file"] for u in report["files_unchecked"]] == ["linked"], report
    finally:
        os.rmdir(link)


def test_h02_ssh_key_name_without_recognizable_content_is_found(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "dist" / "id_ed25519").write_bytes(b"\x00\x01binary-looking TESTONLY")
    proc, report = _run(repo)
    assert proc.returncode == 1, _all_text(proc)
    assert report["private_key_evidence"] == [{"file": "id_ed25519", "evidence": ["filename"]}]


def test_h03_key_reported_at_member_not_twice_but_container_metadata_counts(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo("etc/id_rsa")
        info.size = len(KEY)
        tf.addfile(info, io.BytesIO(KEY))
    (repo / "dist" / "plain.tar").write_bytes(buf.getvalue())
    cbuf = io.BytesIO()
    with zipfile.ZipFile(cbuf, "w") as zf:
        zf.writestr("readme.txt", b"nothing here")
        zf.comment = KEY
    (repo / "dist" / "comment.zip").write_bytes(cbuf.getvalue())
    proc, report = _run(repo)
    assert proc.returncode == 1, _all_text(proc)
    assert sorted(report["leaked_private_keys"]) == ["comment.zip", "plain.tar!etc/id_rsa"], report["leaked_private_keys"]


def _first_scan_boundary() -> int:
    """Byte offset at which the scanner first scans a block (head read + whole read chunks)."""
    pos = vsh._HEAD_BYTES
    while pos < vsh._SCAN_BLOCK:
        pos += vsh._IO_CHUNK
    return pos


@pytest.mark.parametrize("enc", ["ascii", "utf-16-le"])
@pytest.mark.parametrize("before", [3, 11, 25])
def test_h02_key_header_across_the_scan_block_boundary_is_found(tmp_path: Path, enc: str, before: int) -> None:
    repo = _repo(tmp_path)
    marker = "-----BEGIN RSA PRIVATE KEY-----".encode(enc)
    start = _first_scan_boundary() - before * (2 if enc != "ascii" else 1)
    # Nachbesserung 30.11. (G2-hygiene-05): ein Kopf zaehlt nur mit Schluesselkoerper (in derselben Kodierung)
    data = b"A" * start + marker + ("\n" + "TESTONLY" * 8 + "\n" + "B" * 64 + "\n").encode(enc)
    (repo / "dist" / "blob.dat").write_bytes(data)
    report = vsh.check_dist_hygiene(repo / "dist", _manifest(), repo_root=repo)
    assert "blob.dat" in report["leaked_private_keys"], report["private_key_evidence"]


def test_h02_keystore_evidence_names_the_private_key_entry(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "dist" / "a.dat").write_bytes(_jks([2, 1]))
    (repo / "dist" / "b.dat").write_bytes(_pkcs12(OID_SHROUDED_KEY_BAG))
    (repo / "dist" / "c.pfx").write_bytes(_pkcs12(None, encrypted=True))
    report = vsh.check_dist_hygiene(repo / "dist", _manifest(), repo_root=repo)
    ev = {e["file"]: e["evidence"] for e in report["private_key_evidence"]}
    assert ev == {
        "a.dat": ["jks_private_key_entry"],
        "b.dat": ["pkcs12_private_key_entry"],
        "c.pfx": ["file_extension", "pkcs12_cannot_rule_out_private_key"],
    }, ev


def test_perf_tool_lookup_once_per_run_not_per_binary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _repo(tmp_path)
    for i in range(20):
        (repo / "dist" / f"lib{i}.dll").write_bytes(b"MZ clean TESTONLY %d" % i)
    calls: list[str] = []
    monkeypatch.setattr(vsh, "resolve_tool", lambda name, *_a, **_k: calls.append(name))  # int3b: resolve_tool statt shutil.which
    report = vsh.check_dist_hygiene(repo / "dist", _manifest(), repo_root=repo)
    assert report["status"] == "pass", report
    # Nachbesserung 30.11. (G2-hygiene-04): git wird einmal je Lauf gesucht (Eigentuemerfrage), dumpbin einmal
    assert sorted(calls) == ["dumpbin", "git"], calls
