"""Offene Punkte 2026-11-29, Bereich lfs: CR-H04, CR-H05, CR-H06 (Review 2026-11-28).

CR-H04  scan_lfs_and_staging.py / detect_vendored_headers.py: a missing or unreadable --repo-root, --staging-dir,
        --vendor-dir (or --manifest / --git-checkouts-json) is exit 2 FATAL_NOTHING_VERIFIED and writes nothing.
        Every run names how many files it looked at ("N of M files checked"). An existing input in which 0 files
        were checked is exit 2 unless --allow-empty. 0 components after a real check is exit 0 (checked, nothing
        found) and the zero says what it refers to.
CR-H05  The repository scan records checked-in binaries by content; LFS detection also reads .gitattributes
        (filter=lfs) and, with git and a repository, `git check-attr` / `git lfs ls-files`. Missing git or no
        repository is reported, never silently less. An LFS pointer without checked-out content carries no hash
        (a hash is always computed over the file that lies there) and is marked "content not checked".
CR-H06  The staging scan recognises binaries by content (PE/MZ, ELF, Mach-O incl. fat, ar, Java class, JAR,
        WebAssembly, archives) plus extensions, also without or with a misleading extension and for .so.1.2.3.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import detect_vendored_headers as dvh  # noqa: E402
import scan_lfs_and_staging as sls  # noqa: E402

FATAL = "FATAL_NOTHING_VERIFIED"
PTR_OID = "b" * 64
PTR = f"version https://git-lfs.github.com/spec/v1\noid sha256:{PTR_OID}\nsize 4242\n"


def _run(script: str, *args: str, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPTS_DIR / script), *args],
        capture_output=True, text=True, timeout=300, env=env,
    )


def _bom(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _prop(item: dict, name: str):
    for p in item.get("properties", []):
        if p.get("name") == name:
            return p.get("value")
    return None


def _by_file(bom: dict) -> dict[str, dict]:
    """Map the basename of bsi:component:filename to its component."""
    out: dict[str, dict] = {}
    for c in bom["components"]:
        fn = _prop(c, "bsi:component:filename") or ""
        out[fn.rsplit("/", 1)[-1]] = c
    return out


def _sha512(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()


def _jar_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nImplementation-Version: 4.5.6\n")
        zf.writestr("org/example/A.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x34")
    return buf.getvalue()


def _real_pe() -> bytes:
    hdr = bytearray(b"MZ" + b"\x90\x00" * 29)  # 60 bytes DOS header
    hdr += (0x40).to_bytes(4, "little")  # e_lfanew -> 0x40
    hdr += b"PE\x00\x00" + b"\x64\x86" + b"\x00" * 60
    return bytes(hdr)


# Die 10 Testdateien des Reviews (dessen Probe), byte-gleich nachgebaut.
REVIEW_TEN: dict[str, bytes] = {
    "libfoo.so.1.2.3": b"\x7fELF" + b"\x00" * 60,
    "libbar.so": b"\x7fELF" + b"\x00" * 60,
    "toolchain": b"\x7fELF" + b"\x00" * 60,
    "native.pyd": b"MZ" + b"\x00" * 60,
    "driver.sys": b"MZ" + b"\x00" * 60,
    "plugin.dat": b"MZ" + b"\x00" * 60,
    "libz.a": b"!<arch>\n" + b"\x00" * 60,
    "zlib.lib": b"!<arch>\n" + b"\x00" * 60,
    "bundle.7z": b"7z\xbc\xaf\x27\x1c" + b"\x00" * 60,
    "foo-1.2.3.dll": b"MZ" + b"\x00" * 60,
}

# Weitere Formen aus dem Auftrag: Mach-O (auch Fat), Java class/JAR, WebAssembly, echte PE, irrefuehrende Endungen.
EXTRA_KINDS: dict[str, tuple[bytes, str]] = {
    "libmac.dylib": (b"\xcf\xfa\xed\xfe" + b"\x00" * 60, "macho"),
    "macho32.bundle": (b"\xfe\xed\xfa\xce" + b"\x00" * 60, "macho"),
    "universal": (b"\xca\xfe\xba\xbe\x00\x00\x00\x02" + b"\x00" * 56, "macho-fat"),
    "Main.class": (b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x00" * 56, "java-class"),
    "module.wasm": (b"\x00asm\x01\x00\x00\x00" + b"\x00" * 56, "wasm"),
    "module.bin": (b"\x00asm\x01\x00\x00\x00" + b"\x00" * 56, "wasm"),
    "app.jar": (_jar_bytes(), "jar"),
    "renamed-lib.dat": (_jar_bytes(), "jar"),
    "real.exe": (_real_pe(), "pe"),
    "real-pe.txt": (_real_pe(), "pe"),
    "elfobj.o": (b"\x7fELF\x02\x01\x01" + b"\x00" * 57, "elf"),
}

# Gegenkontrollen: duerfen NICHT als Binaerdatei erfasst werden.
NEGATIVES: dict[str, bytes] = {
    "readme.txt": b"MZ is just two letters at the start of a text line\n",
    "notes.md": b"# notes\n",
    "image.png": b"\x89PNG\r\n\x1a\n" + b"\x00" * 40,
    "data.json": b'{"a": 1}\n',
}


def _no_git(monkeypatch) -> None:
    monkeypatch.setattr(sls, "_find_git", lambda: None, raising=False)


# --------------------------------------------------------------------------------------------- CR-H04 scan_lfs


def test_h04_lfs_missing_repo_root_is_exit2(tmp_path: Path) -> None:
    out = tmp_path / "out.cdx.json"
    p = _run("scan_lfs_and_staging.py", "--repo-root", str(tmp_path / "nix"), "--out", str(out))
    assert p.returncode == 2, (p.returncode, p.stdout, p.stderr)
    assert FATAL in p.stderr and "INPUT_MISSING" in p.stderr and "--repo-root" in p.stderr
    assert not out.exists(), "no SBOM may be written for a missing input"


def test_h04_lfs_missing_staging_dir_is_exit2_even_with_existing_repo(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.txt").write_text("x", encoding="utf-8")
    out = tmp_path / "out.cdx.json"
    p = _run("scan_lfs_and_staging.py", "--repo-root", str(repo), "--staging-dir", str(tmp_path / "nix"),
             "--out", str(out), "--allow-empty")
    assert p.returncode == 2, (p.returncode, p.stdout, p.stderr)
    assert "INPUT_MISSING" in p.stderr and "--staging-dir" in p.stderr
    assert not out.exists()


def test_h04_lfs_repo_root_is_a_file_is_exit2(tmp_path: Path) -> None:
    f = tmp_path / "file.txt"
    f.write_text("x", encoding="utf-8")
    out = tmp_path / "out.cdx.json"
    p = _run("scan_lfs_and_staging.py", "--repo-root", str(f), "--out", str(out))
    assert p.returncode == 2, (p.returncode, p.stdout, p.stderr)
    assert "INPUT_NOT_A_DIRECTORY" in p.stderr
    assert not out.exists()


@pytest.mark.parametrize("flag", ["--manifest", "--git-checkouts-json"])
def test_h04_lfs_missing_side_inputs_are_exit2(tmp_path: Path, flag: str) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "tool.dll").write_bytes(b"MZ" + b"\x00" * 60)
    out = tmp_path / "out.cdx.json"
    p = _run("scan_lfs_and_staging.py", "--repo-root", str(repo), flag, str(tmp_path / "nix.json"), "--out", str(out))
    assert p.returncode == 2, (p.returncode, p.stdout, p.stderr[-400:])
    assert FATAL in p.stderr and flag in p.stderr
    assert "INPUT_MISSING" in p.stderr, p.stderr  # fehlend ist nicht dasselbe wie unlesbar
    assert "Traceback" not in p.stderr
    assert not out.exists()


def test_h04_lfs_empty_existing_dir_needs_allow_empty(tmp_path: Path) -> None:
    st = tmp_path / "staging"
    st.mkdir()
    out = tmp_path / "out.cdx.json"
    p = _run("scan_lfs_and_staging.py", "--staging-dir", str(st), "--out", str(out))
    assert p.returncode == 2, (p.returncode, p.stdout, p.stderr)
    assert "NOTHING_SCANNED" in p.stderr and "0 of 0 files checked" in p.stderr
    assert not out.exists()

    p2 = _run("scan_lfs_and_staging.py", "--staging-dir", str(st), "--out", str(out), "--allow-empty")
    assert p2.returncode == 0, (p2.returncode, p2.stdout, p2.stderr)
    assert "WARNING" in p2.stderr and "--allow-empty" in p2.stderr
    assert _bom(out)["components"] == []
    assert "0 of 0 files checked" in p2.stdout


def test_h04_lfs_zero_components_after_real_check_is_exit0_and_counted(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    for i in range(3):
        (repo / "src" / f"m{i}.c").write_text("int x;\n", encoding="utf-8")
    out = tmp_path / "out.cdx.json"
    p = _run("scan_lfs_and_staging.py", "--repo-root", str(repo), "--out", str(out))
    assert p.returncode == 0, (p.returncode, p.stdout, p.stderr)
    assert "3 of 3 files checked" in p.stdout, p.stdout
    assert "components=0" in p.stdout
    bom = _bom(out)
    assert bom["components"] == []
    assert _prop(bom["metadata"], "sbomkit:scan:files_checked") == "3"
    assert _prop(bom["metadata"], "sbomkit:scan:files_seen") == "3"


def test_h04_lfs_all_files_excluded_is_nothing_scanned(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.dll").write_bytes(b"MZ" + b"\x00" * 60)
    man = tmp_path / "man.json"
    man.write_text(json.dumps({"exclude_paths": [{"glob": "**"}]}), encoding="utf-8")
    out = tmp_path / "out.cdx.json"
    p = _run("scan_lfs_and_staging.py", "--repo-root", str(repo), "--manifest", str(man), "--out", str(out))
    assert p.returncode == 2, (p.returncode, p.stdout, p.stderr)
    assert "0 of 1 files checked" in p.stderr and "excluded_by_glob=1" in p.stderr


def test_h04_lfs_library_api_rejects_missing_dirs(tmp_path: Path) -> None:
    with pytest.raises(sls.ScanInputError):
        sls.scan_to_cdx(staging_dirs=[tmp_path / "nix"])
    with pytest.raises(sls.ScanInputError):
        sls.scan_to_cdx(repo_root=tmp_path / "nix")


# --------------------------------------------------------------------------------------- CR-H04 vendored headers


def test_h04_vendored_missing_repo_root_is_exit2(tmp_path: Path) -> None:
    out = tmp_path / "v.json"
    p = _run("detect_vendored_headers.py", "--repo-root", str(tmp_path / "nix"), "--out-json", str(out))
    assert p.returncode == 2, (p.returncode, p.stdout, p.stderr)
    assert FATAL in p.stderr and "INPUT_MISSING" in p.stderr and "--repo-root" in p.stderr
    assert not out.exists()


def test_h04_vendored_missing_vendor_dir_is_exit2(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.c").write_text("int x;\n", encoding="utf-8")
    out = tmp_path / "v.json"
    p = _run("detect_vendored_headers.py", "--repo-root", str(repo), "--vendor-dir", str(tmp_path / "nix"),
             "--out-json", str(out))
    assert p.returncode == 2, (p.returncode, p.stdout, p.stderr)
    assert "INPUT_MISSING" in p.stderr and "--vendor-dir" in p.stderr
    assert not out.exists()


def test_h04_vendored_zero_detections_names_what_was_checked(tmp_path: Path) -> None:
    """Pipeline case (Invoke-SbomPipeline.ps1 / run_sbom_pipeline.sh -Auto): repo without vendored headers."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.c").write_text("int x;\n", encoding="utf-8")
    (repo / "src" / "zlib.h").write_text("/* no version macro */\n", encoding="utf-8")
    out = tmp_path / "v.json"
    cdx = tmp_path / "v.cdx.json"
    md = tmp_path / "v.md"
    p = _run("detect_vendored_headers.py", "--repo-root", str(repo), "--out-json", str(out), "--out-cdx", str(cdx),
             "--out-md", str(md))
    assert p.returncode == 0, (p.returncode, p.stdout, p.stderr)
    assert "2 of 2 files checked" in md.read_text(encoding="utf-8")
    assert "detected=0" in p.stdout
    assert "2 of 2 files checked" in p.stdout, p.stdout
    assert "1 of 1 header candidates read" in p.stdout, p.stdout
    summ = _bom(out)["summary"]
    assert summ["files_seen"] == 2 and summ["files_checked"] == 2
    assert summ["header_candidates"] == 1 and summ["header_candidates_read"] == 1
    assert _bom(cdx)["components"] == []


def test_h04_vendored_empty_dir_needs_allow_empty(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    out = tmp_path / "v.json"
    p = _run("detect_vendored_headers.py", "--repo-root", str(repo), "--out-json", str(out))
    assert p.returncode == 2, (p.returncode, p.stdout, p.stderr)
    assert "NOTHING_SCANNED" in p.stderr and "0 of 0 files checked" in p.stderr
    assert not out.exists()
    p2 = _run("detect_vendored_headers.py", "--repo-root", str(repo), "--out-json", str(out), "--allow-empty")
    assert p2.returncode == 0, (p2.returncode, p2.stdout, p2.stderr)
    assert "WARNING" in p2.stderr
    assert _bom(out)["summary"]["files_checked"] == 0


def test_h04_vendored_library_api_rejects_missing_dirs(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(dvh.ScanInputError):
        dvh.scan_vendored_headers(tmp_path / "nix")
    with pytest.raises(dvh.ScanInputError):
        dvh.scan_vendored_headers(repo, vendor_dirs=[tmp_path / "nix"])


# --------------------------------------------------------------------------------------------------- CR-H06


def test_h06_review_ten_staging_files_all_recognised(tmp_path: Path) -> None:
    st = tmp_path / "sdk"
    st.mkdir()
    for name, data in REVIEW_TEN.items():
        (st / name).write_bytes(data)
    bom = sls.scan_to_cdx(staging_dirs=[st])
    found = _by_file(bom)
    missing = sorted(set(REVIEW_TEN) - set(found))
    assert not missing, f"{len(REVIEW_TEN) - len(missing)} of {len(REVIEW_TEN)} recognised; missing: {missing}"
    for name, data in REVIEW_TEN.items():
        comp = found[name]
        assert comp["hashes"] == [{"alg": "SHA-512", "content": _sha512(data)}], name
        assert _prop(comp, "sbomkit:binary:detection") == "content", name
        assert _prop(comp, "bsi:component:executable") == ("non-executable" if name == "bundle.7z" else "executable")
    assert _prop(found["plugin.dat"], "sbomkit:binary:extension_mismatch") == "true"
    assert _prop(found["toolchain"], "sbomkit:binary:kind") == "elf"
    assert _prop(found["zlib.lib"], "sbomkit:binary:kind") == "ar"
    assert _prop(found["bundle.7z"], "bsi:component:archive") == "archive"
    so = found["libfoo.so.1.2.3"]
    assert (so["name"], so["version"]) == ("libfoo", "1.2.3")


def test_h06_review_ten_via_cli_reports_n_of_n(tmp_path: Path) -> None:
    st = tmp_path / "sdk"
    st.mkdir()
    for name, data in REVIEW_TEN.items():
        (st / name).write_bytes(data)
    out = tmp_path / "out.cdx.json"
    p = _run("scan_lfs_and_staging.py", "--staging-dir", str(st), "--out", str(out))
    assert p.returncode == 0, (p.returncode, p.stdout, p.stderr)
    assert "components=10" in p.stdout and "10 of 10 files checked" in p.stdout, p.stdout


def test_h06_more_kinds_misleading_extensions_and_negatives(tmp_path: Path) -> None:
    st = tmp_path / "sdk"
    st.mkdir()
    for name, (data, _kind) in EXTRA_KINDS.items():
        (st / name).write_bytes(data)
    for name, data in NEGATIVES.items():
        (st / name).write_bytes(data)
    bom = sls.scan_to_cdx(staging_dirs=[st])
    found = _by_file(bom)
    for name, (data, kind) in EXTRA_KINDS.items():
        assert name in found, f"{name} ({kind}) not recognised; found {sorted(found)}"
        assert _prop(found[name], "sbomkit:binary:kind") == kind, name
        assert found[name]["hashes"][0]["content"] == _sha512(data), name
    for name in NEGATIVES:
        assert name not in found, f"{name} must not be a binary component"
    assert _prop(found["renamed-lib.dat"], "sbomkit:binary:extension_mismatch") == "true"
    assert _prop(found["real-pe.txt"], "sbomkit:binary:extension_mismatch") == "true"
    assert found["app.jar"]["version"] == "4.5.6"
    # 11 Binaerdateien + 4 Gegenkontrollen: alle 15 angesehen
    assert _prop(bom["metadata"], "sbomkit:scan:files_checked") == str(len(EXTRA_KINDS) + len(NEGATIVES))


def test_h06_extension_only_is_captured_and_labelled(tmp_path: Path) -> None:
    st = tmp_path / "sdk"
    st.mkdir()
    (st / "libc.so").write_text("/* GNU ld script */\nGROUP ( /lib/libc.so.6 )\n", encoding="utf-8")
    (st / "corrupt-1.0.0.zip").write_bytes(b"definitely not a valid zip archive")
    bom = sls.scan_to_cdx(staging_dirs=[st])
    found = _by_file(bom)
    assert _prop(found["libc.so"], "sbomkit:binary:detection") == "extension-only"
    assert _prop(found["corrupt-1.0.0.zip"], "sbomkit:binary:detection") == "extension-only"
    assert _prop(found["corrupt-1.0.0.zip"], "staging:archive_warning")


# --------------------------------------------------------------------------------------------------- CR-H05


def _repo_without_git(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    for d in ("tools", "third_party/bin", "assets", "art", "src"):
        (repo / d).mkdir(parents=True)
    (repo / "tools" / "helper").write_bytes(b"\x7fELF" + b"\x00" * 200)
    (repo / "third_party" / "bin" / "vendor-2.0.1.dll").write_bytes(b"MZ" + b"\x00" * 3000)
    (repo / "assets" / "model.bin").write_text(PTR, encoding="utf-8")
    (repo / ".gitattributes").write_text("*.psd filter=lfs diff=lfs merge=lfs -text\n", encoding="utf-8")
    (repo / "art" / "logo.psd").write_bytes(b"8BPS" + b"\x01" * 100)
    (repo / "art" / "plain.psx").write_bytes(b"8BPS" + b"\x01" * 100)
    (repo / "src" / "main.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
    return repo


def test_h05_checked_in_binaries_by_content(tmp_path: Path, monkeypatch) -> None:
    _no_git(monkeypatch)
    repo = _repo_without_git(tmp_path)
    bom = sls.scan_to_cdx(repo_root=repo)
    found = _by_file(bom)
    for name in ("helper", "vendor-2.0.1.dll"):
        assert name in found, f"checked-in binary {name} missing; found {sorted(found)}"
        assert found[name]["hashes"][0] == {
            "alg": "SHA-512", "content": _sha512((repo / ("tools/helper" if name == "helper" else
                                                          "third_party/bin/vendor-2.0.1.dll")).read_bytes())}
    assert "main.c" not in found and "plain.psx" not in found


def test_h05_gitattributes_lfs_and_pointer_content_not_checked(tmp_path: Path, monkeypatch) -> None:
    _no_git(monkeypatch)
    repo = _repo_without_git(tmp_path)
    bom = sls.scan_to_cdx(repo_root=repo)
    found = _by_file(bom)
    logo = found.get("logo.psd")
    assert logo is not None, "file matched by .gitattributes filter=lfs must be recorded"
    assert _prop(logo, "git-lfs:tracked") == "true"
    assert "gitattributes" in (_prop(logo, "git-lfs:tracked_source") or "")
    assert _prop(logo, "git-lfs:content_checked") == "true"
    assert logo["hashes"] == [{"alg": "SHA-512", "content": _sha512((repo / "art" / "logo.psd").read_bytes())}]

    ptr = found["model.bin"]
    assert _prop(ptr, "git-lfs:content_checked") == "false"
    assert _prop(ptr, "git-lfs:oid") == f"sha256:{PTR_OID}"
    assert "hashes" not in ptr, "the oid is not a hash over the file lying there (the pointer)"
    assert _prop(bom["metadata"], "sbomkit:scan:git_status") == "git_not_found"
    assert _prop(bom["metadata"], "sbomkit:scan:lfs_content_not_checked") == "1"


def test_h05_cli_says_git_missing_and_content_not_checked(tmp_path: Path, monkeypatch, capsys) -> None:
    _no_git(monkeypatch)
    repo = _repo_without_git(tmp_path)
    out = tmp_path / "out.cdx.json"
    rc = sls.main(["--repo-root", str(repo), "--out", str(out)])
    cap = capsys.readouterr()
    assert rc == 0, cap.err
    assert "LFS_GIT_STATUS: git_not_found" in cap.out
    assert "LFS_CONTENT_NOT_CHECKED: 1" in cap.out


def _git_ok() -> bool:
    if not shutil.which("git"):
        return False
    return subprocess.run(["git", "lfs", "version"], capture_output=True).returncode == 0


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
                   check=True, capture_output=True)


@pytest.mark.skipif(not _git_ok(), reason="git with git-lfs not available")
def test_h05_real_git_repo_tracked_lfs_and_untracked(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "sub").mkdir(parents=True)
    _git(repo, "init", "-q")
    _git(repo, "lfs", "install", "--local")
    _git(repo, "lfs", "track", "*.bin")
    content = b"real lfs content\n"
    (repo / "sub" / "model.bin").write_bytes(content)
    (repo / "sub" / "pointer-only.bin").write_bytes(b"second lfs object\n")
    (repo / "tool.exe").write_bytes(b"MZ" + b"\x00" * 100)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "init")
    # nicht ausgecheckt nachbilden: Arbeitsbaum enthaelt nur den Pointer
    ptr = subprocess.run(["git", "-C", str(repo), "lfs", "pointer", "--file=sub/pointer-only.bin"],
                         capture_output=True, check=True).stdout
    (repo / "sub" / "pointer-only.bin").write_bytes(ptr)
    (repo / "out").mkdir()
    (repo / "out" / "untracked.dll").write_bytes(b"MZ" + b"\x00" * 100)
    # Gegenpruefung G2-hygiene-08 (30.11.): nur von git ignorierte, nicht versionierte Binaerdateien (Build-Ausgabe)
    # werden uebersprungen; nicht ignorierte nicht versionierte werden erfasst (test_nach2_lfs.py)
    (repo / ".git" / "info" / "exclude").write_text("out/\n", encoding="utf-8")

    bom = sls.scan_to_cdx(repo_root=repo)
    found = _by_file(bom)
    meta = bom["metadata"]
    assert _prop(meta, "sbomkit:scan:git_status") == "ok"
    model = found["model.bin"]
    assert _prop(model, "git-lfs:content_checked") == "true"
    assert _prop(model, "git-lfs:oid_match") == "true"
    assert model["hashes"][0]["content"] == _sha512(content)
    assert "git-lfs" in (_prop(model, "git-lfs:tracked_source") or "")
    assert "git-check-attr" in (_prop(model, "git-lfs:tracked_source") or "")
    po = found["pointer-only.bin"]
    assert _prop(po, "git-lfs:content_checked") == "false" and "hashes" not in po
    assert "git-lfs-ls-files" in (_prop(po, "git-lfs:tracked_source") or "")
    assert _prop(found["tool.exe"], "git:tracked") == "true"
    assert "untracked.dll" not in found
    assert _prop(meta, "sbomkit:scan:untracked_binaries") == "1"

    # --repo-root als Unterordner des Repos: git lfs ls-files nennt Pfade ab der Wurzel (Praefix "sub/")
    sub_bom = sls.scan_to_cdx(repo_root=repo / "sub")
    sub_found = _by_file(sub_bom)
    assert "git-lfs-ls-files" in (_prop(sub_found["model.bin"], "git-lfs:tracked_source") or "")
    assert _prop(sub_found["model.bin"], "git-lfs:oid_match") == "true"
    assert _prop(sub_found["model.bin"], "bsi:component:filename") == "model.bin"


@pytest.mark.skipif(not shutil.which("git"), reason="git not available")
def test_h05_not_a_repository_is_reported(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "plain"
    repo.mkdir()
    (repo / "x.dll").write_bytes(b"MZ" + b"\x00" * 60)
    env_ceiling = os.environ.get("GIT_CEILING_DIRECTORIES")
    os.environ["GIT_CEILING_DIRECTORIES"] = str(tmp_path)
    try:
        rc = sls.main(["--repo-root", str(repo), "--out", str(tmp_path / "o.json")])
    finally:
        if env_ceiling is None:
            os.environ.pop("GIT_CEILING_DIRECTORIES", None)
        else:
            os.environ["GIT_CEILING_DIRECTORIES"] = env_ceiling
    cap = capsys.readouterr()
    assert rc == 0, cap.err
    assert "LFS_GIT_STATUS: not_a_git_repository" in cap.out
    assert "x.dll" in _by_file(_bom(tmp_path / "o.json"))


# ------------------------------------------------------------------------------- Junction-/Link-Schleifen


def _mklink_junction(link: Path, target: Path) -> bool:
    if os.name != "nt":
        try:
            link.symlink_to(target, target_is_directory=True)
            return True
        except OSError:
            return False
    p = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True)
    return p.returncode == 0


def test_junction_loop_is_not_followed_in_both_scripts(tmp_path: Path, monkeypatch) -> None:
    _no_git(monkeypatch)
    repo = tmp_path / "repo"
    (repo / "bin").mkdir(parents=True)
    (repo / "bin" / "a.dll").write_bytes(b"MZ" + b"\x00" * 60)
    (repo / "bin" / "zlib.h").write_text('#define ZLIB_VERSION "1.3.1"\n', encoding="utf-8")
    loop = repo / "bin" / "loop"
    if not _mklink_junction(loop, repo):
        pytest.skip("cannot create junction/symlink")
    try:
        bom = sls.scan_to_cdx(repo_root=repo)
        assert [c["name"] for c in bom["components"]] == ["a"]
        assert _prop(bom["metadata"], "sbomkit:scan:links_not_followed") == "1"
        res = dvh.scan_vendored_headers(repo)
        assert res["summary"]["total_detected"] == 1
        assert res["summary"]["links_not_followed"] == 1
    finally:
        os.rmdir(loop) if os.name == "nt" else loop.unlink()
