"""E4 (decision 2026-12-02): msi (and the cab inside it) in the delivery folder.

(a) With 7-Zip (SBOMKIT_7ZIP / --sevenzip, else 7z/7zz/7za on PATH, never from the repository or dist; optional sha256
    pin): msi/cab are listed (paths, count, size checked first), extracted to a neutral work directory and every file is
    checked like an archive member, also an msi inside a zip. A failed extraction stays "not checked" (exit 2).
(b) Without it: waivers.unopened_containers names the container by file name AND sha256 (ticket, owner, review_date);
    a match is counted (SHIP_HYGIENE_DECLARED_UNOPENED, coverage, PASS line, gate report, run summary), a different
    sha256 or a passed review_date is exit 2, an undeclared unopened container stays exit 2.

Stand-in tests (a scripted 7-Zip) run everywhere; tests with the real 7-Zip skip with SKIP_NO_7ZIP.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
DEMO_REPO = KIT_ROOT / "examples" / "demo-polyglot-repo"
for p in (SCRIPTS_DIR, TESTS_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import e4_containers  # noqa: E402
import verify_ship_hygiene as vsh  # noqa: E402

HYGIENE = SCRIPTS_DIR / "verify_ship_hygiene.py"
STEP = SCRIPTS_DIR / "sbomkit_step.py"
CFB_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
KEY_PEM = ("-----BEGIN PRIVATE KEY-----\n"
           + "\n".join(base64.b64encode(bytes((i + j) % 256 for j in range(48))).decode() for i in range(0, 480, 48))
           + "\n-----END PRIVATE KEY-----\n").encode("ascii")
NEW_LINE_IDS = ("SHIP_HYGIENE_7ZIP", "SHIP_HYGIENE_7ZIP_UNPINNED", "SHIP_HYGIENE_DECLARED_UNOPENED",
                "SHIP_HYGIENE_DECLARED_ALSO_OPENED", "SHIP_HYGIENE_DECLARATION_MISMATCH",
                "SHIP_HYGIENE_DECLARATION_EXPIRED", "SHIP_HYGIENE_DECLARED_UNSIGNED", "SHIP_HYGIENE_DECLARATION_UNUSED",
                "SHIP_CHECK_DECLARED_UNOPENED")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _real_7zip() -> str | None:
    for cand in (os.environ.get("SBOMKIT_TEST_7ZIP", ""), *(shutil.which(n) or "" for n in ("7z", "7zz")),
                 r"C:\Program Files\7-Zip\7z.exe"):
        if cand and Path(cand).is_file():
            return str(Path(cand).resolve())
    return None


def _need_7zip() -> str:
    found = _real_7zip()
    if not found:
        pytest.skip("SKIP_NO_7ZIP: no 7-Zip (SBOMKIT_TEST_7ZIP, 7z/7zz on PATH, C:\\Program Files\\7-Zip\\7z.exe)")
    return found


# ---------------------------------------------------------------------------------------------
# 7-Zip stand-in: reads a JSON spec from the "container" it is given (after the CFB magic) and lists/extracts it
# ---------------------------------------------------------------------------------------------

STAND_IN_PY = r'''
import json, os, sys, time
log = os.environ.get("FAKE7Z_LOG")
if log:
    with open(log, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(sys.argv[1:]) + "\n")
args = sys.argv[1:]
if not args:
    print("\n7-Zip 99.01 (x64) : stand-in for the kit tests\n\nUsage: 7z <command> [<switches>...] <archive_name>")
    sys.exit(0)
archive = args[-1]
data = open(archive, "rb").read()
at = data.find(b"FAKE7Z")
spec = json.loads(data[at + 6:].decode("utf-8")) if at >= 0 else {"mode": "cannot_open"}
mode = spec.get("mode", "ok")
files = spec.get("files", {})
if mode == "sleep":
    time.sleep(5)
if mode == "cannot_open":
    print("ERROR: " + archive + "\nOpen ERROR: Can not open the file as [Compound] archive")
    sys.exit(2)
if mode == "list_fails" and args[0] == "l":
    print("ERROR: " + archive + "\nERRORS:\nHeaders Error")
    sys.exit(2)
if args[0] == "l":
    print("7-Zip 99.01\n\n--\nPath = " + archive + "\nType = Compound\n\n----------")
    for idx, (name, text) in enumerate(files.items()):
        print("Path = " + name)
        print("Size = " + str(len(text.encode("utf-8"))))
        print("Attributes = A")
        if mode == "link" and idx == 0:
            print("Symbolic Link = ../outside")
        print("")
    sys.exit(0)
if args[0] == "x":
    out = next(a[2:] for a in args if a.startswith("-o"))
    if mode == "extract_fails":
        print("ERROR: Data Error : " + next(iter(files)))
        sys.exit(2)
    for name, text in files.items():
        target = os.path.join(out, name)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as fh:
            fh.write(text.encode("utf-8"))
    if mode == "extra_file":
        with open(os.path.join(out, "not_listed.txt"), "wb") as fh:
            fh.write(b"written but not listed")
    sys.exit(0)
sys.exit(7)
'''


def _stand_in(tmp: Path) -> tuple[str, Path]:
    d = tmp / "tools7z"
    d.mkdir(parents=True, exist_ok=True)
    script = d / "fake7z.py"
    script.write_text(STAND_IN_PY, encoding="utf-8")
    log = tmp / "fake7z.log"
    if os.name == "nt":
        exe = d / "7z.cmd"
        exe.write_text(f'@"{sys.executable}" "{script}" %*\r\n', encoding="ascii")
    else:
        exe = d / "7z"
        exe.write_bytes(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n'.encode("utf-8"))
        os.chmod(exe, 0o755)
    return str(exe), log


def _fake_msi(files: dict[str, str], mode: str = "ok") -> bytes:
    return CFB_MAGIC + b"\0" * 56 + b"FAKE7Z" + json.dumps({"mode": mode, "files": files}).encode("utf-8")


def _manifest(tmp: Path, declarations: list[dict] | None = None) -> Path:
    m = json.loads((DEMO_REPO / ".sbom" / "manifest.json").read_text(encoding="utf-8"))
    if declarations is not None:
        m["waivers"]["unopened_containers"] = declarations
    path = tmp / "manifest.json"
    path.write_text(json.dumps(m, indent=1), encoding="utf-8")
    return path


def _env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("SBOMKIT_7ZIP", "FAKE7Z"))}
    env.update(extra)
    return env


def _hygiene(tmp: Path, dist: Path, manifest: Path, env: dict[str, str], *extra: str) -> tuple[subprocess.CompletedProcess, dict]:
    out = tmp / f"ship_{len(list(tmp.glob('ship_*.json')))}.json"
    cp = subprocess.run([sys.executable, str(STEP), str(HYGIENE), "--manifest", str(manifest), "--repo-root",
                         str(DEMO_REPO), "--dist-dir", str(dist), "--out", str(out), *extra],
                        capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=600,
                        stdin=subprocess.DEVNULL)
    report = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
    return cp, report


def _calls(log: Path) -> list[str]:
    return [json.loads(ln)[0] if json.loads(ln) else "banner" for ln in log.read_text(encoding="utf-8").splitlines()] \
        if log.is_file() else []


def _dist(tmp: Path, items: dict[str, bytes]) -> Path:
    dist = tmp / "dist"
    for rel, data in items.items():
        p = dist / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return dist


def _zip(entries: dict[str, bytes]) -> bytes:
    import io
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


# ---------------------------------------------------------------------------------------------
# 1. (a) opening with a 7-Zip stand-in: contents checked, recursion, lines, pin
# ---------------------------------------------------------------------------------------------

def test_e4_msi_contents_are_checked_with_7zip(tmp_path: Path) -> None:
    exe, log = _stand_in(tmp_path)
    msi = _fake_msi({"keys/server.key": KEY_PEM.decode(), "readme.txt": "hello\n"})
    dist = _dist(tmp_path, {"setup.msi": msi, "bundle.zip": _zip({"inner/setup.msi": msi}), "a.txt": b"plain\n"})
    cp, rep = _hygiene(tmp_path, dist, _manifest(tmp_path), _env(SBOMKIT_7ZIP=exe, FAKE7Z_LOG=str(log)))
    out = cp.stdout + cp.stderr
    # the key inside the msi (also inside the zip) is a finding: contents, not names, decide
    assert cp.returncode == 1, out
    assert sorted(rep["leaked_private_keys"]) == ["bundle.zip!inner/setup.msi!keys/server.key", "setup.msi!keys/server.key"]
    assert "SHIP_HYGIENE_7ZIP: 2 msi and 0 cab container(s) opened with 7-Zip 99.01 (" in cp.stdout, out
    assert "WARNING: SHIP_HYGIENE_7ZIP_UNPINNED: 7-Zip '" in cp.stderr, out
    assert rep["sevenzip"]["opened_msi"] == 2 and rep["sevenzip"]["source"] == "explicit"
    assert _calls(log).count("x") == 2 and _calls(log).count("l") == 2


def test_e4_clean_msi_passes_with_its_counter_and_a_pin(tmp_path: Path) -> None:
    exe, log = _stand_in(tmp_path)
    dist = _dist(tmp_path, {"setup.msi": _fake_msi({"bin/app.txt": "app\n"})})
    pin = _sha(Path(exe).read_bytes())
    cp, rep = _hygiene(tmp_path, dist, _manifest(tmp_path), _env(SBOMKIT_7ZIP=exe, SBOMKIT_7ZIP_SHA256=pin))
    assert cp.returncode == 0, cp.stdout + cp.stderr
    assert "1 msi and 0 cab container(s) opened with 7-Zip 99.01" in cp.stdout
    assert "SHIP_HYGIENE_PASS: " in cp.stdout and "; 1 msi and 0 cab container(s) opened with 7-Zip 99.01" in cp.stdout
    assert "SHIP_HYGIENE_7ZIP_UNPINNED" not in cp.stderr and rep["sevenzip"]["pinned"] is True
    assert rep["files_checked"] == rep["files_total"] == 2


@pytest.mark.parametrize("case", ["wrong_pin", "bad_pin", "missing_tool", "tool_in_dist"])
def test_e4_a_wrong_7zip_configuration_is_exit_2_never_a_silent_fallback(tmp_path: Path, case: str) -> None:
    exe, _log = _stand_in(tmp_path)
    dist = _dist(tmp_path, {"setup.msi": _fake_msi({"a.txt": "a\n"}), "b.txt": b"b\n"})
    env = {"wrong_pin": _env(SBOMKIT_7ZIP=exe, SBOMKIT_7ZIP_SHA256="a" * 64),
           "bad_pin": _env(SBOMKIT_7ZIP=exe, SBOMKIT_7ZIP_SHA256="xyz"),
           "missing_tool": _env(SBOMKIT_7ZIP=str(tmp_path / "nope" / "7z.exe")),
           "tool_in_dist": None}[case]
    if case == "tool_in_dist":
        inside = dist / "tools"
        shutil.copytree(Path(exe).parent, inside)
        env = _env(SBOMKIT_7ZIP=str(inside / Path(exe).name))
    cp, rep = _hygiene(tmp_path, dist, _manifest(tmp_path), env)
    assert cp.returncode == 2 and rep.get("status") == "error", cp.stdout + cp.stderr
    assert "FATAL_NOTHING_VERIFIED: 7-Zip: " in cp.stderr, cp.stderr


def test_e4_7zip_off_and_no_7zip_leave_msi_unopened_as_before(tmp_path: Path) -> None:
    exe, log = _stand_in(tmp_path)
    dist = _dist(tmp_path, {"setup.msi": _fake_msi({"a.txt": "a\n"})})
    rows = []
    for env in (_env(SBOMKIT_7ZIP="off", FAKE7Z_LOG=str(log), PATH=str(Path(exe).parent) + os.pathsep + os.environ["PATH"]),
                _env(PATH=os.pathsep.join(p for p in os.environ["PATH"].split(os.pathsep)
                                          if not any((Path(p) / n).exists() for n in ("7z.exe", "7z", "7zz", "7za"))))):
        cp, rep = _hygiene(tmp_path, dist, _manifest(tmp_path), env)
        rows.append((cp.returncode, rep["files_unchecked"][0]["reason"] if rep.get("files_unchecked") else None,
                     "SHIP_HYGIENE_7ZIP" in cp.stdout + cp.stderr))
        cp2, _rep = _hygiene(tmp_path, dist, _manifest(tmp_path), env, "--allow-unchecked-containers")
        rows.append((cp2.returncode, "SHIP_HYGIENE_UNCHECKED_ALLOWED: setup.msi: " in cp2.stdout, False))
    assert rows[0] == (2, vsh._UNSUPPORTED_REASON["msi"] + "; contents not checked", False), rows
    assert rows[1] == (0, True, False) and rows[2] == rows[0] and rows[3] == rows[1], rows
    assert _calls(log) == [], "SBOMKIT_7ZIP=off runs no 7-Zip, also one on PATH"


def test_e4_7zip_on_path_inside_the_repository_is_not_used(tmp_path: Path) -> None:
    exe, log = _stand_in(tmp_path)
    repo = tmp_path / "repo"
    shutil.copytree(DEMO_REPO, repo)
    shutil.copytree(Path(exe).parent, repo / "tools7z")
    dist = _dist(tmp_path, {"setup.msi": _fake_msi({"a.txt": "a\n"})})
    if shutil.which("7z") or shutil.which("7zz") or shutil.which("7za"):
        pytest.skip("SKIP_7ZIP_ON_PATH: a 7-Zip outside the repository is on PATH and would be used")
    out = tmp_path / "ship.json"
    cp = subprocess.run([sys.executable, str(STEP), str(HYGIENE), "--manifest", str(repo / ".sbom" / "manifest.json"),
                         "--repo-root", str(repo), "--dist-dir", str(dist), "--out", str(out)], capture_output=True,
                        text=True, env=_env(FAKE7Z_LOG=str(log), PATH=str(repo / "tools7z") + os.pathsep + os.environ["PATH"]),
                        timeout=600, stdin=subprocess.DEVNULL)
    assert cp.returncode == 2 and "TOOL_IN_REPO_IGNORED: '7z'" in cp.stderr, cp.stdout + cp.stderr
    assert _calls(log) == []


@pytest.mark.parametrize(("mode", "files", "needle", "listed_only"), [
    ("ok", {"../evil.txt": "x"}, "has a '.' or '..' component", True),
    ("ok", {"/abs.txt": "x"}, "has an absolute path", True),
    ("ok", {"C:/win.txt": "x"}, "has an absolute path", True),
    ("ok", {"a.txt:stream": "x"}, "names a drive or an alternate data stream", True),
    ("link", {"a.txt": "x"}, "is a link", True),
    ("extra_file", {"a.txt": "x"}, "7-Zip listed 1 file(s) of 1 bytes but wrote 2", False),
    ("extract_fails", {"a.txt": "x"}, "could not extract it completely (exit 2", False),
    ("list_fails", {"a.txt": "x"}, "cannot list it as msi (exit 2: ERROR: ", True),
])
def test_e4_an_unsafe_or_failed_extraction_stays_not_checked(tmp_path: Path, mode: str, files: dict, needle: str,
                                                             listed_only: bool) -> None:
    exe, log = _stand_in(tmp_path)
    dist = _dist(tmp_path, {"setup.msi": _fake_msi(files, mode)})
    rows = []
    for extra in ((), ("--allow-unchecked-containers",)):
        cp, rep = _hygiene(tmp_path, dist, _manifest(tmp_path), _env(SBOMKIT_7ZIP=exe, FAKE7Z_LOG=str(log)), *extra)
        reasons = [u["reason"] for u in rep.get("files_unchecked", [])]
        rows.append((cp.returncode, any(needle in r for r in reasons), rep.get("unchecked_allowed"), reasons))
    # exit 2 also with --allow-unchecked-containers: no format gap, a refused or broken extraction
    assert [r[:3] for r in rows] == [(2, True, 0), (2, True, 0)], rows
    if listed_only:
        assert "x" not in _calls(log), "nothing is extracted after the listing named an unsafe member"


def test_e4_a_declaration_does_not_cover_a_refused_extraction(tmp_path: Path) -> None:
    """A declaration covers "format not opened", never an unsafe or broken container 7-Zip refused to extract."""
    exe, _log = _stand_in(tmp_path)
    msi = _fake_msi({"../evil.txt": "x"})
    dist = _dist(tmp_path, {"setup.msi": msi})
    cp, rep = _hygiene(tmp_path, dist, _manifest(tmp_path, [_decl("setup.msi", _sha(msi))]), _env(SBOMKIT_7ZIP=exe))
    assert cp.returncode == 2 and rep["declared_unopened"] == 0, cp.stdout + cp.stderr
    assert [u["file"] for u in rep["files_unchecked"]] == ["setup.msi"]


def test_e4_7zip_that_cannot_open_the_format_is_the_gap_of_before(tmp_path: Path) -> None:
    exe, _log = _stand_in(tmp_path)
    dist = _dist(tmp_path, {"setup.msi": _fake_msi({}, "cannot_open")})
    cp, rep = _hygiene(tmp_path, dist, _manifest(tmp_path), _env(SBOMKIT_7ZIP=exe))
    reason = rep["files_unchecked"][0]["reason"]
    assert cp.returncode == 2 and reason.startswith(vsh._UNSUPPORTED_REASON["msi"] + ", and 7-Zip cannot open it either")
    cp2, rep2 = _hygiene(tmp_path, dist, _manifest(tmp_path), _env(SBOMKIT_7ZIP=exe), "--allow-unchecked-containers")
    assert cp2.returncode == 0 and rep2["unchecked_allowed"] == 1, cp2.stdout + cp2.stderr


def test_e4_limits_are_checked_before_anything_is_extracted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    exe, log = _stand_in(tmp_path)
    dist = _dist(tmp_path, {"setup.msi": _fake_msi({f"f{i}.txt": "x" * 10 for i in range(5)})})
    rows = []
    for name, value in (("_MAX_TREE_MEMBERS", 3), ("_MAX_TREE_BYTES", 20)):
        with monkeypatch.context() as m:
            m.setattr(vsh, name, value)
            m.setenv("FAKE7Z_LOG", str(log))
            rep = vsh.check_dist_hygiene(dist, json.loads(_manifest(tmp_path).read_text(encoding="utf-8")),
                                         repo_root=DEMO_REPO, sevenzip=exe, sevenzip_sha256="")
        rows.append((rep["status"], [u["reason"] for u in rep["files_unchecked"]]))
    assert rows[0][0] == rows[1][0] == "incomplete", rows
    assert "listed by 7-Zip" in rows[0][1][0] and "member count limit (3)" in rows[0][1][0], rows
    assert "uncompressed size limit (20 bytes)" in rows[1][1][0], rows
    assert "x" not in _calls(log)


def test_e4_a_7zip_that_hangs_is_stopped_and_not_checked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    exe, _log = _stand_in(tmp_path)
    dist = _dist(tmp_path, {"setup.msi": _fake_msi({"a.txt": "a"}, "sleep")})
    monkeypatch.setattr(vsh, "_SEVENZIP_TIMEOUT", 1)
    rep = vsh.check_dist_hygiene(dist, json.loads(_manifest(tmp_path).read_text(encoding="utf-8")),
                                 repo_root=DEMO_REPO, sevenzip=exe, sevenzip_sha256="")
    assert rep["status"] == "incomplete" and "did not finish within 1 s" in rep["files_unchecked"][0]["reason"], rep


# ---------------------------------------------------------------------------------------------
# 2. (b) declarations without a tool
# ---------------------------------------------------------------------------------------------

def _decl(name: str, sha: str, **extra) -> dict:
    return {"name": name, "sha256": sha, "ticket": "SEC-4711", "owner": "team-installer", "review_date": "2099-12-31",
            **extra}


def test_e4_declared_msi_is_counted_everywhere_and_never_silent(tmp_path: Path) -> None:
    msi = _fake_msi({"a.txt": "a"})
    other = _fake_msi({"b.txt": "b"})
    # the pilot case: the same msi nested several times; one entry (name + sha256) covers every copy
    dist = _dist(tmp_path, {"pkg/setup.msi": msi, "x.zip": _zip({"a/setup.msi": msi, "b/setup.msi": msi}),
                            "readme.txt": b"r\n"})
    decls = [_decl("setup.msi", _sha(msi)), _decl("unused.msi", _sha(other))]
    cp, rep = _hygiene(tmp_path, dist, _manifest(tmp_path, decls), _env(SBOMKIT_7ZIP="off"))
    out = cp.stdout + cp.stderr
    assert cp.returncode == 0, out
    assert rep["declared_unopened"] == 3 and rep["files_unchecked"] == [], rep
    assert sorted(e["file"] for e in rep["files_declared_unopened"]) == ["pkg/setup.msi", "x.zip!a/setup.msi",
                                                                         "x.zip!b/setup.msi"]
    assert cp.stdout.count("SHIP_HYGIENE_DECLARED_UNOPENED: ") == 3
    assert f"SHIP_HYGIENE_DECLARED_UNOPENED: pkg/setup.msi sha256:{_sha(msi)} ticket=SEC-4711 owner=team-installer " \
           "review_date=2099-12-31 authenticode=" in cp.stdout
    assert "3 not checked (3 declared unopened in the manifest, waivers.unopened_containers)" in cp.stdout
    assert "; 3 container(s) not opened, declared in the manifest (waivers.unopened_containers)" in cp.stdout
    assert "WARNING: SHIP_HYGIENE_DECLARATION_UNUSED: waivers.unopened_containers[1] unused.msi" in cp.stderr


@pytest.mark.parametrize("case", ["mismatch", "expired", "undeclared", "path_elsewhere"])
def test_e4_a_declaration_that_does_not_fit_is_exit_2(tmp_path: Path, case: str) -> None:
    msi = _fake_msi({"a.txt": "a"})
    dist = _dist(tmp_path, {"pkg/setup.msi": msi})
    decl = {"mismatch": [_decl("setup.msi", "b" * 64)],
            "expired": [_decl("setup.msi", _sha(msi), review_date="2020-01-01")],
            "undeclared": [_decl("other.msi", _sha(msi))],
            "path_elsewhere": [_decl("setup.msi", _sha(msi), path="other/setup.msi")]}[case]
    cp, rep = _hygiene(tmp_path, dist, _manifest(tmp_path, decl), _env(SBOMKIT_7ZIP="off"))
    want = {"mismatch": "SHIP_HYGIENE_DECLARATION_MISMATCH: pkg/setup.msi: sha256 differs",
            "expired": "SHIP_HYGIENE_DECLARATION_EXPIRED: pkg/setup.msi: review_date 2020-01-01 has passed",
            "undeclared": "SHIP_HYGIENE_UNCHECKED: pkg/setup.msi: ",
            "path_elsewhere": "SHIP_HYGIENE_UNCHECKED: pkg/setup.msi: "}[case]
    assert cp.returncode == 2 and rep["status"] == "incomplete" and want in cp.stderr, cp.stdout + cp.stderr
    assert rep["declared_unopened"] == 0 and "FATAL_SHIP_HYGIENE_INCOMPLETE: " in cp.stderr


def test_e4_declaration_by_location_covers_only_that_location(tmp_path: Path) -> None:
    msi = _fake_msi({"a.txt": "a"})
    dist = _dist(tmp_path, {"x.zip": _zip({"a/setup.msi": msi, "b/setup.msi": msi})})
    cp, rep = _hygiene(tmp_path, dist, _manifest(tmp_path, [_decl("setup.msi", _sha(msi), path="x.zip!a/setup.msi")]),
                       _env(SBOMKIT_7ZIP="off"))
    assert cp.returncode == 2 and [e["file"] for e in rep["files_declared_unopened"]] == ["x.zip!a/setup.msi"]
    assert [u["file"] for u in rep["files_unchecked"]] == ["x.zip!b/setup.msi"]


def test_e4_tool_and_declaration_together_open_and_count_it_as_also_declared(tmp_path: Path) -> None:
    exe, _log = _stand_in(tmp_path)
    msi = _fake_msi({"a.txt": "a"})
    dist = _dist(tmp_path, {"setup.msi": msi})
    cp, rep = _hygiene(tmp_path, dist, _manifest(tmp_path, [_decl("setup.msi", _sha(msi))]), _env(SBOMKIT_7ZIP=exe))
    assert cp.returncode == 0 and rep["declared_unopened"] == 0 and len(rep["declared_also_opened"]) == 1, cp.stdout
    assert "SHIP_HYGIENE_DECLARED_ALSO_OPENED: setup.msi sha256:" in cp.stdout
    assert ": opened with 7-Zip, additionally declared" in cp.stdout
    # a stale hash is exit 2 also when the tool opened it
    cp2, _rep2 = _hygiene(tmp_path, dist, _manifest(tmp_path, [_decl("setup.msi", "c" * 64)]), _env(SBOMKIT_7ZIP=exe))
    assert cp2.returncode == 2 and "SHIP_HYGIENE_DECLARATION_MISMATCH: setup.msi" in cp2.stderr


@pytest.mark.parametrize(("status", "want_rc"), [("Valid", 0), ("NotSigned", 2), ("HashMismatch", 2)])
def test_e4_require_signature_needs_a_valid_authenticode_signature(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                   status: str, want_rc: int) -> None:
    msi = _fake_msi({"a.txt": "a"})
    dist = _dist(tmp_path, {"pkg/setup.msi": msi, "z.zip": _zip({"in/setup.msi": msi})})
    seen: list[str] = []

    def fake_auth(path: Path, _which) -> dict[str, str]:
        seen.append(Path(path).read_bytes()[:8].hex())
        return {"status": status, "signer": "CN=Example" if status == "Valid" else ""}

    monkeypatch.setattr(vsh, "_authenticode", fake_auth)
    rep = vsh.check_dist_hygiene(dist, json.loads(_manifest(tmp_path, [_decl("setup.msi", _sha(msi),
                                                                               require_signature=True)]).read_text()),
                                 repo_root=DEMO_REPO, sevenzip="off")
    # both copies (dist file and zip member) were handed over with their own bytes
    assert seen == [CFB_MAGIC.hex()] * 2, seen
    if want_rc == 0:
        assert rep["status"] == "pass" and rep["declared_unopened"] == 2, rep
        assert rep["files_declared_unopened"][0]["authenticode"] == {"status": "Valid", "signer": "CN=Example"}
    else:
        assert rep["status"] == "incomplete" and rep["declared_unopened"] == 0
        assert {p["id"] for p in rep["declaration_problems"]} == {"SHIP_HYGIENE_DECLARED_UNSIGNED"}


def test_e4_authenticode_of_an_unsigned_file_is_read_for_real(tmp_path: Path) -> None:
    if os.name != "nt":
        pytest.skip("SKIP_NO_AUTHENTICODE: Get-AuthenticodeSignature is Windows-only")
    f = tmp_path / "setup.msi"
    f.write_bytes(e4_containers.cfb({"Binary.Note": b"n" * 4096}))
    res = vsh._authenticode(f, vsh.resolve_tool)
    assert res["status"] in ("NotSigned", "UnknownError", "NotSupportedFileFormat"), res
    signed = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "notepad.exe"
    if signed.is_file():
        assert vsh._authenticode(signed, vsh.resolve_tool)["status"] == "Valid"


def test_e4_declarations_are_validated_like_the_manifest_validator(tmp_path: Path) -> None:
    import validate_manifest as vm

    good = _decl("setup.msi", "d" * 64, path="a.zip!setup.msi", justification="vendor installer", require_signature=False)
    bad = [{**good, "owner": ""}, {**good, "sha256": "xyz"}, {**good, "review_date": "2099-13-01"},
           {**good, "name": "dir/setup.msi"}, {**good, "extra": 1}, {**good, "require_signature": "yes"},
           {k: v for k, v in good.items() if k != "ticket"}]
    base = json.loads((DEMO_REPO / ".sbom" / "manifest.json").read_text(encoding="utf-8"))
    rows = []
    for item in [good, *bad]:
        m = json.loads(json.dumps(base))
        m["waivers"]["unopened_containers"] = [item]
        v_errors = [e for e in vm.validate_manifest_data(m) if "unopened_containers" in e]
        _decls, h_errors = vsh.parse_unopened_declarations(m)
        rows.append((bool(v_errors), bool(h_errors)))
    assert rows[0] == (False, False) and all(r == (True, True) for r in rows[1:]), rows
    schema = json.loads((KIT_ROOT / "schema" / "sbom-manifest.schema.json").read_text(encoding="utf-8"))
    item = schema["properties"]["waivers"]["properties"]["unopened_containers"]["items"]
    assert set(item["properties"]) == vm.UNOPENED_KEYS == {*vsh.UNOPENED_REQUIRED, *vsh.UNOPENED_OPTIONAL}
    assert item["required"] == list(vsh.UNOPENED_REQUIRED) == list(vm.UNOPENED_REQUIRED_KEYS)


# ---------------------------------------------------------------------------------------------
# 3. gate report, run summary, counter-check without msi
# ---------------------------------------------------------------------------------------------

def test_e4_gate_report_and_enforce_gate_carry_the_declared_count(tmp_path: Path) -> None:
    import enforce_gate
    import evaluate_gate

    msi = _fake_msi({"a.txt": "a"})
    dist = _dist(tmp_path, {"setup.msi": msi, "r.txt": b"r\n"})
    cp, rep = _hygiene(tmp_path, dist, _manifest(tmp_path, [_decl("setup.msi", _sha(msi))]), _env(SBOMKIT_7ZIP="off"))
    assert cp.returncode == 0, cp.stdout + cp.stderr
    ship = tmp_path / "ship_check.json"
    ship.write_text(json.dumps(rep), encoding="utf-8")
    sbom = tmp_path / "product.cdx.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "name": "toml", "version": "0.9.12", "purl": "pkg:cargo/toml@0.9.12"}]}), encoding="utf-8")
    grype = tmp_path / "grype.json"
    grype.write_text(json.dumps({"matches": [], "descriptor": {"name": "grype", "version": "0.104.0"}}), encoding="utf-8")
    from sbom_common import load_manifest
    report, _ = evaluate_gate.evaluate(manifest=load_manifest(DEMO_REPO / ".sbom" / "manifest.json"),
                                       today=datetime.date(2026, 12, 2), sbom_path=str(sbom), grype_path=str(grype),
                                       ship_check_path=str(ship))
    assert report["ship_check_declared_unopened"] == 1 and report["scan_errors"] == [], report["scan_errors"]
    notices = [a for a in report["advisory_warnings"] if a.get("reason") == "containers_declared_unopened"]
    assert notices and notices[0]["detail"]["declared_unopened"] == 1
    assert evaluate_gate.declared_unopened_text(report).startswith("SHIP_CHECK_DECLARED_UNOPENED: 1 shipped container")
    gate = tmp_path / "gate-report.json"
    gate.write_text(json.dumps(report), encoding="utf-8")
    run = subprocess.run([sys.executable, str(STEP), str(SCRIPTS_DIR / "enforce_gate.py"), "--report", str(gate),
                          "--mode", "hard", "--ci", "generic"], capture_output=True, text=True, timeout=120,
                         stdin=subprocess.DEVNULL)
    assert run.returncode == 0 and "SHIP_CHECK_DECLARED_UNOPENED: 1 shipped container(s)" in run.stdout, run.stdout + run.stderr
    # a count without its notice (or the other way round) is an invalid report: never a pass
    report["ship_check_declared_unopened"] = 2
    gate.write_text(json.dumps(report), encoding="utf-8")
    bad = subprocess.run([sys.executable, str(STEP), str(SCRIPTS_DIR / "enforce_gate.py"), "--report", str(gate),
                          "--mode", "hard", "--ci", "generic"], capture_output=True, text=True, timeout=120,
                         stdin=subprocess.DEVNULL)
    assert bad.returncode == 2 and "ship_check_declared_unopened" in bad.stdout + bad.stderr
    # a pass report that lists a declaration problem is no pass
    tampered = dict(rep, declaration_problems=[{"id": "SHIP_HYGIENE_DECLARATION_MISMATCH", "file": "setup.msi"}])
    assert evaluate_gate._ship_declared_unopened(tampered)[1] is not None
    assert evaluate_gate._ship_declared_unopened(dict(rep, declared_unopened=5))[1] is not None
    assert evaluate_gate._ship_declared_unopened({"status": "pass"}) == ([], None), "older writer: nothing declared"


def test_e4_run_summary_carries_the_ship_counters(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    (out / "ship_check.json").write_text(json.dumps({"status": "pass", "declared_unopened": 3, "sevenzip": {
        "used": True, "opened_msi": 2, "opened_cab": 2, "version": "26.03"}}), encoding="utf-8")
    cp = subprocess.run([sys.executable, str(STEP), str(SCRIPTS_DIR / "sbom_run_state.py"), "summary", "--out-dir",
                         str(out), "--set", "product_name=X"], capture_output=True, text=True, timeout=120,
                        stdin=subprocess.DEVNULL)
    assert cp.returncode == 0, cp.stderr
    props = (out / "sbom-run-summary.properties").read_text(encoding="utf-8").splitlines()
    assert {"ship_declared_unopened=3", "ship_7zip_opened=4", "ship_7zip_version=26.03"} <= set(props), props
    (out / "ship_check.json").unlink()
    cp = subprocess.run([sys.executable, str(STEP), str(SCRIPTS_DIR / "sbom_run_state.py"), "summary", "--out-dir",
                         str(out), "--set", "product_name=X"], capture_output=True, text=True, timeout=120,
                        stdin=subprocess.DEVNULL)
    props = (out / "sbom-run-summary.properties").read_text(encoding="utf-8")
    assert cp.returncode == 0 and "ship_" not in props, "without a ship check no ship counters"


def test_e4_without_msi_or_new_fields_nothing_changes(tmp_path: Path) -> None:
    """Counter-check: a dist without msi/cab runs no 7-Zip from PATH at all (an explicit one is only identified, its
    banner, never asked to list or extract) and prints exactly the lines of the kit before E4; the report only gains
    the new fields (empty)."""
    before = os.environ.get("SBOMKIT_TEST_HYGIENE_BEFORE_E4", "")
    exe, log = _stand_in(tmp_path)
    dist = _dist(tmp_path, {"a.txt": b"plain\n", "lib/b.zip": _zip({"c.txt": b"c\n", "d/e.json": b"{}"}),
                            "x.tar.gz": b"\x1f\x8b" + b"\0" * 20})
    cp_x, rep_x = _hygiene(tmp_path, dist, _manifest(tmp_path), _env(SBOMKIT_7ZIP=exe, FAKE7Z_LOG=str(log)))
    assert _calls(log) == ["banner"] and rep_x["sevenzip"]["used"] is False, (rep_x["sevenzip"], _calls(log))
    log.unlink()
    env = _env(FAKE7Z_LOG=str(log), PATH=str(Path(exe).parent) + os.pathsep + os.environ["PATH"])
    cp, rep = _hygiene(tmp_path, dist, _manifest(tmp_path), env)
    assert _calls(log) == [] and rep["sevenzip"] == {"used": False, "found": None}, (rep["sevenzip"], _calls(log))
    def same(a: subprocess.CompletedProcess) -> tuple:  # the report path is the only difference allowed
        norm = r"ship_\w+[.]json"
        return a.returncode, re.sub(norm, "ship.json", a.stdout), re.sub(norm, "ship.json", a.stderr)

    assert same(cp_x) == same(cp)
    assert rep["declared_unopened"] == 0 and rep["files_declared_unopened"] == [] and rep["declaration_problems"] == []
    assert not any(i in cp.stdout + cp.stderr for i in NEW_LINE_IDS)
    if not before:
        pytest.skip("SKIP_NO_BEFORE_COPY: set SBOMKIT_TEST_HYGIENE_BEFORE_E4 to the verify_ship_hygiene.py before E4")
    out_old = tmp_path / "ship_old.json"
    old = subprocess.run([sys.executable, before, "--manifest", str(_manifest(tmp_path)), "--repo-root", str(DEMO_REPO),
                          "--dist-dir", str(dist), "--out", str(out_old)], capture_output=True, text=True, env=env,
                         timeout=600, stdin=subprocess.DEVNULL)
    assert same(old) == same(cp)
    new_only = {"declared_unopened", "files_declared_unopened", "declared_also_opened", "declaration_problems",
                "declarations_unused", "sevenzip"}
    rep_old = json.loads(out_old.read_text(encoding="utf-8"))
    assert {k: v for k, v in rep.items() if k not in new_only} == rep_old


def test_e4_new_lines_are_documented_and_printed() -> None:
    doc = (KIT_ROOT / "docs" / "JENKINS_INTEGRATION.md").read_text(encoding="utf-8")
    section = doc[doc.index("## 9. "):]
    sources = "\n".join((SCRIPTS_DIR / n).read_text(encoding="utf-8") for n in
                        ("verify_ship_hygiene.py", "evaluate_gate.py", "enforce_gate.py"))
    missing = [i for i in NEW_LINE_IDS if f"`{i}" not in section]
    unprinted = [i for i in NEW_LINE_IDS if i + ":" not in sources and f'"{i}"' not in sources]
    assert missing == [] and unprinted == [], (missing, unprinted)
    for name in ("README.md", "docs/WAIVER_GOVERNANCE.md", "docs/JENKINS_INTEGRATION.md"):
        text = (KIT_ROOT / name).read_text(encoding="utf-8")
        assert "unopened_containers" in text and "SBOMKIT_7ZIP" in text, name


# ---------------------------------------------------------------------------------------------
# 4. the real 7-Zip (SKIP_NO_7ZIP): real compound file (msi CLSID) with a real cabinet inside
# ---------------------------------------------------------------------------------------------

def _real_msi(key: bool) -> bytes:
    files = {"README.TXT": b"installer payload\n" * 300}
    if key:
        files["server.key"] = KEY_PEM
    return e4_containers.cfb({"data.cab": e4_containers.cab(files), "Binary.Note": b"note " * 1000})


def test_e4_real_7zip_opens_msi_and_its_cab_also_inside_a_zip(tmp_path: Path) -> None:
    seven = _need_7zip()
    bad, good = _real_msi(True), _real_msi(False)
    # by content: no .msi name needed for the compound file with the MSI root CLSID
    dist = _dist(tmp_path, {"payload.bin": bad, "bundle.zip": _zip({"inner/app.msi": bad}), "ok/clean.msi": good})
    cp, rep = _hygiene(tmp_path, dist, _manifest(tmp_path), _env(SBOMKIT_7ZIP=seven))
    assert cp.returncode == 1, cp.stdout + cp.stderr
    assert sorted(rep["leaked_private_keys"]) == ["bundle.zip!inner/app.msi!data.cab!server.key",
                                                  "payload.bin!data.cab!server.key"]
    assert rep["sevenzip"]["opened_msi"] == 3 and rep["sevenzip"]["opened_cab"] == 3, rep["sevenzip"]
    assert "SHIP_HYGIENE_7ZIP: 3 msi and 3 cab container(s) opened with 7-Zip " in cp.stdout
    assert rep["files_checked"] == rep["files_total"]


def test_e4_real_7zip_broken_msi_stays_not_checked(tmp_path: Path) -> None:
    seven = _need_7zip()
    dist = _dist(tmp_path, {"broken.msi": CFB_MAGIC + b"\0" * 2000})
    cp, rep = _hygiene(tmp_path, dist, _manifest(tmp_path), _env(SBOMKIT_7ZIP=seven))
    assert cp.returncode == 2 and "7-Zip cannot open it either" in rep["files_unchecked"][0]["reason"], cp.stderr
