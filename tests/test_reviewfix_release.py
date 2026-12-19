"""Behaviour tests for release verification and SBOM signing (review 2026-11-28: CR-L02, CR-L03, CR-T01).

The same cases run against every available runner of the same script:

  * ``sh``   = ``scripts/*.sh`` under Git Bash (Windows) / bash (POSIX),
  * ``ps51`` = ``scripts/*.ps1`` under Windows PowerShell 5.1,
  * ``ps7``  = ``scripts/*.ps1`` under PowerShell 7 (pwsh).

A runner that is not installed is *skipped with a reason* (never silently passed).

cosign:
  * The cosign double (``fake_cosign.py``) sits on PATH *below* the scripts: the scripts resolve and call it
    exactly like the real binary. It logs every argv, signs/verifies with a keyed digest (wrong key, tampered
    SBOM or forged signature fail) and can be told to fail (``FAKE_COSIGN_MODE=fail``) or to claim success
    without writing anything (``FAKE_COSIGN_MODE=silent``). These tests always run.
  * Tests marked ``real_cosign`` use a real cosign binary with a key pair from ``cosign generate-key-pair`` in
    the test's temp folder. They are skipped (with reason) when no cosign is found. Network access is cut for
    every subprocess via a dead proxy; signing uses ``--tlog-upload=false``, verification
    ``--insecure-ignore-tlog``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from py39_compat import write_text_nl  # Path.write_text(newline=) needs Python 3.10

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"

VERIFY_SH = SCRIPTS_DIR / "verify_release_sbom.sh"
VERIFY_PS1 = SCRIPTS_DIR / "verify_release_sbom.ps1"
SIGN_SH = SCRIPTS_DIR / "invoke_sbom_signing.sh"
SIGN_PS1 = SCRIPTS_DIR / "Invoke-SbomSigning.ps1"

FATAL = "FATAL_NOTHING_VERIFIED"
FPR_ENV = "SBOMKIT_COSIGN_PUBKEY_SHA256"
RUNNERS = ("sh", "ps51", "ps7")
COSIGN_NAMES = ("cosign", "cosign.exe", "cosign.cmd", "cosign.bat", "cosign.com", "cosign.ps1")


# ----------------------------------------------------------------------------------------------
# runner discovery
# ----------------------------------------------------------------------------------------------


def _bash() -> str | None:
    if os.name == "nt":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        return str(git_bash) if git_bash.is_file() else None
    return shutil.which("bash")


def _ps51() -> str | None:
    if os.name != "nt":
        return None
    return shutil.which("powershell")


def _ps7() -> str | None:
    return shutil.which("pwsh")


_RUNNER_EXE = {"sh": _bash, "ps51": _ps51, "ps7": _ps7}
_RUNNER_MISSING = {
    "sh": "bash (Git Bash) not found: the .sh variant was NOT tested",
    "ps51": "Windows PowerShell 5.1 not found: the .ps1 variant was NOT tested under 5.1",
    "ps7": "pwsh (PowerShell 7) not found: the .ps1 variant was NOT tested under pwsh 7",
}


@pytest.fixture(params=RUNNERS)
def runner(request) -> str:
    exe = _RUNNER_EXE[request.param]()
    if not exe:
        pytest.skip(_RUNNER_MISSING[request.param])
    return request.param


def _find_real_cosign() -> tuple[str | None, str]:
    """(cosign, '') when found and answering; (cosign, problem) when the file is there but does not answer (review 3,
    P3-7: a time-out under load is a failure of the real-signature tests, never 'no cosign'); (None, '') when absent."""
    # SBOMKIT_TEST_COSIGN names a real cosign outside PATH; machine-specific paths never stand in the test
    cand = os.environ.get("SBOMKIT_TEST_COSIGN") or shutil.which("cosign")
    if cand and not Path(cand).is_file():
        cand = None
    if not cand:
        return None, ""
    try:
        proc = subprocess.run([cand, "version", "--json"], capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired:
        return cand, f"cosign present ({cand}) but 'cosign version' did not answer within 180 s"
    except (OSError, subprocess.SubprocessError) as exc:
        return cand, f"cosign present ({cand}) but did not start: {exc}"
    if proc.returncode != 0 or "gitVersion" not in proc.stdout:
        return cand, f"cosign present ({cand}) but 'cosign version' failed (rc {proc.returncode})"
    return cand, ""


REAL_COSIGN, REAL_COSIGN_PROBLEM = _find_real_cosign()
real_cosign = pytest.mark.skipif(REAL_COSIGN is None, reason="no real cosign binary found: real signatures NOT tested")
COSIGN_STEP_TIMEOUT = 300  # review 3, P3-7: key generation under load took longer than 120 s


# ----------------------------------------------------------------------------------------------
# environment, cosign double, key material
# ----------------------------------------------------------------------------------------------

FAKE_COSIGN_PY = r'''
import base64, hashlib, json, os, pathlib, sys

args = sys.argv[1:]
log = os.environ.get("FAKE_COSIGN_LOG")
if log:
    with open(log, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(args) + "\n")


def opt(name):
    for i, a in enumerate(args):
        if a == name and i + 1 < len(args):
            return args[i + 1]
        if a.startswith(name + "="):
            return a.split("=", 1)[1]
    return None


keylog = os.environ.get("FAKE_COSIGN_KEYLOG")
if keylog and opt("--key"):
    # which bytes cosign actually reads as the public/private key (the file may be gone after the run)
    with open(keylog, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"cmd": args[0], "key": opt("--key"),
                             "text": pathlib.Path(opt("--key")).read_text(encoding="ascii")}) + "\n")


def secret_from(path):
    text = pathlib.Path(path).read_text(encoding="ascii")
    body = "".join(line.strip() for line in text.splitlines() if line.strip() and not line.startswith("-----"))
    return base64.b64decode(body)


if args[:1] == ["version"]:
    print(json.dumps({"gitVersion": os.environ.get("FAKE_COSIGN_VERSION", "v2.5.3")}))
    sys.exit(0)

mode = os.environ.get("FAKE_COSIGN_MODE", "ok")
if mode == "fail":
    print("fake cosign: forced failure", file=sys.stderr)
    sys.exit(1)
if mode == "silent":
    sys.exit(0)

cmd = args[0] if args else ""
blob = pathlib.Path(args[-1]).read_bytes()
if cmd == "sign-blob":
    sig = base64.b64encode(hashlib.sha256(secret_from(opt("--key")) + blob).digest()).decode()
    pathlib.Path(opt("--output-signature")).write_text(sig, encoding="ascii")
    if opt("--bundle"):
        pathlib.Path(opt("--bundle")).write_text(json.dumps({"base64Signature": sig}), encoding="ascii")
    if mode == "partial":
        print("fake cosign: signature written, then failed", file=sys.stderr)
        sys.exit(1)
    sys.exit(0)
PREDICATE_TYPES = {"cyclonedx": "https://cyclonedx.org/bom", "custom": "https://cosign.sigstore.dev/attestation/v1"}
if cmd == "attest-blob":
    # like cosign 2.4.3: --output-signature = signed DSSE envelope, --output-attestation = UNSIGNED statement only
    statement = {"_type": "https://in-toto.io/Statement/v0.1",
                 "predicateType": PREDICATE_TYPES.get(opt("--type") or "custom", opt("--type")),
                 "subject": [{"name": os.path.basename(args[-1]), "digest": {"sha256": hashlib.sha256(blob).hexdigest()}}],
                 "predicate": json.loads(pathlib.Path(opt("--predicate")).read_text(encoding="utf-8"))}
    payload = json.dumps(statement, separators=(",", ":")).encode("utf-8")
    sig = base64.b64encode(hashlib.sha256(secret_from(opt("--key")) + b"DSSE" + payload).digest()).decode()
    fmt = os.environ.get("FAKE_COSIGN_ATTEST_FORMAT", "dsse")
    if fmt == "badsig":
        sig = base64.b64encode(b"\x00" * 32).decode()
    envelope = json.dumps({"payloadType": "application/vnd.in-toto+json", "payload": base64.b64encode(payload).decode(),
                           "signatures": [{"keyid": "", "sig": sig}]}, separators=(",", ":"))
    if opt("--output-signature"):
        pathlib.Path(opt("--output-signature")).write_bytes(payload if fmt == "statement" else envelope.encode("ascii"))
    if opt("--output-attestation"):
        pathlib.Path(opt("--output-attestation")).write_bytes(payload)
    print(envelope)
    sys.exit(0)
if cmd == "verify-blob-attestation":
    # FAKE_COSIGN_ATT_VERIFY=lax: checks only the signature (first JSON value, lenient base64), so a test can show
    # that the verifier's own statement checks do not lean on cosign
    lax = os.environ.get("FAKE_COSIGN_ATT_VERIFY") == "lax"
    try:
        text = pathlib.Path(opt("--signature")).read_text(encoding="utf-8")
        env_doc = json.JSONDecoder().raw_decode(text.lstrip())[0] if lax else json.loads(text)
        payload = base64.b64decode(env_doc["payload"], validate=not lax)
    except Exception as exc:  # noqa: BLE001
        print("Error: " + str(exc), file=sys.stderr)
        sys.exit(1)
    if lax:
        want_sig = base64.b64encode(hashlib.sha256(secret_from(opt("--key")) + b"DSSE" + payload).digest()).decode()
        ok = any(isinstance(s, dict) and s.get("sig") == want_sig for s in env_doc.get("signatures") or [])
        print("Verified OK (lax)" if ok else "Error: bad signature", file=sys.stdout if ok else sys.stderr)
        sys.exit(0 if ok else 1)
    if env_doc.get("payloadType") != "application/vnd.in-toto+json":
        print("Error: invalid payloadType on envelope", file=sys.stderr)
        sys.exit(1)
    want_sig = base64.b64encode(hashlib.sha256(secret_from(opt("--key")) + b"DSSE" + payload).digest()).decode()
    if not any(isinstance(s, dict) and s.get("sig") == want_sig for s in env_doc.get("signatures") or []):
        print("Error: accepted signatures do not match threshold, Found: 0, Expected 1", file=sys.stderr)
        sys.exit(1)
    st = json.loads(payload)
    want_type = opt("--type") or "custom"
    if st.get("predicateType") != PREDICATE_TYPES.get(want_type, want_type):
        print("Error: invalid predicate type, expected " + want_type, file=sys.stderr)
        sys.exit(1)
    blob_digest = hashlib.sha256(blob).hexdigest()
    if not any(isinstance(s, dict) and (s.get("digest") or {}).get("sha256") == blob_digest for s in st.get("subject") or []):
        print("Error: no matching subject digest found", file=sys.stderr)
        sys.exit(1)
    print("Verified OK")
    sys.exit(0)
if cmd == "verify-blob":
    expected = base64.b64encode(hashlib.sha256(secret_from(opt("--key")) + blob).digest()).decode()
    if opt("--signature"):
        got = pathlib.Path(opt("--signature")).read_text(encoding="ascii").strip()
    else:
        got = str(json.loads(pathlib.Path(opt("--bundle")).read_text(encoding="ascii")).get("base64Signature"))
    if got == expected:
        print("Verified OK")
        sys.exit(0)
    print("Error: invalid signature", file=sys.stderr)
    sys.exit(1)
print("fake cosign: unsupported command " + cmd, file=sys.stderr)
sys.exit(64)
'''

VERSION_SHIM_PY = r'''
import json, os, subprocess, sys
args = sys.argv[1:]
if args[:1] == ["version"]:
    print(json.dumps({"gitVersion": "v2.5.3"}))
    sys.exit(0)
sys.exit(subprocess.run([os.environ["REAL_COSIGN_EXE"]] + args).returncode)
'''


def _path_without_cosign() -> str:
    keep = []
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if not entry:
            continue
        try:
            has = any((Path(entry) / n).exists() for n in COSIGN_NAMES)
        except OSError:
            has = False
        if not has:
            keep.append(entry)
    py_dir = str(Path(sys.executable).parent)
    if py_dir not in keep:
        keep.insert(0, py_dir)
    return os.pathsep.join(keep)


def _base_env(tmp_path: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("COSIGN_") and k.upper() != FPR_ENV}
    # No network for any subprocess of these tests (cosign, Rekor, Fulcio, TUF).
    for k in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "ALL_PROXY"):
        env[k] = "http://127.0.0.1:9"
    env.pop("NO_PROXY", None)
    env.pop("no_proxy", None)
    env["TUF_ROOT"] = str(tmp_path / "tuf-root")
    env["PATH"] = _path_without_cosign()
    return env


def _install_shim(tmp_path: Path, script_py: str, name: str) -> dict[str, Path]:
    """Install a cosign shim twice: as POSIX 'cosign' (for bash) and 'cosign.cmd' (for PowerShell)."""
    py = tmp_path / f"{name}.py"
    py.write_text(script_py, encoding="utf-8")
    sh_dir = tmp_path / f"{name}_bin_sh"
    win_dir = tmp_path / f"{name}_bin_win"
    sh_dir.mkdir()
    win_dir.mkdir()
    exe = sys.executable
    write_text_nl((sh_dir / "cosign"),
        f'#!/bin/sh\nexec "{exe.replace(chr(92), "/")}" "{py.as_posix()}" "$@"\n', encoding="utf-8", newline="\n"
    )
    os.chmod(sh_dir / "cosign", 0o755)
    (win_dir / "cosign.cmd").write_text(f'@echo off\r\n"{exe}" "{py}" %*\r\nexit /b %ERRORLEVEL%\r\n', encoding="utf-8")
    return {"sh": sh_dir, "win": win_dir}


def _env_with_shim(tmp_path: Path, runner_name: str, shim: dict[str, Path], **extra: str) -> dict[str, str]:
    env = _base_env(tmp_path)
    shim_dir = shim["sh"] if runner_name == "sh" else shim["win"]
    env["PATH"] = str(shim_dir) + os.pathsep + env["PATH"]
    env.update(extra)
    return env


def _fake_env(tmp_path: Path, runner_name: str, **extra: str) -> tuple[dict[str, str], Path]:
    shim = _install_shim(tmp_path, FAKE_COSIGN_PY, "fake_cosign")
    log = tmp_path / "cosign_calls.jsonl"
    env = _env_with_shim(tmp_path, runner_name, shim, FAKE_COSIGN_LOG=str(log), **extra)
    return env, log


def _calls(log: Path) -> list[list[str]]:
    if not log.is_file():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]


def _same_path(a: str, b: Path) -> bool:
    return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(str(b)))


def _opt(argv: list[str], name: str) -> str | None:
    for i, a in enumerate(argv):
        if a == name and i + 1 < len(argv):
            return argv[i + 1]
    return None


def _pem(label: str, body: bytes) -> str:
    b64 = base64.b64encode(body).decode()
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def _fake_keypair(directory: Path) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    secret = secrets.token_bytes(32)
    key = directory / "cosign.key"
    pub = directory / "cosign.pub"
    write_text_nl(key, _pem("ENCRYPTED SIGSTORE PRIVATE KEY", secret), encoding="ascii", newline="\n")
    write_text_nl(pub, _pem("PUBLIC KEY", secret), encoding="ascii", newline="\n")
    return key, pub


def _fake_sign(key: Path, blob: Path) -> str:
    text = key.read_text(encoding="ascii")
    secret = base64.b64decode("".join(l for l in text.splitlines() if l and not l.startswith("-----")))
    return base64.b64encode(hashlib.sha256(secret + blob.read_bytes()).digest()).decode()


def _pub_fingerprint(pub: Path) -> str:
    text = pub.read_text(encoding="ascii")
    body = "".join(l.strip() for l in text.splitlines() if l.strip() and not l.startswith("-----"))
    return hashlib.sha256(base64.b64decode(body)).hexdigest()


def _sha512(p: Path) -> str:
    return hashlib.sha512(p.read_bytes()).hexdigest()


def _assert_canonical_key_copy(key_arg: str, original: Path) -> None:
    """The key cosign was given is not the original file and was removed when the script ended."""
    assert key_arg, "cosign got no --key"
    assert not _same_path(key_arg, original), f"cosign read the original key file {key_arg}"
    assert not Path(key_arg).exists(), f"temporary key copy was not cleaned up: {key_arg}"


# ----------------------------------------------------------------------------------------------
# release fixture
# ----------------------------------------------------------------------------------------------


def _write_sbom(path: Path, *, root_hashes: list[str], components: list[dict] | None) -> None:
    doc: dict = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
        "version": 1,
        "metadata": {
            "timestamp": "2026-11-29T10:00:00Z",
            "authors": [{"name": "Release Engineering"}],
            "tools": {"components": [{"type": "application", "name": "sbom-kit", "version": "1.0"}]},
            "component": {
                "type": "application",
                "name": "DemoApp",
                "version": "1.2.3",
                "hashes": [{"alg": "SHA-512", "content": h} for h in root_hashes],
            },
        },
    }
    if components is not None:
        doc["components"] = components
    write_text_nl(path, json.dumps(doc, indent=2), encoding="utf-8", newline="\n")


class Release:
    """tmp/keys = trusted key outside the delivery; tmp/release = delivery (SBOM, signature, dist/)."""

    def __init__(self, tmp_path: Path, *, components: list[dict] | None | str = "default", sign: bool = True):
        self.root = tmp_path
        self.key, self.pub = _fake_keypair(tmp_path / "keys")
        self.release = tmp_path / "release"
        self.dist = self.release / "dist"
        (self.dist / "lib").mkdir(parents=True)
        self.app = self.dist / "app.bin"
        self.app.write_bytes(b"\x7fELF demo application payload\n")
        self.helper = self.dist / "lib" / "helper.dll"
        self.helper.write_bytes(b"MZ helper library payload\n")
        if components == "default":
            components = [
                {
                    "type": "library",
                    "name": "helper",
                    "version": "4.5.6",
                    "purl": "pkg:generic/helper@4.5.6",
                    "hashes": [{"alg": "SHA-512", "content": _sha512(self.helper)}],
                    "properties": [{"name": "bsi:component:filename", "value": "lib/helper.dll"}],
                }
            ]
        self.sbom = self.release / "product.cdx.json"
        _write_sbom(self.sbom, root_hashes=[_sha512(self.app)], components=components)  # type: ignore[arg-type]
        self.sig = self.release / "product.cdx.json.sig"
        if sign:
            self.resign()

    def resign(self, key: Path | None = None) -> None:
        self.sig.write_text(_fake_sign(key or self.key, self.sbom), encoding="ascii")


def _p(runner_name: str, value: Path | str) -> str:
    s = str(value)
    return s.replace("\\", "/") if runner_name == "sh" else s


VERIFY_FLAGS = {
    "pubkey": ("--pubkey", "-PubKey"),
    "sbom": ("--sbom", "-Sbom"),
    "signature": ("--signature", "-Signature"),
    "bundle": ("--bundle", "-Bundle"),
    "artifact": ("--artifact", "-Artifact"),
    "dist_dir": ("--dist-dir", "-DistDir"),
    "manifest": ("--manifest", "-Manifest"),
    "cosign": ("--cosign", "-CosignExe"),
    "pubkey_sha256": ("--pubkey-sha256", "-PubKeySha256"),
}
SIGN_FLAGS = {
    "sbom": ("--sbom", "-SbomPath"),
    "key": ("--key", "-KeyPath"),
    "out_dir": ("--out-dir", "-OutDir"),
    "artifact": ("--artifact", "-ArtifactPath"),
    "pubkey": ("--pubkey", "-PublicKeyPath"),
    "cosign": ("--cosign-bin", "-CosignExe"),
}
SIGN_SWITCHES = {"bundle": ("--bundle", "-Bundle")}
VERIFY_SWITCHES = {"allow_companions": ("--allow-unverified-companions", "-AllowUnverifiedCompanions")}
PATH_KEYS = {"pubkey", "sbom", "signature", "bundle", "artifact", "dist_dir", "manifest", "key", "out_dir"}


def _run(
    runner_name: str, which: str, env: dict[str, str], args: dict[str, object], switches: tuple[str, ...] = ()
) -> subprocess.CompletedProcess:
    flags = VERIFY_FLAGS if which == "verify" else SIGN_FLAGS
    script = {"verify": (VERIFY_SH, VERIFY_PS1), "sign": (SIGN_SH, SIGN_PS1)}[which]
    idx = 0 if runner_name == "sh" else 1
    exe = _RUNNER_EXE[runner_name]()
    assert exe, runner_name
    if runner_name == "sh":
        cmd = [exe, str(script[0])]
    else:
        cmd = [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script[1])]
    for key, value in args.items():
        if value is None:
            continue
        cmd.append(flags[key][idx])
        cmd.append(_p(runner_name, value) if key in PATH_KEYS else str(value))
    for sw in switches:
        cmd.append((SIGN_SWITCHES if which == "sign" else VERIFY_SWITCHES)[sw][idx])
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=180, cwd=str(KIT_ROOT))


def _out(proc: subprocess.CompletedProcess) -> str:
    return f"rc={proc.returncode}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"


def _verify_args(rel: Release, **over: object) -> dict[str, object]:
    """Default: the recipient knows the vendor key's fingerprint (out of band); pass pubkey_sha256=None to drop it."""
    args: dict[str, object] = {"pubkey": rel.pub, "sbom": rel.sbom, "signature": rel.sig, "artifact": rel.app,
                               "pubkey_sha256": _pub_fingerprint(rel.pub)}
    args.update(over)
    return args


# ----------------------------------------------------------------------------------------------
# CR-T01: verify_release_sbom.(sh|ps1) basic contract with the cosign double
# ----------------------------------------------------------------------------------------------


def test_verify_valid_signature_passes_and_calls_cosign_with_key_and_sbom(tmp_path: Path, runner: str) -> None:
    rel = Release(tmp_path)
    env, log = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel))
    assert proc.returncode == 0, _out(proc)
    assert f"RELEASE_SBOM_VERIFIED" in proc.stdout, _out(proc)
    assert "PUBKEY_TRUST_ANCHOR:" in proc.stdout, _out(proc)
    verify_calls = [c for c in _calls(log) if c[:1] == ["verify-blob"]]
    assert len(verify_calls) == 1, _calls(log)
    call = verify_calls[0]
    # N1: cosign reads a copy rewritten from the fingerprinted DER, never the recipient's file itself
    _assert_canonical_key_copy(_opt(call, "--key") or "", rel.pub)
    assert _same_path(_opt(call, "--signature") or "", rel.sig), call
    assert _same_path(call[-1], rel.sbom), call
    assert "--insecure-ignore-tlog" in call, call


def test_verify_tampered_sbom_fails(tmp_path: Path, runner: str) -> None:
    rel = Release(tmp_path)
    doc = json.loads(rel.sbom.read_text(encoding="utf-8"))
    doc["metadata"]["component"]["version"] = "6.6.6"
    write_text_nl(rel.sbom, json.dumps(doc, indent=2), encoding="utf-8", newline="\n")
    env, log = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel))
    assert proc.returncode == 1, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)
    assert any(c[:1] == ["verify-blob"] for c in _calls(log)), "cosign was never asked"


def test_verify_forged_signature_fails(tmp_path: Path, runner: str) -> None:
    rel = Release(tmp_path)
    other_key, _ = _fake_keypair(tmp_path / "attacker")
    rel.resign(other_key)
    env, _ = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel))
    assert proc.returncode == 1, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)


def test_verify_without_signature_or_bundle_is_exit_2(tmp_path: Path, runner: str) -> None:
    rel = Release(tmp_path, sign=False)
    env, log = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel, signature=None))
    assert proc.returncode == 2, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)
    assert _calls(log) == []


def test_verify_missing_signature_file_fails(tmp_path: Path, runner: str) -> None:
    rel = Release(tmp_path, sign=False)
    env, _ = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel))
    assert proc.returncode == 1, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)


def test_verify_cosign_missing_is_exit_2(tmp_path: Path, runner: str) -> None:
    rel = Release(tmp_path)
    env = _base_env(tmp_path)
    proc = _run(runner, "verify", env, _verify_args(rel))
    assert proc.returncode == 2, _out(proc)
    assert FATAL in proc.stderr, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)


def test_verify_cosign_failure_is_a_finding(tmp_path: Path, runner: str) -> None:
    """Catches `cosign ... || true` (sh) and a dropped rc check (ps1)."""
    rel = Release(tmp_path)
    env, log = _fake_env(tmp_path, runner, FAKE_COSIGN_MODE="fail")
    proc = _run(runner, "verify", env, _verify_args(rel))
    assert proc.returncode == 1, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)
    assert "SIGNATURE_VERIFIED" not in proc.stdout, _out(proc)
    assert any(c[:1] == ["verify-blob"] for c in _calls(log)), "cosign was never asked"


def test_verify_bundle_failure_is_a_finding(tmp_path: Path, runner: str) -> None:
    rel = Release(tmp_path)
    bundle = rel.release / "product.cdx.json.bundle"
    bundle.write_text(json.dumps({"base64Signature": "AAAA"}), encoding="ascii")
    env, log = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel, signature=None, bundle=bundle))
    assert proc.returncode == 1, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)
    assert any(_opt(c, "--bundle") for c in _calls(log)), _calls(log)


def test_verify_valid_bundle_passes(tmp_path: Path, runner: str) -> None:
    rel = Release(tmp_path)
    bundle = rel.release / "product.cdx.json.bundle"
    bundle.write_text(json.dumps({"base64Signature": rel.sig.read_text(encoding="ascii")}), encoding="ascii")
    env, log = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel, signature=None, bundle=bundle))
    assert proc.returncode == 0, _out(proc)
    assert "BUNDLE_VERIFIED" in proc.stdout, _out(proc)
    calls = [c for c in _calls(log) if c[:1] == ["verify-blob"]]
    assert len(calls) == 1 and _same_path(_opt(calls[0], "--bundle") or "", bundle), calls


@pytest.mark.parametrize("components", [[], None], ids=["components-empty", "components-absent"])
def test_verify_sbom_without_components_is_exit_2(tmp_path: Path, runner: str, components) -> None:
    rel = Release(tmp_path, components=components)
    env, _ = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel))
    assert proc.returncode == 2, _out(proc)
    assert FATAL in proc.stderr, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)


def test_verify_without_artifact_or_dist_dir_is_exit_2(tmp_path: Path, runner: str) -> None:
    """CR-L04 (first half): a signature alone does not tie the SBOM to any shipped file."""
    rel = Release(tmp_path)
    env, _ = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel, artifact=None))
    assert proc.returncode == 2, _out(proc)
    assert FATAL in proc.stderr, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)


def test_verify_artifact_hash_mismatch_fails(tmp_path: Path, runner: str) -> None:
    rel = Release(tmp_path)
    rel.app.write_bytes(rel.app.read_bytes() + b"x")
    env, _ = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel))
    assert proc.returncode == 1, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)


# ----------------------------------------------------------------------------------------------
# CR-L02: every file in --dist-dir must be covered by the SBOM
# ----------------------------------------------------------------------------------------------


def test_dist_all_files_covered_reports_n_of_m(tmp_path: Path, runner: str) -> None:
    rel = Release(tmp_path)
    env, _ = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel, artifact=None, dist_dir=rel.dist))
    assert proc.returncode == 0, _out(proc)
    assert "DIST_COVERAGE: 2 of 2 files covered by the SBOM" in proc.stdout, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" in proc.stdout, _out(proc)


def test_dist_unlisted_file_is_a_named_finding(tmp_path: Path, runner: str) -> None:
    rel = Release(tmp_path)
    (rel.dist / "evil.dll").write_bytes(b"MZ not in the SBOM\n")
    env, _ = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel, artifact=None, dist_dir=rel.dist))
    assert proc.returncode == 1, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)
    text = proc.stdout + proc.stderr
    assert "DIST_FILE_UNCOVERED: evil.dll" in text, _out(proc)
    assert "2 of 3 files covered" in text, _out(proc)


def test_dist_hidden_unlisted_file_is_a_finding(tmp_path: Path, runner: str) -> None:
    rel = Release(tmp_path)
    hidden = rel.dist / "lib" / ".hidden.dll"
    hidden.write_bytes(b"MZ hidden\n")
    if os.name == "nt":
        subprocess.run(["attrib", "+h", str(hidden)], check=True, capture_output=True)
    env, _ = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel, artifact=None, dist_dir=rel.dist))
    assert proc.returncode == 1, _out(proc)
    assert "DIST_FILE_UNCOVERED: lib/.hidden.dll" in proc.stdout + proc.stderr, _out(proc)


def test_dist_component_hash_mismatch_is_a_named_finding(tmp_path: Path, runner: str) -> None:
    rel = Release(tmp_path)
    rel.helper.write_bytes(b"MZ swapped helper\n")
    env, _ = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel, artifact=None, dist_dir=rel.dist))
    assert proc.returncode == 1, _out(proc)
    assert "DIST_FILE_HASH_MISMATCH: lib/helper.dll" in proc.stdout + proc.stderr, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)


def test_dist_without_root_match_fails(tmp_path: Path, runner: str) -> None:
    rel = Release(tmp_path)
    rel.app.unlink()
    env, _ = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel, artifact=None, dist_dir=rel.dist))
    assert proc.returncode == 1, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)


def test_dist_empty_is_exit_2(tmp_path: Path, runner: str) -> None:
    rel = Release(tmp_path)
    empty = tmp_path / "empty_dist"
    empty.mkdir()
    env, _ = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel, artifact=None, dist_dir=empty))
    assert proc.returncode == 2, _out(proc)
    assert FATAL in proc.stderr, _out(proc)


def test_dist_companion_files_are_listed_explicitly(tmp_path: Path, runner: str) -> None:
    """dist == delivery folder: SBOM, signature and key are exempt, each one named; nothing else is."""
    rel = Release(tmp_path)
    shutil.copy2(rel.pub, rel.release / "cosign.pub")
    (rel.release / "README.txt").write_text("unlisted\n", encoding="utf-8")
    env, _ = _fake_env(tmp_path, runner)
    args = _verify_args(
        rel,
        pubkey=rel.release / "cosign.pub",
        pubkey_sha256=_pub_fingerprint(rel.pub),
        artifact=None,
        dist_dir=rel.release,
    )
    proc = _run(runner, "verify", env, args)
    assert proc.returncode == 1, _out(proc)
    for name in ("product.cdx.json", "product.cdx.json.sig", "cosign.pub"):
        assert f"DIST_EXEMPT: {name} (" in proc.stdout, _out(proc)
    assert "DIST_EXEMPT: README.txt" not in proc.stdout, _out(proc)
    assert "DIST_FILE_UNCOVERED: README.txt" in proc.stdout + proc.stderr, _out(proc)
    assert "2 of 3 files covered" in proc.stdout + proc.stderr, _out(proc)

    (rel.release / "README.txt").unlink()
    proc = _run(runner, "verify", env, args)
    assert proc.returncode == 0, _out(proc)
    assert "DIST_COVERAGE: 2 of 2 files covered by the SBOM (exempt: 3)" in proc.stdout, _out(proc)


def test_dist_only_companion_files_is_exit_2(tmp_path: Path, runner: str) -> None:
    rel = Release(tmp_path)
    shutil.rmtree(rel.dist)
    env, _ = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel, artifact=None, dist_dir=rel.release))
    assert proc.returncode == 2, _out(proc)
    assert FATAL in proc.stderr, _out(proc)


_FORGED_COMPANIONS = {
    "app.bin.cyclonedx.att.jsonl": b"MZ\x90\x00 this is not an attestation\n",
    "app.bin.cyclonedx.att.jsonl.cert": b"MZ\x90\x00 also anything\n",
    "product.vex.json": b'{"vulnerabilities":[{"id":"CVE-2099-0001","analysis":{"state":"not_affected"}}]}',
    "gate-report.json": b'{"verdict":"PASS (forged)"}',
}


def _release_with_companions(tmp_path: Path) -> Release:
    """SBOM and signature inside dist (dist == delivery), next to forged kit companions (reviewer exp4)."""
    rel = Release(tmp_path)
    shutil.move(str(rel.sbom), str(rel.dist / rel.sbom.name))
    shutil.move(str(rel.sig), str(rel.dist / rel.sig.name))
    rel.sbom, rel.sig = rel.dist / rel.sbom.name, rel.dist / rel.sig.name
    for name, data in _FORGED_COMPANIONS.items():
        (rel.dist / name).write_bytes(data)
    return rel


def test_dist_companion_files_are_findings_by_default(tmp_path: Path, runner: str) -> None:
    """N5: VEX, gate report and attestation are not covered by the SBOM signature: unverified = finding."""
    rel = _release_with_companions(tmp_path)
    env, _ = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel, artifact=None, dist_dir=rel.dist))
    text = proc.stdout + proc.stderr
    assert proc.returncode == 1, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)
    for name in _FORGED_COMPANIONS:
        assert f"DIST_FILE_UNCOVERED: {name} (" in text, f"{name}\n{_out(proc)}"
        assert f"DIST_EXEMPT: {name}" not in text, f"{name}\n{_out(proc)}"
    assert "DIST_COMPANION_UNVERIFIED" not in text, _out(proc)
    assert "DIST_COVERAGE: 2 of 6 files covered by the SBOM (exempt: 2)" in text, _out(proc)


def test_dist_companion_files_with_switch_pass_but_are_named_unverified(tmp_path: Path, runner: str) -> None:
    # Offen 29.11. (CR-L04): the forged attestation is no unverified companion any more - an attestation is
    # verified and a forged one is a finding even with the switch (tests/test_offen_release.py); the other three stay.
    rel = _release_with_companions(tmp_path)
    (rel.dist / "app.bin.cyclonedx.att.jsonl").unlink()
    names = [n for n in _FORGED_COMPANIONS if n != "app.bin.cyclonedx.att.jsonl"]
    env, _ = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel, artifact=None, dist_dir=rel.dist), switches=("allow_companions",))
    assert proc.returncode == 0, _out(proc)
    for name in names:
        assert f"DIST_COMPANION_UNVERIFIED: {name}" in proc.stdout, f"{name}\n{_out(proc)}"
        assert f"DIST_EXEMPT: {name}" not in proc.stdout, f"{name}\n{_out(proc)}"
    assert "DIST_COVERAGE: 2 of 2 files covered by the SBOM (exempt: 2, unverified companions: 3)" in proc.stdout, _out(proc)
    last = [l for l in proc.stdout.splitlines() if l.strip()][-1]
    assert last.startswith("RELEASE_SBOM_VERIFIED:") and last.endswith("(3 companion file(s) NOT verified)"), _out(proc)


def test_dist_attestation_without_owner_is_a_finding_even_with_switch(tmp_path: Path, runner: str) -> None:
    """Only the attestation of a shipped file is a companion - not every *.cyclonedx.att.jsonl (mutation M02)."""
    rel = Release(tmp_path)
    (rel.dist / "ghost.bin.cyclonedx.att.jsonl").write_bytes(b"MZ payload named like an attestation\n")
    # Offen 29.11. (CR-L04): the attestation itself is verified now; its certificate is still an unverified companion
    (rel.dist / "app.bin.cyclonedx.att.jsonl.cert").write_text("-----BEGIN CERTIFICATE-----\n", encoding="ascii")
    env, _ = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel, artifact=None, dist_dir=rel.dist), switches=("allow_companions",))
    text = proc.stdout + proc.stderr
    assert proc.returncode == 1, _out(proc)
    assert "DIST_FILE_UNCOVERED: ghost.bin.cyclonedx.att.jsonl (" in text, _out(proc)
    assert "DIST_COMPANION_UNVERIFIED: app.bin.cyclonedx.att.jsonl.cert" in text, _out(proc)


def test_companion_names_and_markers_are_the_same_in_sh_and_ps1() -> None:
    """Source binding: the two variants must list the same kit companions and emit the same markers."""
    import re as _re

    sh = VERIFY_SH.read_text(encoding="utf-8")
    ps = VERIFY_PS1.read_text(encoding="utf-8")
    sh_names = _re.search(r'for kit_name in \(([^)]*)\):', sh).group(1)
    ps_names = _re.search(r"foreach \(\$kitName in @\(([^)]*)\)\)", ps).group(1)
    norm = lambda s: [x.strip().strip("'\"") for x in s.split(",") if x.strip()]  # noqa: E731
    assert norm(sh_names) == norm(ps_names) == ["product.vex.json", "product.cdx.vex.json", "gate-report.json"]
    for marker in ("DIST_COMPANION_UNVERIFIED: ", "companion file(s) NOT verified", "unverified companions: ",
                   "exactly one PEM 'PUBLIC KEY' block and nothing else", "openssl pkey -pubin -in cosign.pub -outform DER"):
        assert marker in sh and marker in ps, marker


@pytest.mark.skipif(os.name != "nt", reason="directory junctions exist only on Windows")
def test_dist_junction_is_a_finding_and_not_followed(tmp_path: Path, runner: str) -> None:
    """A junction in dist could pull in any folder; it is reported, never walked (mutation M01)."""
    rel = Release(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "evil.dll").write_bytes(b"MZ evil")
    junction = rel.dist / "plugins"
    subprocess.run(["cmd", "/c", "mklink", "/J", str(junction), str(outside)], check=True, capture_output=True)
    try:
        env, _ = _fake_env(tmp_path, runner)
        proc = _run(runner, "verify", env, _verify_args(rel, artifact=None, dist_dir=rel.dist))
    finally:
        subprocess.run(["cmd", "/c", "rmdir", str(junction)], check=True, capture_output=True)
    text = proc.stdout + proc.stderr
    assert (outside / "evil.dll").is_file(), "junction target was touched"
    assert proc.returncode == 1, _out(proc)
    assert "DIST_FILE_UNCOVERED: plugins (link or special entry, not followed)" in text, _out(proc)
    assert "evil.dll" not in text, _out(proc)
    assert "DIST_COVERAGE: 2 of 3 files covered" in text, _out(proc)


# ----------------------------------------------------------------------------------------------
# CR-L03: a key shipped with the release is never a trust anchor
# ----------------------------------------------------------------------------------------------


def _attacker_release(tmp_path: Path) -> tuple[Release, Path]:
    """Attacker swaps the SBOM, signs it with an own key and ships the matching cosign.pub."""
    rel = Release(tmp_path)
    att_key, att_pub = _fake_keypair(tmp_path / "attacker")
    doc = json.loads(rel.sbom.read_text(encoding="utf-8"))
    doc["components"][0]["version"] = "9.9.9-evil"
    write_text_nl(rel.sbom, json.dumps(doc, indent=2), encoding="utf-8", newline="\n")
    rel.resign(att_key)
    shipped = rel.release / "cosign.pub"
    shutil.copy2(att_pub, shipped)
    return rel, shipped


def _assert_fingerprint_required(proc: subprocess.CompletedProcess) -> None:
    assert proc.returncode == 2, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)
    assert "PUBKEY_TRUST_ANCHOR" not in proc.stdout, _out(proc)
    # the message says what is missing, where it comes from and how to compute it
    for needle in (FATAL, FPR_ENV, "--pubkey-sha256", "-PubKeySha256", "out of band", "openssl pkey -pubin"):
        assert needle in proc.stderr, f"{needle!r} missing\n{_out(proc)}"


def test_shipped_key_without_anchor_is_exit_2(tmp_path: Path, runner: str) -> None:
    rel, shipped = _attacker_release(tmp_path)
    env, log = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel, pubkey=shipped, pubkey_sha256=None))
    _assert_fingerprint_required(proc)
    assert _calls(log) == []


def test_key_outside_the_delivery_without_fingerprint_is_exit_2(tmp_path: Path, runner: str) -> None:
    """N2/N3: the key's path is no trust anchor (parent folder, 8.3 name, junction all defeated it)."""
    rel = Release(tmp_path)
    env, log = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel, pubkey_sha256=None))
    _assert_fingerprint_required(proc)
    assert "outside the delivery" not in proc.stdout + proc.stderr, _out(proc)
    assert _calls(log) == []


def test_key_in_the_parent_of_the_delivery_without_fingerprint_is_exit_2(tmp_path: Path, runner: str) -> None:
    """N2 (reviewer exp2): key in the delivery root, SBOM and binary in subfolders - formerly rc 0."""
    rel, shipped = _attacker_release(tmp_path)
    sub = rel.release / "sbom"
    sub.mkdir()
    shutil.move(str(rel.sbom), str(sub / rel.sbom.name))
    shutil.move(str(rel.sig), str(sub / rel.sig.name))
    env, log = _fake_env(tmp_path, runner)
    args = _verify_args(rel, pubkey=shipped, pubkey_sha256=None, sbom=sub / rel.sbom.name, signature=sub / rel.sig.name)
    proc = _run(runner, "verify", env, args)
    _assert_fingerprint_required(proc)
    assert _calls(log) == []


def test_fingerprint_with_surrounding_whitespace_is_accepted(tmp_path: Path, runner: str) -> None:
    """Copy & paste from a portal adds blanks; both shells trim the same way (mutation M03)."""
    rel = Release(tmp_path)
    env, _ = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel, pubkey_sha256=f"  sha256:{_pub_fingerprint(rel.pub)}  "))
    assert proc.returncode == 0, _out(proc)
    assert "PUBKEY_TRUST_ANCHOR: fingerprint sha256:" in proc.stdout, _out(proc)


def _other_pem_block(label: str) -> str:
    return _pem(label, secrets.token_bytes(48))


@pytest.mark.parametrize(
    "layout",
    ["rsa-block-before", "second-public-key-after", "certificate-after", "text-before", "text-after", "bom-before"],
)
def test_key_file_with_anything_but_one_public_key_block_is_exit_2(tmp_path: Path, runner: str, layout: str) -> None:
    """N1: the fingerprint must cover exactly the bytes cosign uses. cosign takes the FIRST PEM block of any
    type; an attacker block before the vendor key used to pass with the vendor's fingerprint (rc 0)."""
    rel = Release(tmp_path)
    legit = rel.pub.read_text(encoding="ascii")
    att_key, att_pub = _fake_keypair(tmp_path / "attacker")
    rel.resign(att_key)
    content = {
        "rsa-block-before": att_pub.read_text(encoding="ascii").replace("PUBLIC KEY", "RSA PUBLIC KEY") + legit,
        "second-public-key-after": legit + att_pub.read_text(encoding="ascii"),
        "certificate-after": legit + _other_pem_block("CERTIFICATE"),
        "text-before": "Vendor key, valid until 2030\n" + legit,
        "text-after": legit + "-- signed off by release engineering\n",
        "bom-before": "\ufeff" + legit,
    }[layout]
    crafted = rel.release / "cosign.pub"
    crafted.write_bytes(content.encode("utf-8"))
    env, log = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel, pubkey=crafted, pubkey_sha256=_pub_fingerprint(rel.pub)))
    assert proc.returncode == 2, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout and "PUBKEY_TRUST_ANCHOR" not in proc.stdout, _out(proc)
    assert "exactly one PEM 'PUBLIC KEY' block" in proc.stderr, _out(proc)
    assert _calls(log) == [], "cosign must not be asked with an ambiguous key file"


def test_cosign_reads_the_canonical_key_rewritten_from_the_fingerprinted_der(tmp_path: Path, runner: str) -> None:
    """N1: blanks/CRLF around the single block are allowed; cosign gets a fresh PEM of exactly that DER."""
    rel = Release(tmp_path)
    canonical = rel.pub.read_text(encoding="ascii")
    sloppy = rel.release / "cosign.pub"
    body = canonical.replace("\n", "\r\n")
    sloppy.write_bytes(("\r\n  \t\r\n" + body + "\r\n\r\n   ").encode("ascii"))
    keylog = tmp_path / "keys_read.jsonl"
    env, log = _fake_env(tmp_path, runner, FAKE_COSIGN_KEYLOG=str(keylog))
    proc = _run(runner, "verify", env, _verify_args(rel, pubkey=sloppy, signature=rel.sig))
    assert proc.returncode == 0, _out(proc)
    reads = [json.loads(l) for l in keylog.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(reads) == 1 and reads[0]["cmd"] == "verify-blob", reads
    assert reads[0]["text"] == canonical, reads[0]["text"]
    call = [c for c in _calls(log) if c[:1] == ["verify-blob"]][0]
    _assert_canonical_key_copy(_opt(call, "--key") or "", sloppy)


def test_shipped_key_inside_dist_without_anchor_is_exit_2(tmp_path: Path, runner: str) -> None:
    rel = Release(tmp_path)
    shipped = rel.dist / "keys" / "cosign.pub"
    shipped.parent.mkdir()
    shutil.copy2(rel.pub, shipped)
    sbom_elsewhere = tmp_path / "sbom_out"
    sbom_elsewhere.mkdir()
    shutil.copy2(rel.sbom, sbom_elsewhere / rel.sbom.name)
    shutil.copy2(rel.sig, sbom_elsewhere / rel.sig.name)
    env, _ = _fake_env(tmp_path, runner)
    args = _verify_args(
        rel,
        pubkey=shipped,
        pubkey_sha256=None,
        sbom=sbom_elsewhere / rel.sbom.name,
        signature=sbom_elsewhere / rel.sig.name,
        artifact=None,
        dist_dir=rel.dist,
    )
    proc = _run(runner, "verify", env, args)
    _assert_fingerprint_required(proc)


def test_attacker_key_with_expected_fingerprint_is_a_finding(tmp_path: Path, runner: str) -> None:
    rel, shipped = _attacker_release(tmp_path)
    env, log = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel, pubkey=shipped, pubkey_sha256=_pub_fingerprint(rel.pub)))
    assert proc.returncode == 1, _out(proc)
    assert "PUBKEY_FINGERPRINT_MISMATCH" in proc.stderr, _out(proc)
    assert _calls(log) == []


def test_shipped_key_with_matching_fingerprint_parameter_passes(tmp_path: Path, runner: str) -> None:
    rel = Release(tmp_path)
    shipped = rel.release / "cosign.pub"
    shutil.copy2(rel.pub, shipped)
    fpr = _pub_fingerprint(rel.pub)
    env, log = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel, pubkey=shipped, pubkey_sha256=f"SHA256:{fpr.upper()}"))
    assert proc.returncode == 0, _out(proc)
    assert f"PUBKEY_TRUST_ANCHOR: fingerprint sha256:{fpr}" in proc.stdout, _out(proc)
    call = [c for c in _calls(log) if c[:1] == ["verify-blob"]][0]
    _assert_canonical_key_copy(_opt(call, "--key") or "", shipped)


def test_shipped_key_with_matching_fingerprint_env_passes(tmp_path: Path, runner: str) -> None:
    rel = Release(tmp_path)
    shipped = rel.release / "cosign.pub"
    shutil.copy2(rel.pub, shipped)
    env, _ = _fake_env(tmp_path, runner, **{FPR_ENV: _pub_fingerprint(rel.pub)})
    proc = _run(runner, "verify", env, _verify_args(rel, pubkey=shipped, pubkey_sha256=None))
    assert proc.returncode == 0, _out(proc)
    assert "PUBKEY_TRUST_ANCHOR: fingerprint sha256:" in proc.stdout, _out(proc)


def test_outside_key_with_wrong_fingerprint_is_a_finding(tmp_path: Path, runner: str) -> None:
    rel = Release(tmp_path)
    env, _ = _fake_env(tmp_path, runner, **{FPR_ENV: "0" * 64})
    proc = _run(runner, "verify", env, _verify_args(rel, pubkey_sha256=None))
    assert proc.returncode == 1, _out(proc)
    assert "PUBKEY_FINGERPRINT_MISMATCH" in proc.stderr, _out(proc)


def test_malformed_fingerprint_is_exit_2(tmp_path: Path, runner: str) -> None:
    rel = Release(tmp_path)
    env, _ = _fake_env(tmp_path, runner)
    proc = _run(runner, "verify", env, _verify_args(rel, pubkey_sha256="abc123"))
    assert proc.returncode == 2, _out(proc)


# ----------------------------------------------------------------------------------------------
# CR-T01: invoke_sbom_signing.sh / Invoke-SbomSigning.ps1 with the cosign double
# ----------------------------------------------------------------------------------------------


def _sign_setup(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    key, pub = _fake_keypair(tmp_path / "keys")
    out = tmp_path / "out"
    out.mkdir()
    sbom = out / "product.cdx.json"
    _write_sbom(sbom, root_hashes=[], components=[{"type": "library", "name": "x", "version": "1"}])
    return key, pub, out, sbom


def test_sign_valid_signs_and_self_verifies(tmp_path: Path, runner: str) -> None:
    key, pub, out, sbom = _sign_setup(tmp_path)
    art = tmp_path / "app.bin"
    art.write_bytes(b"binary\n")
    env, log = _fake_env(tmp_path, runner, COSIGN_PASSWORD="pw")
    proc = _run(runner, "sign", env, {"sbom": sbom, "key": key, "out_dir": out, "artifact": art, "pubkey": pub})
    assert proc.returncode == 0, _out(proc)
    sig = out / "product.cdx.json.sig"
    assert sig.read_text(encoding="ascii") == _fake_sign(key, sbom)
    assert (out / "app.bin.cyclonedx.att.jsonl").stat().st_size > 0
    for marker in ("SIGNED_SBOM:", "ATTESTED_ARTIFACT:", "VERIFIED_SBOM_SIGNATURE:"):
        assert marker in proc.stdout, _out(proc)
    calls = _calls(log)
    sign = [c for c in calls if c[:1] == ["sign-blob"]]
    assert len(sign) == 1, calls
    assert _same_path(_opt(sign[0], "--key") or "", key) and "--tlog-upload=false" in sign[0], sign
    assert _same_path(_opt(sign[0], "--output-signature") or "", sig) and _same_path(sign[0][-1], sbom), sign
    attest = [c for c in calls if c[:1] == ["attest-blob"]]
    assert len(attest) == 1 and _same_path(_opt(attest[0], "--predicate") or "", sbom), attest
    # G2-release-09: cosign attest-blob runs in the artifact's folder and gets only the file name (subject name)
    assert attest[0][-1] == art.name, attest
    verify = [c for c in calls if c[:1] == ["verify-blob"]]
    assert len(verify) == 1 and _same_path(_opt(verify[0], "--key") or "", pub), verify


def test_sign_cosign_missing_is_exit_2(tmp_path: Path, runner: str) -> None:
    key, _, out, sbom = _sign_setup(tmp_path)
    env = _base_env(tmp_path)
    env["COSIGN_PASSWORD"] = "pw"
    proc = _run(runner, "sign", env, {"sbom": sbom, "key": key, "out_dir": out})
    assert proc.returncode == 2, _out(proc)
    assert FATAL in proc.stderr, _out(proc)
    assert not (out / "product.cdx.json.sig").exists()


def test_sign_cosign_failure_fails(tmp_path: Path, runner: str) -> None:
    key, _, out, sbom = _sign_setup(tmp_path)
    env, log = _fake_env(tmp_path, runner, COSIGN_PASSWORD="pw", FAKE_COSIGN_MODE="fail")
    proc = _run(runner, "sign", env, {"sbom": sbom, "key": key, "out_dir": out})
    assert proc.returncode == 1, _out(proc)
    assert "SIGNED_SBOM" not in proc.stdout, _out(proc)
    assert any(c[:1] == ["sign-blob"] for c in _calls(log)), _calls(log)


def test_sign_cosign_error_after_writing_fails(tmp_path: Path, runner: str) -> None:
    """cosign writes the .sig but exits non-zero: the exit code decides, not the file (catches `|| true`)."""
    key, _, out, sbom = _sign_setup(tmp_path)
    env, _ = _fake_env(tmp_path, runner, COSIGN_PASSWORD="pw", FAKE_COSIGN_MODE="partial")
    proc = _run(runner, "sign", env, {"sbom": sbom, "key": key, "out_dir": out})
    assert (out / "product.cdx.json.sig").is_file(), "double did not write the signature"
    assert proc.returncode == 1, _out(proc)
    assert "SIGNED_SBOM" not in proc.stdout, _out(proc)


def test_sign_stale_signature_is_not_success(tmp_path: Path, runner: str) -> None:
    """CR-L05 (stale .sig): cosign claims success but writes nothing; an old .sig must not count."""
    key, _, out, sbom = _sign_setup(tmp_path)
    (out / "product.cdx.json.sig").write_text("OLD-SIGNATURE-FROM-LAST-BUILD", encoding="ascii")
    env, _ = _fake_env(tmp_path, runner, COSIGN_PASSWORD="pw", FAKE_COSIGN_MODE="silent")
    proc = _run(runner, "sign", env, {"sbom": sbom, "key": key, "out_dir": out})
    assert proc.returncode == 1, _out(proc)
    assert "SIGNED_SBOM" not in proc.stdout, _out(proc)


@pytest.mark.parametrize(
    "content",
    [b"", b"  \r\n\t\n", b"\xef\xbb\xbf", b"\xef\xbb\xbf\r\n", "\u00a0\n".encode(), "\u3000\u2028 \u0085".encode(),
     b"\xef\xbb\xbf\x0b\x0c\r\n"],
    ids=["zero-bytes", "whitespace", "bom-only", "bom-crlf", "nbsp", "unicode-spaces", "bom-vt-ff"],
)
def test_sign_empty_sbom_is_exit_2(tmp_path: Path, runner: str, content: bytes) -> None:
    """CR-L13 / N9: an empty SBOM is not signed; a BOM and Unicode white space count as empty in both shells."""
    key, _, out, sbom = _sign_setup(tmp_path)
    sbom.write_bytes(content)
    env, log = _fake_env(tmp_path, runner, COSIGN_PASSWORD="pw")
    proc = _run(runner, "sign", env, {"sbom": sbom, "key": key, "out_dir": out})
    assert proc.returncode == 2, _out(proc)
    assert FATAL in proc.stderr, _out(proc)
    assert not [c for c in _calls(log) if c[:1] == ["sign-blob"]]


@pytest.mark.parametrize(
    "content",
    ["\u200b".encode(), "\ufeff\ufeff".encode(), b"\xa0", b"\xef\xbb\xbfx", b"\x1c\x1d"],
    ids=["zero-width-space", "two-boms", "latin1-nbsp-byte", "bom-then-text", "info-separators"],
)
def test_sign_non_white_space_content_is_signed_by_both_shells(tmp_path: Path, runner: str, content: bytes) -> None:
    """N9 boundary: only a leading BOM and Unicode White_Space are 'empty'; anything else is content."""
    key, _, out, sbom = _sign_setup(tmp_path)
    sbom.write_bytes(content)
    env, log = _fake_env(tmp_path, runner, COSIGN_PASSWORD="pw")
    proc = _run(runner, "sign", env, {"sbom": sbom, "key": key, "out_dir": out})
    assert proc.returncode == 0, _out(proc)
    assert len([c for c in _calls(log) if c[:1] == ["sign-blob"]]) == 1, _calls(log)


def test_sign_removes_stale_bundle_and_cert_in_every_mode(tmp_path: Path, runner: str) -> None:
    """N7: signing without --bundle left last build's .bundle/.cert; the verifier then picked the old bundle."""
    key, pub, out, sbom = _sign_setup(tmp_path)
    art_dir = tmp_path / "art"
    art_dir.mkdir()
    app = art_dir / "app.bin"
    app.write_bytes(b"binary\n")
    _write_sbom(sbom, root_hashes=[_sha512(app)], components=[{"type": "library", "name": "x", "version": "1"}])
    stale = {s: out / f"product.cdx.json{s}" for s in (".sig", ".bundle", ".cert")}
    for path in stale.values():
        path.write_text("OLD-OUTPUT-FROM-LAST-BUILD", encoding="ascii")
    env, _ = _fake_env(tmp_path, runner, COSIGN_PASSWORD="pw")
    proc = _run(runner, "sign", env, {"sbom": sbom, "key": key, "out_dir": out})
    assert proc.returncode == 0, _out(proc)
    for suffix in (".bundle", ".cert"):
        assert not stale[suffix].exists(), f"stale {suffix} survived\n{_out(proc)}"
        assert f"REMOVED_STALE_OUTPUT: " in proc.stdout and f"product.cdx.json{suffix}" in proc.stdout, _out(proc)
    assert stale[".sig"].read_text(encoding="ascii") == _fake_sign(key, sbom)
    verify = _run(runner, "verify", env, {"pubkey": pub, "sbom": sbom, "signature": stale[".sig"], "artifact": app,
                                          "pubkey_sha256": _pub_fingerprint(pub)})
    assert verify.returncode == 0, _out(verify)
    assert "BUNDLE_VERIFIED" not in verify.stdout, _out(verify)


def test_sign_rejects_unpinned_cosign(tmp_path: Path, runner: str) -> None:
    key, _, out, sbom = _sign_setup(tmp_path)
    env, log = _fake_env(tmp_path, runner, COSIGN_PASSWORD="pw", FAKE_COSIGN_VERSION="v2.4.3")
    proc = _run(runner, "sign", env, {"sbom": sbom, "key": key, "out_dir": out})
    assert proc.returncode == 1, _out(proc)
    assert "2.5.x" in proc.stderr + proc.stdout, _out(proc)
    assert not [c for c in _calls(log) if c[:1] == ["sign-blob"]]


def test_sign_requires_cosign_password(tmp_path: Path, runner: str) -> None:
    key, _, out, sbom = _sign_setup(tmp_path)
    env, log = _fake_env(tmp_path, runner)
    proc = _run(runner, "sign", env, {"sbom": sbom, "key": key, "out_dir": out})
    assert proc.returncode == 1, _out(proc)
    assert _calls(log) == []


def test_sign_self_verification_failure_fails(tmp_path: Path, runner: str) -> None:
    key, _, out, sbom = _sign_setup(tmp_path)
    _, wrong_pub = _fake_keypair(tmp_path / "other")
    env, _ = _fake_env(tmp_path, runner, COSIGN_PASSWORD="pw")
    proc = _run(runner, "sign", env, {"sbom": sbom, "key": key, "out_dir": out, "pubkey": wrong_pub})
    assert proc.returncode == 1, _out(proc)
    assert "VERIFIED_SBOM_SIGNATURE" not in proc.stdout, _out(proc)


# ----------------------------------------------------------------------------------------------
# real cosign (skipped without a cosign binary)
# ----------------------------------------------------------------------------------------------


def _real_env(tmp_path: Path) -> dict[str, str]:
    # review 3, P3-7: a cosign that is there but does not answer is a failure here, not a skip
    assert not REAL_COSIGN_PROBLEM, REAL_COSIGN_PROBLEM
    env = _base_env(tmp_path)
    env["COSIGN_PASSWORD"] = "reviewfix-test-only"
    return env


def _real_keypair(directory: Path, env: dict[str, str]) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [REAL_COSIGN, "generate-key-pair"], cwd=str(directory), env=env, capture_output=True, text=True,
        timeout=COSIGN_STEP_TIMEOUT
    )
    assert proc.returncode == 0, proc.stderr
    return directory / "cosign.key", directory / "cosign.pub"


def _real_sign(key: Path, blob: Path, sig: Path, env: dict[str, str]) -> None:
    proc = subprocess.run(
        [REAL_COSIGN, "sign-blob", "--yes", "--key", str(key), "--tlog-upload=false", "--output-signature", str(sig), str(blob)],
        env=env,
        capture_output=True,
        text=True,
        timeout=COSIGN_STEP_TIMEOUT,
    )
    assert proc.returncode == 0, proc.stderr


def _real_release(tmp_path: Path) -> tuple[Release, dict[str, str]]:
    env = _real_env(tmp_path)
    rel = Release(tmp_path, sign=False)
    rel.key, rel.pub = _real_keypair(tmp_path / "realkeys", env)
    _real_sign(rel.key, rel.sbom, rel.sig, env)
    return rel, env


@real_cosign
def test_real_cosign_verify_valid_tampered_and_wrong_key(tmp_path: Path, runner: str) -> None:
    rel, env = _real_release(tmp_path)
    base = _verify_args(rel, artifact=None, dist_dir=rel.dist, cosign=REAL_COSIGN)
    proc = _run(runner, "verify", env, base)
    assert proc.returncode == 0, _out(proc)
    assert "SIGNATURE_VERIFIED" in proc.stdout and "RELEASE_SBOM_VERIFIED" in proc.stdout, _out(proc)

    _, other_pub = _real_keypair(tmp_path / "otherkeys", env)
    proc = _run(runner, "verify", env, {**base, "pubkey": other_pub, "pubkey_sha256": _pub_fingerprint(other_pub)})
    assert proc.returncode == 1, _out(proc)
    assert "PUBKEY_TRUST_ANCHOR" in proc.stdout and "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)

    rel.sbom.write_bytes(rel.sbom.read_bytes().replace(b"DemoApp", b"DemoApq"))
    proc = _run(runner, "verify", env, base)
    assert proc.returncode == 1, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)


@real_cosign
def test_real_cosign_shipped_key_needs_fingerprint(tmp_path: Path, runner: str) -> None:
    rel, env = _real_release(tmp_path)
    shipped = rel.release / "cosign.pub"
    shutil.copy2(rel.pub, shipped)
    base = _verify_args(rel, pubkey=shipped, cosign=REAL_COSIGN)
    proc = _run(runner, "verify", env, {**base, "pubkey_sha256": None})
    assert proc.returncode == 2, _out(proc)
    proc = _run(runner, "verify", env, {**base, "pubkey_sha256": _pub_fingerprint(rel.pub)})
    assert proc.returncode == 0, _out(proc)


@real_cosign
def test_real_cosign_key_outside_or_above_the_delivery_needs_fingerprint(tmp_path: Path, runner: str) -> None:
    """N2/N3 with real cosign: attacker key in the delivery root, SBOM in a subfolder (formerly rc 0)."""
    rel, env = _real_release(tmp_path)
    att_key, att_pub = _real_keypair(tmp_path / "attacker", env)
    sub = rel.release / "sbom"
    sub.mkdir()
    sbom, sig = sub / rel.sbom.name, sub / rel.sig.name
    shutil.move(str(rel.sbom), str(sbom))
    rel.sig.unlink()
    _real_sign(att_key, sbom, sig, env)
    shipped = rel.release / "cosign.pub"
    shutil.copy2(att_pub, shipped)
    args = {"pubkey": shipped, "sbom": sbom, "signature": sig, "artifact": rel.app, "cosign": REAL_COSIGN}
    proc = _run(runner, "verify", env, args)
    _assert_fingerprint_required(proc)
    proc = _run(runner, "verify", env, {**args, "pubkey_sha256": _pub_fingerprint(rel.pub)})
    assert proc.returncode == 1 and "PUBKEY_FINGERPRINT_MISMATCH" in proc.stderr, _out(proc)


@real_cosign
def test_real_cosign_rsa_block_before_the_vendor_key_is_refused(tmp_path: Path, runner: str) -> None:
    """N1 with real cosign (reviewer exp1): cosign uses the first PEM block; formerly RELEASE_SBOM_VERIFIED rc 0."""
    crypto = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.rsa", reason="cryptography needed for RSA")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    rel, env = _real_release(tmp_path)
    vendor_fpr = _pub_fingerprint(rel.pub)
    priv = crypto.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pem = priv.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.PKCS1)
    rel.app.write_bytes(b"MZ EVIL payload of the attacker\n")
    _write_sbom(rel.sbom, root_hashes=[_sha512(rel.app)], components=[{"type": "library", "name": "x", "version": "1"}])
    rel.sig.write_text(base64.b64encode(priv.sign(rel.sbom.read_bytes(), padding.PKCS1v15(), hashes.SHA256())).decode(),
                       encoding="ascii")
    crafted = rel.release / "cosign.pub"
    crafted.write_bytes(rsa_pem + rel.pub.read_bytes())
    # precondition of the attack: cosign itself accepts the crafted file (it takes the RSA block)
    direct = subprocess.run([REAL_COSIGN, "verify-blob", "--key", str(crafted), "--signature", str(rel.sig),
                             "--insecure-ignore-tlog", str(rel.sbom)], env=env, capture_output=True, text=True, timeout=120)
    assert direct.returncode == 0, "attack precondition changed: cosign no longer takes the first block\n" + direct.stderr
    proc = _run(runner, "verify", env, _verify_args(rel, pubkey=crafted, pubkey_sha256=vendor_fpr, cosign=REAL_COSIGN))
    assert proc.returncode == 2, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)
    assert "exactly one PEM 'PUBLIC KEY' block" in proc.stderr, _out(proc)


@real_cosign
def test_real_cosign_signing_script_roundtrip(tmp_path: Path, runner: str) -> None:
    """Signing script with real cosign; only `cosign version` is answered by a shim (local cosign is not 2.5.x)."""
    env = _real_env(tmp_path)
    key, pub = _real_keypair(tmp_path / "realkeys", env)
    out = tmp_path / "out"
    out.mkdir()
    sbom = out / "product.cdx.json"
    _write_sbom(sbom, root_hashes=[], components=[{"type": "library", "name": "x", "version": "1"}])
    shim = _install_shim(tmp_path, VERSION_SHIM_PY, "version_shim")
    env = _env_with_shim(tmp_path, runner, shim, REAL_COSIGN_EXE=REAL_COSIGN, COSIGN_PASSWORD=env["COSIGN_PASSWORD"])
    proc = _run(runner, "sign", env, {"sbom": sbom, "key": key, "out_dir": out, "pubkey": pub}, switches=("bundle",))
    assert proc.returncode == 0, _out(proc)
    assert "VERIFIED_SBOM_SIGNATURE:" in proc.stdout, _out(proc)
    sig = out / "product.cdx.json.sig"
    check = subprocess.run(
        [REAL_COSIGN, "verify-blob", "--key", str(pub), "--signature", str(sig), "--insecure-ignore-tlog", str(sbom)],
        env=_real_env(tmp_path),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert check.returncode == 0, check.stderr
    bundle_check = subprocess.run(
        [REAL_COSIGN, "verify-blob", "--key", str(pub), "--bundle", str(out / "product.cdx.json.bundle"),
         "--insecure-ignore-tlog", str(sbom)],
        env=_real_env(tmp_path),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert bundle_check.returncode == 0, bundle_check.stderr


@real_cosign
def test_real_cosign_unpinned_version_is_refused_by_signing(tmp_path: Path, runner: str) -> None:
    env = _real_env(tmp_path)
    version = subprocess.run([REAL_COSIGN, "version", "--json"], capture_output=True, text=True, timeout=60).stdout
    if '"v2.5.' in version:
        pytest.skip("local cosign is 2.5.x; the refusal path for other versions is covered by the cosign double")
    key, _ = _real_keypair(tmp_path / "realkeys", env)
    out = tmp_path / "out"
    out.mkdir()
    sbom = out / "product.cdx.json"
    _write_sbom(sbom, root_hashes=[], components=[{"type": "library", "name": "x", "version": "1"}])
    proc = _run(runner, "sign", env, {"sbom": sbom, "key": key, "out_dir": out, "cosign": REAL_COSIGN})
    assert proc.returncode == 1, _out(proc)
    assert not (out / "product.cdx.json.sig").exists()
