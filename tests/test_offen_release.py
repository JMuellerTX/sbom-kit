"""Offene Punkte 29.11.2026, Bereich release: Rest von CR-L04 (Attestierung) und CR-L05 (cosign-Binaerdatei).

CR-L04 (Rest): ``<datei>.cyclonedx.att.jsonl`` wird kryptografisch geprueft (cosign verify-blob-attestation mit
dem per Fingerabdruck gepinnten Schluessel, --type cyclonedx) und zusaetzlich vom Skript selbst: DSSE-Umschlag,
in-toto-Aussage, Praedikatstyp, genau ein Subjekt mit dem sha256 der beschriebenen Datei, Praedikat == gelieferte
SBOM. Eine vorhandene, aber ungueltige Attestierung ist immer ein Befund (rc 1), auch mit
--allow-unverified-companions. Fehlt sie, ist das nur mit --require-attestation ein Befund.

CR-L05 (Rest): --cosign-sha256 / -CosignSha256 / SBOMKIT_COSIGN_SHA256 pinnt die cosign-Datei, die danach
ausgefuehrt wird; Abweichung rc 2; ohne Pin sagt eine Zeile, dass nichts gepinnt und die Version Selbstauskunft ist.

Jeder Fall laeuft gegen sh, PS 5.1 und pwsh 7; die Attestierungsfaelle mit der cosign-Attrappe (``fake``) und mit
echtem cosign (``real``, offline, ohne Rekor). Hilfsfunktionen kommen aus test_reviewfix_release.
"""

from __future__ import annotations

import base64
import hashlib
import importlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from py39_compat import write_text_nl  # Path.write_text(newline=) needs Python 3.10

base = importlib.import_module("test_reviewfix_release")
runner = base.runner  # Fixture (sh / ps51 / ps7)

REAL_COSIGN = base.REAL_COSIGN
FATAL = base.FATAL
PIN_ENV = "SBOMKIT_COSIGN_SHA256"
REQ_ENV = "SBOMKIT_REQUIRE_ATTESTATION"
ATT = ".cyclonedx.att.jsonl"
CDX_TYPE = "https://cyclonedx.org/bom"

VFLAGS = dict(base.VERIFY_FLAGS, attestation=("--attestation", "-Attestation"),
              cosign_sha256=("--cosign-sha256", "-CosignSha256"))
VSWITCH = dict(base.VERIFY_SWITCHES, require_attestation=("--require-attestation", "-RequireAttestation"))
SFLAGS = dict(base.SIGN_FLAGS, cosign_sha256=("--cosign-sha256", "-CosignSha256"))
SSWITCH = dict(base.SIGN_SWITCHES)
PATH_KEYS = set(base.PATH_KEYS) | {"attestation"}


def _run(runner_name: str, which: str, env: dict[str, str], args: dict[str, object],
         switches: tuple[str, ...] = ()) -> subprocess.CompletedProcess:
    flags = VFLAGS if which == "verify" else SFLAGS
    sw_table = VSWITCH if which == "verify" else SSWITCH
    script = {"verify": (base.VERIFY_SH, base.VERIFY_PS1), "sign": (base.SIGN_SH, base.SIGN_PS1)}[which]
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
        cmd.append(base._p(runner_name, value) if key in PATH_KEYS else str(value))
    for sw in switches:
        cmd.append(sw_table[sw][idx])
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=300, cwd=str(base.KIT_ROOT))


_out = base._out


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


# ----------------------------------------------------------------------------------------------
# Engines: cosign-Attrappe oder echtes cosign
# ----------------------------------------------------------------------------------------------


class FakeEngine:
    name = "fake"

    def __init__(self, tmp_path: Path, runner_name: str, **extra: str):
        self.env, self.log = base._fake_env(tmp_path, runner_name, **extra)
        self.cosign: str | None = None  # Attrappe liegt im PATH

    def keypair(self, directory: Path) -> tuple[Path, Path]:
        return base._fake_keypair(directory)

    def sign(self, key: Path, blob: Path, sig: Path) -> None:
        sig.write_text(base._fake_sign(key, blob), encoding="ascii")

    @staticmethod
    def _secret(key: Path) -> bytes:
        text = key.read_text(encoding="ascii")
        return base64.b64decode("".join(l for l in text.splitlines() if l and not l.startswith("-----")))

    def envelope_for(self, key: Path, statement_bytes: bytes) -> dict:
        sig = base64.b64encode(hashlib.sha256(self._secret(key) + b"DSSE" + statement_bytes).digest()).decode()
        return {"payloadType": "application/vnd.in-toto+json", "payload": base64.b64encode(statement_bytes).decode(),
                "signatures": [{"keyid": "", "sig": sig}]}

    def attest(self, key: Path, predicate: Path, blob: Path, out: Path, type_: str = "cyclonedx") -> None:
        ptype = {"cyclonedx": CDX_TYPE, "spdxjson": "https://spdx.dev/Document"}[type_]
        st = {"_type": "https://in-toto.io/Statement/v0.1", "predicateType": ptype,
              "subject": [{"name": blob.name, "digest": {"sha256": _sha256(blob)}}],
              "predicate": json.loads(predicate.read_text(encoding="utf-8"))}
        env = self.envelope_for(key, json.dumps(st, separators=(",", ":")).encode("utf-8"))
        out.write_text(json.dumps(env, separators=(",", ":")), encoding="ascii")

    def calls(self) -> list[list[str]]:
        return base._calls(self.log)


class RealEngine:
    name = "real"

    def __init__(self, tmp_path: Path, runner_name: str, **extra: str):
        self.env = base._real_env(tmp_path)
        self.env.update(extra)
        self.cosign: str | None = REAL_COSIGN

    def keypair(self, directory: Path) -> tuple[Path, Path]:
        return base._real_keypair(directory, self.env)

    def sign(self, key: Path, blob: Path, sig: Path) -> None:
        base._real_sign(key, blob, sig, self.env)

    def attest(self, key: Path, predicate: Path, blob: Path, out: Path, type_: str = "cyclonedx") -> None:
        proc = subprocess.run([REAL_COSIGN, "attest-blob", "--yes", "--key", str(key), "--tlog-upload=false",
                               "--predicate", str(predicate), "--type", type_, "--output-signature", str(out), str(blob)],
                              env=self.env, capture_output=True, text=True, timeout=120)
        assert proc.returncode == 0, proc.stderr

    def direct_verify(self, pub: Path, att: Path, blob: Path) -> subprocess.CompletedProcess:
        return subprocess.run([REAL_COSIGN, "verify-blob-attestation", "--key", str(pub), "--signature", str(att),
                               "--type", "cyclonedx", "--insecure-ignore-tlog", str(blob)],
                              env=self.env, capture_output=True, text=True, timeout=120)

    def calls(self) -> list[list[str]]:
        return []


@pytest.fixture(params=["fake", "real"])
def engine(request, tmp_path: Path, runner: str):
    if request.param == "real":
        if REAL_COSIGN is None:
            pytest.skip("no real cosign binary found: real attestations NOT tested")
        return RealEngine(tmp_path, runner)
    return FakeEngine(tmp_path, runner)


def _release(tmp_path: Path, engine) -> base.Release:
    rel = base.Release(tmp_path, sign=False)
    rel.key, rel.pub = engine.keypair(tmp_path / "vendorkeys")
    engine.sign(rel.key, rel.sbom, rel.sig)
    return rel


def _vargs(rel: base.Release, engine, **over: object) -> dict[str, object]:
    over.setdefault("cosign", engine.cosign)
    return base._verify_args(rel, **over)


def _other_sbom(rel: base.Release, directory: Path) -> Path:
    """Eine andere (aeltere) SBOM fuer dasselbe Artefakt: echte Lieferanten-Attestierung, falsches Praedikat."""
    directory.mkdir(parents=True, exist_ok=True)
    doc = json.loads(rel.sbom.read_text(encoding="utf-8"))
    doc["components"][0]["version"] = "4.5.5"
    other = directory / "old.cdx.json"
    write_text_nl(other, json.dumps(doc, indent=2), encoding="utf-8", newline="\n")
    return other


def _assert_not_verified(proc: subprocess.CompletedProcess, marker: str = "ATTESTATION_INVALID") -> None:
    assert proc.returncode == 1, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)
    assert marker in proc.stdout + proc.stderr, _out(proc)
    assert "ATTESTATION_VERIFIED" not in proc.stdout, _out(proc)


# ----------------------------------------------------------------------------------------------
# CR-L04 Rest (a): echte Attestierung -> geprueft und so gemeldet
# ----------------------------------------------------------------------------------------------


def test_attestation_next_to_sbom_is_verified_and_reported(tmp_path: Path, runner: str, engine) -> None:
    rel = _release(tmp_path, engine)
    att = rel.release / ("app.bin" + ATT)
    engine.attest(rel.key, rel.sbom, rel.app, att)
    proc = _run(runner, "verify", engine.env, _vargs(rel, engine))
    assert proc.returncode == 0, _out(proc)
    lines = [l for l in proc.stdout.splitlines() if l.startswith("ATTESTATION_VERIFIED: ")]
    assert len(lines) == 1, _out(proc)
    assert f"sha256:{_sha256(rel.app)}" in lines[0] and CDX_TYPE in lines[0], lines[0]
    assert "predicate = release SBOM" in lines[0], lines[0]
    if engine.name == "fake":
        calls = [c for c in engine.calls() if c[:1] == ["verify-blob-attestation"]]
        assert len(calls) == 1, engine.calls()
        call = calls[0]
        assert base._opt(call, "--type") == "cyclonedx", call
        assert "--insecure-ignore-tlog" in call, call
        assert base._same_path(call[-1], rel.app), call
        # derselbe gepinnte Schluessel wie die Signatur: die kanonische Kopie, nie die Datei des Empfaengers
        base._assert_canonical_key_copy(base._opt(call, "--key") or "", rel.pub)
        # cosign liest eine Kopie der Bytes, die das Skript geprueft hat
        assert not base._same_path(base._opt(call, "--signature") or "", att), call


def test_attestation_in_dist_is_verified_without_companion_switch(tmp_path: Path, runner: str, engine) -> None:
    rel = _release(tmp_path, engine)
    att = rel.dist / ("app.bin" + ATT)
    engine.attest(rel.key, rel.sbom, rel.app, att)
    proc = _run(runner, "verify", engine.env, _vargs(rel, engine, artifact=None, dist_dir=rel.dist))
    text = proc.stdout + proc.stderr
    assert proc.returncode == 0, _out(proc)
    assert "DIST_COMPANION_UNVERIFIED" not in text and "DIST_FILE_UNCOVERED" not in text, _out(proc)
    assert "DIST_COVERAGE: 2 of 2 files covered by the SBOM (exempt: 0, attestations: 1)" in proc.stdout, _out(proc)
    assert "ATTESTATION_VERIFIED: app.bin.cyclonedx.att.jsonl (" in proc.stdout, _out(proc)
    last = [l for l in proc.stdout.splitlines() if l.strip()][-1]
    assert last.startswith("RELEASE_SBOM_VERIFIED:"), _out(proc)


def test_attestation_of_a_component_file_is_bound_to_that_file(tmp_path: Path, runner: str, engine) -> None:
    rel = _release(tmp_path, engine)
    engine.attest(rel.key, rel.sbom, rel.helper, rel.dist / "lib" / ("helper.dll" + ATT))
    proc = _run(runner, "verify", engine.env, _vargs(rel, engine, artifact=None, dist_dir=rel.dist))
    assert proc.returncode == 0, _out(proc)
    assert "ATTESTATION_VERIFIED: lib/helper.dll.cyclonedx.att.jsonl (" in proc.stdout, _out(proc)
    assert f"sha256:{_sha256(rel.helper)}" in proc.stdout, _out(proc)


# ----------------------------------------------------------------------------------------------
# (b) fremder Schluessel, (c) anderes Artefakt, (d) andere SBOM im Praedikat
# ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["artifact", "dist-with-switch"])
def test_attestation_from_foreign_key_is_a_finding(tmp_path: Path, runner: str, engine, mode: str) -> None:
    rel = _release(tmp_path, engine)
    att_key, _ = engine.keypair(tmp_path / "attacker")
    folder = rel.release if mode == "artifact" else rel.dist
    engine.attest(att_key, rel.sbom, rel.app, folder / ("app.bin" + ATT))
    if mode == "artifact":
        proc = _run(runner, "verify", engine.env, _vargs(rel, engine))
    else:
        proc = _run(runner, "verify", engine.env, _vargs(rel, engine, artifact=None, dist_dir=rel.dist),
                    switches=("allow_companions",))
    _assert_not_verified(proc)


def test_attestation_of_another_artifact_is_a_finding(tmp_path: Path, runner: str, engine) -> None:
    rel = _release(tmp_path, engine)
    other = tmp_path / "elsewhere" / "app.bin"
    other.parent.mkdir()
    other.write_bytes(b"\x7fELF an older build of the application\n")
    engine.attest(rel.key, rel.sbom, other, rel.release / ("app.bin" + ATT))
    proc = _run(runner, "verify", engine.env, _vargs(rel, engine))
    _assert_not_verified(proc)
    assert "subject" in proc.stdout + proc.stderr, _out(proc)


def test_attestation_with_another_sbom_as_predicate_is_a_finding(tmp_path: Path, runner: str, engine) -> None:
    """Der Fall, den cosign selbst durchlaesst: echte Signatur, richtiges Subjekt, aber andere SBOM."""
    rel = _release(tmp_path, engine)
    att = rel.release / ("app.bin" + ATT)
    engine.attest(rel.key, _other_sbom(rel, tmp_path / "old"), rel.app, att)
    if engine.name == "real":
        direct = engine.direct_verify(rel.pub, att, rel.app)
        assert direct.returncode == 0, "Vorbedingung: cosign allein nimmt die Attestierung an\n" + direct.stderr
    proc = _run(runner, "verify", engine.env, _vargs(rel, engine))
    _assert_not_verified(proc)
    assert "predicate differs from the release SBOM" in proc.stdout + proc.stderr, _out(proc)


def test_attestation_with_wrong_predicate_type_is_a_finding(tmp_path: Path, runner: str, engine) -> None:
    rel = _release(tmp_path, engine)
    engine.attest(rel.key, rel.sbom, rel.app, rel.release / ("app.bin" + ATT), type_="spdxjson")
    proc = _run(runner, "verify", engine.env, _vargs(rel, engine))
    _assert_not_verified(proc)
    assert "predicateType" in proc.stdout + proc.stderr, _out(proc)


# ----------------------------------------------------------------------------------------------
# (e) verstuemmelte / leere Datei, Altformat, Parser-Unterschiede
# ----------------------------------------------------------------------------------------------


def _mangled(kind: str, good: bytes) -> bytes:
    env = json.loads(good)
    statement = base64.b64decode(env["payload"])
    return {
        "empty": b"",
        "whitespace": b" \r\n\t\n",
        "garbage": b"MZ\x90\x00 not an attestation\n",
        "truncated": good[: len(good) // 2],
        "unsigned-statement": statement,  # was das Signierskript bisher schrieb (cosign --output-attestation)
        "two-lines": good + b"\n" + good + b"\n",
        "bom": b"\xef\xbb\xbf" + good,
        "no-signatures": json.dumps({**env, "signatures": []}).encode(),
        "array": b"[" + good + b"]",
        "duplicate-payload": good[:-1] + b',"payload":' + json.dumps(env["payload"]).encode() + b"}",
        "payload-with-newline": json.dumps({**env, "payload": env["payload"][:40] + "\n" + env["payload"][40:]}).encode(),
    }[kind]


@pytest.mark.parametrize("kind", ["empty", "whitespace", "garbage", "truncated", "unsigned-statement", "two-lines", "bom",
                                  "no-signatures", "array", "duplicate-payload", "payload-with-newline"])
def test_mangled_attestation_is_a_finding(tmp_path: Path, runner: str, kind: str) -> None:
    engine = FakeEngine(tmp_path, runner)
    rel = _release(tmp_path, engine)
    att = rel.release / ("app.bin" + ATT)
    engine.attest(rel.key, rel.sbom, rel.app, att)
    att.write_bytes(_mangled(kind, att.read_bytes()))
    proc = _run(runner, "verify", engine.env, _vargs(rel, engine))
    _assert_not_verified(proc)
    if kind == "unsigned-statement":
        assert "unsigned in-toto statement" in proc.stdout + proc.stderr, _out(proc)


@pytest.mark.skipif(REAL_COSIGN is None, reason="no real cosign binary found")
@pytest.mark.parametrize("kind", ["truncated", "unsigned-statement", "two-lines", "payload-with-newline"])
def test_real_cosign_mangled_attestation_is_a_finding(tmp_path: Path, runner: str, kind: str) -> None:
    engine = RealEngine(tmp_path, runner)
    rel = _release(tmp_path, engine)
    att = rel.release / ("app.bin" + ATT)
    engine.attest(rel.key, rel.sbom, rel.app, att)
    att.write_bytes(_mangled(kind, att.read_bytes()))
    _assert_not_verified(_run(runner, "verify", engine.env, _vargs(rel, engine)))


def _case_variant_envelope(engine: RealEngine, rel: base.Release, tmp_path: Path) -> bytes:
    """Go (cosign) ordnet JSON-Schluessel den Feldern ohne Gross/Klein zu, der letzte gewinnt: 'Payload' sticht
    'payload'. Ein Angreifer legt eine selbst gebaute Aussage (richtige SBOM, unsigniert) unter 'payload' und eine
    echte Lieferanten-Attestierung mit alter SBOM unter 'Payload'."""
    signed_old = tmp_path / "signed_old.jsonl"
    engine.attest(rel.key, _other_sbom(rel, tmp_path / "old"), rel.app, signed_old)
    old = json.loads(signed_old.read_bytes())
    benign = {"_type": "https://in-toto.io/Statement/v0.1", "predicateType": CDX_TYPE,
              "subject": [{"name": "app.bin", "digest": {"sha256": _sha256(rel.app)}}],
              "predicate": json.loads(rel.sbom.read_text(encoding="utf-8"))}
    crafted = ('{"payloadType":"application/vnd.in-toto+json","payload":'
               + json.dumps(base64.b64encode(json.dumps(benign).encode()).decode())
               + ',"Payload":' + json.dumps(old["payload"]) + ',"signatures":' + json.dumps(old["signatures"]) + "}")
    return crafted.encode("ascii")


@pytest.mark.skipif(REAL_COSIGN is None, reason="no real cosign binary found")
def test_real_cosign_case_variant_payload_key_is_a_finding(tmp_path: Path, runner: str) -> None:
    engine = RealEngine(tmp_path, runner)
    rel = _release(tmp_path, engine)
    att = rel.release / ("app.bin" + ATT)
    att.write_bytes(_case_variant_envelope(engine, rel, tmp_path))
    direct = engine.direct_verify(rel.pub, att, rel.app)
    assert direct.returncode == 0, "Vorbedingung: cosign nimmt den 'Payload'-Schluessel\n" + direct.stderr
    proc = _run(runner, "verify", engine.env, _vargs(rel, engine))
    _assert_not_verified(proc)


@pytest.mark.parametrize("case", ["other-artifact", "wrong-type", "other-sbom", "two-lines", "payload-with-newline"])
def test_own_statement_checks_do_not_lean_on_cosign(tmp_path: Path, runner: str, case: str) -> None:
    """Mit einer cosign-Attrappe, die nur die Signatur prueft, muss das Skript selbst ablehnen (vor cosign)."""
    engine = FakeEngine(tmp_path, runner, FAKE_COSIGN_ATT_VERIFY="lax")
    rel = _release(tmp_path, engine)
    att = rel.release / ("app.bin" + ATT)
    if case == "other-artifact":
        other = tmp_path / "other.bin"
        other.write_bytes(b"other build" + bytes([10]))
        engine.attest(rel.key, rel.sbom, other, att)
    elif case == "wrong-type":
        engine.attest(rel.key, rel.sbom, rel.app, att, type_="spdxjson")
    elif case == "other-sbom":
        engine.attest(rel.key, _other_sbom(rel, tmp_path / "old"), rel.app, att)
    else:
        engine.attest(rel.key, rel.sbom, rel.app, att)
        att.write_bytes(_mangled(case, att.read_bytes()))
    proc = _run(runner, "verify", engine.env, _vargs(rel, engine))
    _assert_not_verified(proc)
    assert "ATTESTATION_INVALID: " in proc.stdout, _out(proc)
    assert [c for c in engine.calls() if c[:1] == ["verify-blob-attestation"]] == [], "rejected only by cosign"


def test_forged_attestation_in_dist_is_a_finding_even_with_companion_switch(tmp_path: Path, runner: str) -> None:
    """Bisher: mit --allow-unverified-companions rc 0 und nur 'NOT verified' gemeldet."""
    engine = FakeEngine(tmp_path, runner)
    rel = _release(tmp_path, engine)
    (rel.dist / ("app.bin" + ATT)).write_bytes(b"MZ\x90\x00 this is not an attestation\n")
    proc = _run(runner, "verify", engine.env, _vargs(rel, engine, artifact=None, dist_dir=rel.dist),
                switches=("allow_companions",))
    _assert_not_verified(proc)
    assert "DIST_COMPANION_UNVERIFIED: app.bin.cyclonedx.att.jsonl" not in proc.stdout, _out(proc)
    assert "DIST_FILE_UNCOVERED: app.bin.cyclonedx.att.jsonl (" in proc.stdout + proc.stderr, _out(proc)


def test_attestation_cosign_failure_is_a_finding(tmp_path: Path, runner: str) -> None:
    """Das Skript prueft die Aussage selbst, cosign die Signatur: lehnt cosign ab, ist es ein Befund (rc 1)."""
    engine = FakeEngine(tmp_path, runner)
    rel = _release(tmp_path, engine)
    att = rel.release / ("app.bin" + ATT)
    engine.attest(rel.key, rel.sbom, rel.app, att)
    env_doc = json.loads(att.read_bytes())
    env_doc["signatures"] = [{"keyid": "", "sig": base64.b64encode(b"\x01" * 32).decode()}]
    att.write_text(json.dumps(env_doc), encoding="ascii")
    proc = _run(runner, "verify", engine.env, _vargs(rel, engine))
    _assert_not_verified(proc)
    assert any(c[:1] == ["verify-blob-attestation"] for c in engine.calls()), engine.calls()


# ----------------------------------------------------------------------------------------------
# (f) Attestierung fehlt
# ----------------------------------------------------------------------------------------------


def test_missing_attestation_is_reported_but_not_a_finding_by_default(tmp_path: Path, runner: str) -> None:
    engine = FakeEngine(tmp_path, runner)
    rel = _release(tmp_path, engine)
    proc = _run(runner, "verify", engine.env, _vargs(rel, engine))
    assert proc.returncode == 0, _out(proc)
    assert "ATTESTATION_NONE: 0 of 1 file(s) attested" in proc.stdout, _out(proc)
    assert "--require-attestation" in proc.stdout, _out(proc)


@pytest.mark.parametrize("how", ["switch", "env"])
def test_missing_attestation_is_a_finding_when_required(tmp_path: Path, runner: str, how: str) -> None:
    extra = {REQ_ENV: "1"} if how == "env" else {}
    engine = FakeEngine(tmp_path, runner, **extra)
    rel = _release(tmp_path, engine)
    switches = ("require_attestation",) if how == "switch" else ()
    proc = _run(runner, "verify", engine.env, _vargs(rel, engine), switches=switches)
    _assert_not_verified(proc, marker="ATTESTATION_MISSING: ")
    # mit Attestierung: gruen
    engine.attest(rel.key, rel.sbom, rel.app, rel.release / ("app.bin" + ATT))
    proc = _run(runner, "verify", engine.env, _vargs(rel, engine), switches=switches)
    assert proc.returncode == 0, _out(proc)
    assert "ATTESTATION_VERIFIED: " in proc.stdout, _out(proc)


def test_required_attestation_in_dist_mode_covers_the_root_file(tmp_path: Path, runner: str) -> None:
    engine = FakeEngine(tmp_path, runner)
    rel = _release(tmp_path, engine)
    # nur die Komponente ist attestiert, nicht die Datei mit dem Wurzel-Hash
    engine.attest(rel.key, rel.sbom, rel.helper, rel.dist / "lib" / ("helper.dll" + ATT))
    args = _vargs(rel, engine, artifact=None, dist_dir=rel.dist)
    proc = _run(runner, "verify", engine.env, args, switches=("require_attestation",))
    _assert_not_verified(proc, marker="ATTESTATION_MISSING: app.bin")
    engine.attest(rel.key, rel.sbom, rel.app, rel.dist / ("app.bin" + ATT))
    proc = _run(runner, "verify", engine.env, args, switches=("require_attestation",))
    assert proc.returncode == 0, _out(proc)


def test_explicit_attestation_path(tmp_path: Path, runner: str) -> None:
    engine = FakeEngine(tmp_path, runner)
    rel = _release(tmp_path, engine)
    custom = tmp_path / "attestations" / "release-1.2.3.intoto.jsonl"
    custom.parent.mkdir()
    engine.attest(rel.key, rel.sbom, rel.app, custom)
    proc = _run(runner, "verify", engine.env, _vargs(rel, engine, attestation=custom), switches=("require_attestation",))
    assert proc.returncode == 0, _out(proc)
    assert "ATTESTATION_VERIFIED: " in proc.stdout and "release-1.2.3.intoto.jsonl" in proc.stdout, _out(proc)
    # fehlt die genannte Datei: Befund wie bei --signature
    proc = _run(runner, "verify", engine.env, _vargs(rel, engine, attestation=tmp_path / "nope.jsonl"))
    assert proc.returncode == 1 and "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)
    # ohne --artifact ist unklar, wen sie beschreibt: rc 2
    proc = _run(runner, "verify", engine.env, _vargs(rel, engine, artifact=None, dist_dir=rel.dist, attestation=custom))
    assert proc.returncode == 2 and "--attestation" in proc.stderr, _out(proc)


# ----------------------------------------------------------------------------------------------
# Signierskript: die Attestierung ist ein signierter DSSE-Umschlag (vorher: unsignierte Aussage)
# ----------------------------------------------------------------------------------------------


def _sign_release(tmp_path: Path, engine) -> tuple[Path, Path, Path, Path, Path]:
    key, pub = engine.keypair(tmp_path / "signkeys")
    out = tmp_path / "out"
    out.mkdir()
    art = tmp_path / "dist" / "app.bin"
    art.parent.mkdir()
    art.write_bytes(b"\x7fELF signed application\n")
    sbom = out / "product.cdx.json"
    base._write_sbom(sbom, root_hashes=[base._sha512(art)],
                     components=[{"type": "library", "name": "x", "version": "1"}])
    return key, pub, out, art, sbom


def _sign_env(tmp_path: Path, runner: str, engine) -> tuple[dict[str, str], str | None]:
    if engine.name == "fake":
        env = dict(engine.env)
        env["COSIGN_PASSWORD"] = "pw"
        return env, None
    shim = base._install_shim(tmp_path, base.VERSION_SHIM_PY, "version_shim")
    env = base._env_with_shim(tmp_path, runner, shim, REAL_COSIGN_EXE=REAL_COSIGN,
                              COSIGN_PASSWORD=engine.env["COSIGN_PASSWORD"])
    return env, None


def test_signing_writes_a_signed_envelope_that_the_verifier_accepts(tmp_path: Path, runner: str, engine) -> None:
    key, pub, out, art, sbom = _sign_release(tmp_path, engine)
    env, cosign = _sign_env(tmp_path, runner, engine)
    proc = _run(runner, "sign", env, {"sbom": sbom, "key": key, "out_dir": out, "artifact": art, "cosign": cosign})
    assert proc.returncode == 0, _out(proc)
    att = out / ("app.bin" + ATT)
    doc = json.loads(att.read_bytes())
    assert doc.get("payloadType") == "application/vnd.in-toto+json" and doc.get("signatures"), doc
    st = json.loads(base64.b64decode(doc["payload"]))
    assert st["predicateType"] == CDX_TYPE and st["subject"][0]["digest"]["sha256"] == _sha256(art), st
    venv = engine.env
    vargs = {"pubkey": pub, "sbom": sbom, "signature": out / "product.cdx.json.sig", "artifact": art,
             "pubkey_sha256": base._pub_fingerprint(pub), "cosign": engine.cosign}
    proc = _run(runner, "verify", venv, vargs, switches=("require_attestation",))
    assert proc.returncode == 0, _out(proc)
    assert "ATTESTATION_VERIFIED: " in proc.stdout, _out(proc)


def test_signing_self_verifies_the_attestation_with_the_public_key(tmp_path: Path, runner: str) -> None:
    engine = FakeEngine(tmp_path, runner, COSIGN_PASSWORD="pw")
    key, pub, out, art, sbom = _sign_release(tmp_path, engine)
    proc = _run(runner, "sign", engine.env, {"sbom": sbom, "key": key, "out_dir": out, "artifact": art, "pubkey": pub})
    assert proc.returncode == 0, _out(proc)
    assert "VERIFIED_ATTESTATION: " in proc.stdout, _out(proc)
    calls = [c for c in engine.calls() if c[:1] == ["verify-blob-attestation"]]
    assert len(calls) == 1, engine.calls()
    assert base._opt(calls[0], "--type") == "cyclonedx" and base._same_path(calls[0][-1], art), calls
    assert base._same_path(base._opt(calls[0], "--key") or "", pub), calls


@pytest.mark.parametrize("fmt", ["statement", "badsig"])
def test_signing_rejects_an_attestation_that_is_not_a_valid_envelope(tmp_path: Path, runner: str, fmt: str) -> None:
    """statement: ohne --pubkey faengt nur die Formpruefung; badsig: nur die Selbstpruefung mit dem Schluessel."""
    engine = FakeEngine(tmp_path, runner, COSIGN_PASSWORD="pw", FAKE_COSIGN_ATTEST_FORMAT=fmt)
    key, pub, out, art, sbom = _sign_release(tmp_path, engine)
    args = {"sbom": sbom, "key": key, "out_dir": out, "artifact": art, "pubkey": pub if fmt == "badsig" else None}
    proc = _run(runner, "sign", engine.env, args)
    assert proc.returncode == 1, _out(proc)
    if fmt == "statement":
        assert "did not write a signed DSSE envelope" in proc.stderr, _out(proc)
    assert "VERIFIED_ATTESTATION" not in proc.stdout, _out(proc)


# ----------------------------------------------------------------------------------------------
# Weitere Wege zu rc 0: ungepruefte Dateien unter dem Namen der SBOM-Begleiter
# ----------------------------------------------------------------------------------------------


def _dist_is_delivery(tmp_path: Path, engine) -> base.Release:
    rel = _release(tmp_path, engine)
    for p in (rel.sbom, rel.sig):
        shutil.move(str(p), str(rel.dist / p.name))
    rel.sbom, rel.sig = rel.dist / rel.sbom.name, rel.dist / rel.sig.name
    return rel


def test_unverified_sbom_cert_is_not_exempt(tmp_path: Path, runner: str) -> None:
    """Die Pruefung arbeitet nur mit Schluessel: '<sbom>.cert' wird nie gelesen und war trotzdem DIST_EXEMPT."""
    engine = FakeEngine(tmp_path, runner)
    rel = _dist_is_delivery(tmp_path, engine)
    (rel.dist / "product.cdx.json.cert").write_bytes(b"MZ\x90\x00 payload hidden as certificate\n")
    args = _vargs(rel, engine, artifact=None, dist_dir=rel.dist)
    proc = _run(runner, "verify", engine.env, args)
    assert proc.returncode == 1, _out(proc)
    assert "DIST_EXEMPT: product.cdx.json.cert" not in proc.stdout, _out(proc)
    assert "DIST_FILE_UNCOVERED: product.cdx.json.cert (" in proc.stdout + proc.stderr, _out(proc)
    proc = _run(runner, "verify", engine.env, args, switches=("allow_companions",))
    assert proc.returncode == 0, _out(proc)
    assert "DIST_COMPANION_UNVERIFIED: product.cdx.json.cert (" in proc.stdout, _out(proc)


def test_signature_file_that_was_not_checked_is_not_exempt(tmp_path: Path, runner: str) -> None:
    """Nur das Bundle wird geprueft; eine '<sbom>.sig' daneben war DIST_EXEMPT, ohne je gelesen zu werden."""
    engine = FakeEngine(tmp_path, runner)
    rel = _dist_is_delivery(tmp_path, engine)
    bundle = rel.dist / "product.cdx.json.bundle"
    bundle.write_text(json.dumps({"base64Signature": rel.sig.read_text(encoding="ascii")}), encoding="ascii")
    rel.sig.write_bytes(b"MZ\x90\x00 payload hidden as signature\n")
    proc = _run(runner, "verify", engine.env, _vargs(rel, engine, signature=None, artifact=None, dist_dir=rel.dist))
    assert proc.returncode == 1, _out(proc)
    assert "DIST_EXEMPT: product.cdx.json.sig" not in proc.stdout, _out(proc)
    assert "DIST_EXEMPT: product.cdx.json.bundle (SBOM bundle)" in proc.stdout, _out(proc)
    assert "DIST_FILE_UNCOVERED: product.cdx.json.sig (" in proc.stdout + proc.stderr, _out(proc)


# ----------------------------------------------------------------------------------------------
# CR-L05 Rest: cosign-Binaerdatei per sha256 pinnen
# ----------------------------------------------------------------------------------------------


def _shim_file(tmp_path: Path, runner: str, name: str = "fake_cosign") -> Path:
    return tmp_path / f"{name}_bin_sh" / "cosign" if runner == "sh" else tmp_path / f"{name}_bin_win" / "cosign.cmd"


def test_verify_without_pin_says_the_binary_is_not_pinned(tmp_path: Path, runner: str) -> None:
    engine = FakeEngine(tmp_path, runner)
    rel = _release(tmp_path, engine)
    proc = _run(runner, "verify", engine.env, _vargs(rel, engine))
    assert proc.returncode == 0, _out(proc)
    lines = [l for l in proc.stdout.splitlines() if l.startswith("COSIGN_BINARY_UNPINNED: ")]
    assert len(lines) == 1, _out(proc)
    assert f"sha256:{_sha256(_shim_file(tmp_path, runner))}" in lines[0], lines[0]
    assert "not pinned" in lines[0] and "self-reported" in lines[0], lines[0]
    assert "COSIGN_BINARY_PINNED" not in proc.stdout, _out(proc)


@pytest.mark.parametrize("how", ["flag", "env"])
def test_verify_with_matching_pin_runs_that_binary(tmp_path: Path, runner: str, how: str) -> None:
    engine = FakeEngine(tmp_path, runner)
    rel = _release(tmp_path, engine)
    pin = _sha256(_shim_file(tmp_path, runner))
    env = dict(engine.env, **({PIN_ENV: pin.upper()} if how == "env" else {}))
    args = _vargs(rel, engine, cosign_sha256=f"sha256:{pin}" if how == "flag" else None)
    proc = _run(runner, "verify", env, args)
    assert proc.returncode == 0, _out(proc)
    assert f"COSIGN_BINARY_PINNED: " in proc.stdout and f"sha256:{pin}" in proc.stdout, _out(proc)
    assert "COSIGN_BINARY_UNPINNED" not in proc.stdout, _out(proc)


@pytest.mark.parametrize("how", ["flag", "env"])
def test_verify_with_wrong_pin_is_exit_2_and_runs_nothing(tmp_path: Path, runner: str, how: str) -> None:
    engine = FakeEngine(tmp_path, runner)
    rel = _release(tmp_path, engine)
    engine.attest(rel.key, rel.sbom, rel.app, rel.release / ("app.bin" + ATT))
    env = dict(engine.env, **({PIN_ENV: "ab" * 32} if how == "env" else {}))
    proc = _run(runner, "verify", env, _vargs(rel, engine, cosign_sha256="ab" * 32 if how == "flag" else None))
    assert proc.returncode == 2, _out(proc)
    assert FATAL in proc.stderr and "COSIGN_BINARY_SHA256_MISMATCH" in proc.stderr, _out(proc)
    assert "RELEASE_SBOM_VERIFIED" not in proc.stdout, _out(proc)
    assert engine.calls() == [], "cosign was run although its fingerprint did not match"


def test_verify_malformed_pin_is_exit_2(tmp_path: Path, runner: str) -> None:
    engine = FakeEngine(tmp_path, runner)
    rel = _release(tmp_path, engine)
    proc = _run(runner, "verify", engine.env, _vargs(rel, engine, cosign_sha256="1234"))
    assert proc.returncode == 2, _out(proc)
    assert "Malformed cosign binary fingerprint" in proc.stderr, _out(proc)
    assert engine.calls() == [], engine.calls()


def test_pin_covers_the_file_that_is_executed(tmp_path: Path, runner: str) -> None:
    """Zwei cosign im PATH: der Fingerabdruck geht ueber den ersten Treffer, und genau der laeuft."""
    engine = FakeEngine(tmp_path, runner)
    rel = _release(tmp_path, engine)
    second = base._install_shim(tmp_path, base.FAKE_COSIGN_PY.replace('"FAKE_COSIGN_LOG"', '"FAKE_COSIGN_LOG_B"'), "cosign_b")
    log_b = tmp_path / "calls_b.jsonl"
    env = dict(engine.env, FAKE_COSIGN_LOG_B=str(log_b))
    env["PATH"] = env["PATH"] + os.pathsep + str(second["sh"] if runner == "sh" else second["win"])
    first_pin = _sha256(_shim_file(tmp_path, runner))
    second_file = _shim_file(tmp_path, runner, "cosign_b")
    second_pin = _sha256(second_file)
    assert first_pin != second_pin
    proc = _run(runner, "verify", env, _vargs(rel, engine, cosign_sha256=first_pin))
    assert proc.returncode == 0, _out(proc)
    assert engine.calls() and not base._calls(log_b), "the pinned (first) cosign did not run"
    proc = _run(runner, "verify", env, _vargs(rel, engine, cosign_sha256=second_pin))
    assert proc.returncode == 2 and "COSIGN_BINARY_SHA256_MISMATCH" in proc.stderr, _out(proc)
    assert not base._calls(log_b), "the second cosign must never run"
    proc = _run(runner, "verify", env, _vargs(rel, engine, cosign=base._p(runner, second_file), cosign_sha256=second_pin))
    assert proc.returncode == 0, _out(proc)
    assert base._calls(log_b), "explicit --cosign path was not the binary that ran"


@pytest.mark.skipif(REAL_COSIGN is None, reason="no real cosign binary found")
def test_real_cosign_pin_by_name_on_path(tmp_path: Path, runner: str) -> None:
    """cosign per Name aus dem PATH (Git Bash meldet '.../cosign' ohne .exe): Fingerabdruck der echten Datei."""
    engine = RealEngine(tmp_path, runner)
    rel = _release(tmp_path, engine)
    engine.attest(rel.key, rel.sbom, rel.app, rel.release / ("app.bin" + ATT))
    env = dict(engine.env)
    env["PATH"] = str(Path(REAL_COSIGN).parent) + os.pathsep + env["PATH"]
    pin = _sha256(Path(REAL_COSIGN))
    proc = _run(runner, "verify", env, _vargs(rel, engine, cosign=None, cosign_sha256=pin))
    assert proc.returncode == 0, _out(proc)
    assert f"COSIGN_BINARY_PINNED: " in proc.stdout and f"sha256:{pin}" in proc.stdout, _out(proc)
    assert "ATTESTATION_VERIFIED: " in proc.stdout, _out(proc)
    proc = _run(runner, "verify", env, _vargs(rel, engine, cosign=None, cosign_sha256="0" * 64))
    assert proc.returncode == 2 and "COSIGN_BINARY_SHA256_MISMATCH" in proc.stderr, _out(proc)


def test_sign_without_pin_says_version_is_self_reported(tmp_path: Path, runner: str) -> None:
    engine = FakeEngine(tmp_path, runner, COSIGN_PASSWORD="pw")
    key, _, out, _, sbom = _sign_release(tmp_path, engine)
    proc = _run(runner, "sign", engine.env, {"sbom": sbom, "key": key, "out_dir": out})
    assert proc.returncode == 0, _out(proc)
    lines = [l for l in proc.stdout.splitlines() if l.startswith("COSIGN_BINARY_UNPINNED: ")]
    assert len(lines) == 1, _out(proc)
    assert f"sha256:{_sha256(_shim_file(tmp_path, runner))}" in lines[0], lines[0]
    assert "not pinned" in lines[0] and "self-reported" in lines[0], lines[0]
    assert "COSIGN_VERSION: v2.5.3 (self-reported by the binary)" in proc.stdout, _out(proc)


@pytest.mark.parametrize("how", ["flag", "env"])
def test_sign_with_matching_pin_passes(tmp_path: Path, runner: str, how: str) -> None:
    engine = FakeEngine(tmp_path, runner, COSIGN_PASSWORD="pw")
    key, _, out, _, sbom = _sign_release(tmp_path, engine)
    pin = _sha256(_shim_file(tmp_path, runner))
    env = dict(engine.env, **({PIN_ENV: pin} if how == "env" else {}))
    args = {"sbom": sbom, "key": key, "out_dir": out, "cosign_sha256": pin if how == "flag" else None}
    proc = _run(runner, "sign", env, args)
    assert proc.returncode == 0, _out(proc)
    assert f"COSIGN_BINARY_PINNED: " in proc.stdout and f"sha256:{pin}" in proc.stdout, _out(proc)


@pytest.mark.parametrize("how", ["flag", "env"])
def test_sign_with_wrong_pin_is_exit_2_and_runs_nothing(tmp_path: Path, runner: str, how: str) -> None:
    engine = FakeEngine(tmp_path, runner, COSIGN_PASSWORD="pw")
    key, _, out, _, sbom = _sign_release(tmp_path, engine)
    env = dict(engine.env, **({PIN_ENV: "cd" * 32} if how == "env" else {}))
    args = {"sbom": sbom, "key": key, "out_dir": out, "cosign_sha256": "cd" * 32 if how == "flag" else None}
    proc = _run(runner, "sign", env, args)
    assert proc.returncode == 2, _out(proc)
    assert FATAL in proc.stderr and "COSIGN_BINARY_SHA256_MISMATCH" in proc.stderr, _out(proc)
    assert engine.calls() == [], "cosign (even 'version') was run although its fingerprint did not match"
    assert not (out / "product.cdx.json.sig").exists()


def test_sign_malformed_pin_is_exit_2(tmp_path: Path, runner: str) -> None:
    engine = FakeEngine(tmp_path, runner, COSIGN_PASSWORD="pw")
    key, _, out, _, sbom = _sign_release(tmp_path, engine)
    proc = _run(runner, "sign", engine.env, {"sbom": sbom, "key": key, "out_dir": out, "cosign_sha256": "xyz"})
    assert proc.returncode == 2, _out(proc)
    assert "Malformed cosign binary fingerprint" in proc.stderr, _out(proc)
    assert engine.calls() == [], engine.calls()


# ----------------------------------------------------------------------------------------------
# Quellbindung: beide Varianten nennen dieselben Konstanten und Marker
# ----------------------------------------------------------------------------------------------


def test_attestation_constants_and_markers_are_the_same_in_sh_and_ps1() -> None:
    for pair in ((base.VERIFY_SH, base.VERIFY_PS1), (base.SIGN_SH, base.SIGN_PS1)):
        sh = pair[0].read_text(encoding="utf-8")
        ps = pair[1].read_text(encoding="utf-8")
        for marker in ("COSIGN_BINARY_PINNED: ", "COSIGN_BINARY_UNPINNED: ", "COSIGN_BINARY_SHA256_MISMATCH",
                       "Malformed cosign binary fingerprint", PIN_ENV, "self-reported"):
            assert marker in sh and marker in ps, (pair[0].name, marker)
    sh = base.VERIFY_SH.read_text(encoding="utf-8")
    ps = base.VERIFY_PS1.read_text(encoding="utf-8")
    for marker in ("ATTESTATION_VERIFIED: ", "ATTESTATION_INVALID: ", "ATTESTATION_MISSING: ", "ATTESTATION_NONE: ",
                   "application/vnd.in-toto+json", CDX_TYPE, "https://in-toto.io/Statement/v0.1",
                   "https://in-toto.io/Statement/v1", "verify-blob-attestation", REQ_ENV,
                   "predicate differs from the release SBOM", "unsigned in-toto statement", ATT):
        assert marker in sh and marker in ps, marker
    assert ps.isascii()
