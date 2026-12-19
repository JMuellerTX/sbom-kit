"""Fix-Runde "offene Punkte" 29.11.2026, Bereich netz: CR-M02 (Dependency-Track), CR-G04 (Xray), CR-L01 (Werkzeug-Cache).

Alle Geheimnisse sind erkennbar kuenstlich ("geheim-TEST-..."). Netzverkehr nur zu 127.0.0.1 (eigene Mock-Server;
ein zweiter Port spielt den "fremden Ursprung" und schneidet mit, welche Header ankommen).

Xray: es gibt keine Xray-Instanz. Der Mock bildet die oeffentliche JFrog-Doku nach (Ignore Rules REST API:
GET/POST /xray/api/v1/ignore_rules mit data/total_count und page_num/num_of_rows, POST-Antwort 201
{"info": "Successfully added Ignore rule with id: <uuid>"}, DELETE /xray/api/v1/ignore_rules/{id} -> 204).
"""
from __future__ import annotations

import datetime
import hashlib
import http.server
import io
import json
import os
import ssl
import sys
import tarfile
import threading
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Callable, Iterator

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import bootstrap_tools  # noqa: E402
import sync_xray_ignores  # noqa: E402
import upload_dependency_track  # noqa: E402

_PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY")


@pytest.fixture(autouse=True)
def _no_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Loopback-Verkehr nie ueber einen Proxy dieser Maschine; keine Schalter aus der Umgebung."""
    for key in list(os.environ):
        if key.upper() in _PROXY_VARS or key.upper().startswith("SBOMKIT_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("NO_PROXY", "*")


# ----------------------------------------------------------------------------------------------
# Mitschneidender Mock-Server
# ----------------------------------------------------------------------------------------------

Reply = tuple[int, dict[str, str], bytes]
Route = Callable[[str, str, dict[str, list[str]], bytes], Reply]


class _Mock:
    def __init__(self, route: Route, tls_ctx: ssl.SSLContext | None = None) -> None:
        self.requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self.route = route
        mock = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _any(self) -> None:
                parts = urllib.parse.urlsplit(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                with mock._lock:
                    mock.requests.append({
                        "method": self.command, "path": parts.path, "query": parts.query,
                        "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body,
                    })
                code, headers, out = mock.route(self.command, parts.path, urllib.parse.parse_qs(parts.query), body)
                self.send_response(code)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                if out:
                    self.wfile.write(out)

            do_GET = do_POST = do_PUT = do_DELETE = _any  # noqa: N815

            def log_message(self, *args: Any) -> None:
                return

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if tls_ctx is not None:
            self.httpd.socket = tls_ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.base = f"{'https' if tls_ctx else 'http'}://127.0.0.1:{self.port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def secrets_seen(self, *secrets: str) -> list[str]:
        return [f"{r['method']} {r['path']}" for r in self.requests
                if any(s in json.dumps(r["headers"]) or s.encode() in r["body"] for s in secrets)]


@pytest.fixture()
def mocks() -> Iterator[list[_Mock]]:
    started: list[_Mock] = []
    yield started
    for m in started:
        m.close()


def _json(code: int, doc: Any, extra: dict[str, str] | None = None) -> Reply:
    return code, {"Content-Type": "application/json", **(extra or {})}, json.dumps(doc).encode()


# ==============================================================================================
# CR-M02: upload_dependency_track.py
# ==============================================================================================

_DT_KEY = "geheim-TEST-M02-key"


def _dt_files(tmp_path: Path) -> tuple[Path, Path]:
    sbom = tmp_path / "product.cdx.json"
    # s21 (CR-M12): an SBOM without components is never uploaded (exit 2 before any request): one component
    sbom.write_text('{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"c","version":"1"}]}',
                    encoding="utf-8")
    vex = tmp_path / "product.cdx.vex.json"
    vex.write_text('{"bomFormat":"CycloneDX","specVersion":"1.6","vulnerabilities":[]}', encoding="utf-8")
    return sbom, vex


def _dt(tmp_path: Path, url: str, *extra: str, vex: bool = False) -> int:
    sbom, vex_path = _dt_files(tmp_path)
    args = ["--sbom", str(sbom), "--project-name", "P", "--project-version", "1", "--dt-url", url,
            "--api-key-env", "DT_API_KEY", *extra]
    if vex:
        args += ["--vex", str(vex_path)]
    return upload_dependency_track.main(args)


def _dt_ok(token: str | None = None) -> Route:
    def route(method: str, path: str, query: dict[str, list[str]], body: bytes) -> Reply:
        if path in ("/api/v1/bom", "/api/v1/vex") and method in ("PUT", "POST"):
            return _json(200, {"token": token or str(uuid.uuid4())})
        if path.startswith("/api/v1/bom/token/"):
            return _json(200, {"processing": False})
        return _json(404, {"error": "not found"})
    return route


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_m02_redirect_to_a_foreign_origin_never_carries_the_api_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mocks: list[_Mock], capsys: pytest.CaptureFixture[str], code: int,
) -> None:
    """POST (multipart) mit Weiterleitung: frueher GET ohne Body mit X-Api-Key an den fremden Ursprung, rc 0."""
    monkeypatch.setenv("DT_API_KEY", _DT_KEY)
    foreign = _Mock(_dt_ok())
    mocks.append(foreign)
    dt = _Mock(lambda m, p, q, b: (code, {"Location": f"{foreign.base}{p}"}, b""))
    mocks.append(dt)
    rc = _dt(tmp_path, dt.base, "--multipart", "--allow-insecure-http")
    out, err = capsys.readouterr()
    assert foreign.secrets_seen(_DT_KEY) == [], "API key reached the foreign origin"
    assert foreign.requests == [], "redirect was followed"
    assert rc == 2, out + err
    assert "DT_UPLOADED" not in out
    assert "FATAL_DT_REDIRECT_REFUSED" in err and f"HTTP {code}" in err, err
    assert _DT_KEY not in out + err


def test_m02_same_origin_redirect_is_refused_as_well(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                     mocks: list[_Mock], capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("DT_API_KEY", _DT_KEY)
    dt = _Mock(lambda m, p, q, b: (302, {"Location": "/moved" + p}, b"") if not p.startswith("/moved")
               else _json(200, {"token": str(uuid.uuid4())}))
    mocks.append(dt)
    rc = _dt(tmp_path, dt.base, "--multipart", "--allow-insecure-http")
    out, err = capsys.readouterr()
    assert rc == 2 and len(dt.requests) == 1, out + err
    assert "DT_UPLOADED" not in out


@pytest.mark.parametrize("reply", [
    _json(200, {}), _json(200, {"token": ""}), _json(200, {"token": "not-a-uuid"}), _json(200, {"ok": True}),
    (204, {}, b""), (200, {"Content-Type": "application/json"}, b""), _json(200, ["token"]),
], ids=["empty-object", "empty-token", "bad-token", "no-token", "204", "empty-body", "list"])
def test_m02_uploaded_only_when_dependency_track_confirms_with_a_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mocks: list[_Mock], capsys: pytest.CaptureFixture[str],
    reply: Reply,
) -> None:
    monkeypatch.setenv("DT_API_KEY", _DT_KEY)
    dt = _Mock(lambda m, p, q, b: reply)
    mocks.append(dt)
    rc = _dt(tmp_path, dt.base, "--allow-insecure-http")
    out, err = capsys.readouterr()
    assert rc == 2, out + err
    assert "DT_UPLOADED" not in out
    assert "FATAL_DT_UPLOAD_UNCONFIRMED" in err, err


def test_m02_confirmed_upload_reports_the_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                mocks: list[_Mock], capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("DT_API_KEY", _DT_KEY)
    tok = str(uuid.uuid4())
    dt = _Mock(_dt_ok(tok))
    mocks.append(dt)
    rc = _dt(tmp_path, dt.base, "--allow-insecure-http", "--wait", vex=True)
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    assert out.count(f"token={tok}") >= 2 and "DT_UPLOADED BOM" in out and "DT_UPLOADED VEX" in out, out
    assert "DT_TOKEN_COMPLETE BOM" in out and "DT_TOKEN_COMPLETE VEX" in out
    assert [r["headers"].get("x-api-key") for r in dt.requests] == [_DT_KEY] * 4
    assert "WARNING" in err and "http://" in err, "plain http must be announced"
    assert _DT_KEY not in out + err


def test_m02_plain_http_needs_the_explicit_switch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                  mocks: list[_Mock], capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("DT_API_KEY", _DT_KEY)
    dt = _Mock(_dt_ok())
    mocks.append(dt)
    rc = _dt(tmp_path, dt.base)
    out, err = capsys.readouterr()
    assert rc == 2 and dt.requests == [], out + err
    assert "FATAL_DT_INSECURE_URL" in err and "--allow-insecure-http" in err
    rc_dry = _dt(tmp_path, dt.base, "--dry-run")
    assert rc_dry == 2, "dry run must decide like the real run"
    monkeypatch.setenv("SBOMKIT_DT_ALLOW_INSECURE_HTTP", "1")
    assert _dt(tmp_path, dt.base) == 0
    assert len(dt.requests) == 1


def test_m02_https_needs_no_switch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mocks: list[_Mock],
                                   capsys: pytest.CaptureFixture[str]) -> None:
    ctx = _tls_pair(tmp_path, monkeypatch)
    monkeypatch.setenv("DT_API_KEY", _DT_KEY)
    dt = _Mock(_dt_ok(), tls_ctx=ctx)
    mocks.append(dt)
    rc = _dt(tmp_path, dt.base)
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    assert "WARNING" not in err
    assert [r["headers"].get("x-api-key") for r in dt.requests] == [_DT_KEY]


@pytest.mark.parametrize("url", ["https://user:geheim-TEST-M02-url@127.0.0.1:9/", "ftp://127.0.0.1/",
                                 "https:///nohost", "https://127.0.0.1/dt?apikey=geheim-TEST-M02-url"],
                         ids=["userinfo", "ftp", "nohost", "query"])
def test_m02_unusable_dt_url_is_exit_2_without_echoing_secrets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                               capsys: pytest.CaptureFixture[str], url: str) -> None:
    monkeypatch.setenv("DT_API_KEY", _DT_KEY)
    rc = _dt(tmp_path, url)
    out, err = capsys.readouterr()
    assert rc == 2, out + err
    # gleicher rc wie ein Netzfehler: die Ursache muss am Meldungscode erkennbar sein (vor jeder Verbindung)
    assert "FATAL_DT_BAD_URL" in err, err
    assert "geheim-TEST-M02-url" not in out + err


def test_m02_poll_redirect_and_unknown_poll_form_are_exit_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                            mocks: list[_Mock], capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("DT_API_KEY", _DT_KEY)
    foreign = _Mock(lambda m, p, q, b: _json(200, {"processing": False}))
    mocks.append(foreign)
    tok = str(uuid.uuid4())

    def route(m: str, p: str, q: dict[str, list[str]], b: bytes) -> Reply:
        if p == "/api/v1/bom":
            return _json(200, {"token": tok})
        return 302, {"Location": f"{foreign.base}{p}"}, b""
    dt = _Mock(route)
    mocks.append(dt)
    rc = _dt(tmp_path, dt.base, "--allow-insecure-http", "--wait")
    out, err = capsys.readouterr()
    assert rc == 2 and foreign.requests == [], out + err
    assert "DT_TOKEN_COMPLETE" not in out

    dt.route = lambda m, p, q, b: _json(200, {"token": tok}) if p == "/api/v1/bom" else _json(200, {"state": "x"})
    rc = _dt(tmp_path, dt.base, "--allow-insecure-http", "--wait")
    out, err = capsys.readouterr()
    assert rc == 2 and "DT_TOKEN_COMPLETE" not in out, out + err


def test_m02_poll_timeout_is_exit_2_not_a_traceback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                    mocks: list[_Mock], capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("DT_API_KEY", _DT_KEY)
    tok = str(uuid.uuid4())
    dt = _Mock(lambda m, p, q, b: _json(200, {"token": tok}) if p == "/api/v1/bom" else _json(200, {"processing": True}))
    mocks.append(dt)
    rc = _dt(tmp_path, dt.base, "--allow-insecure-http", "--wait", "--poll-timeout", "0")
    out, err = capsys.readouterr()
    assert rc == 2, out + err
    assert "FATAL_DT_" in err and "DT_TOKEN_COMPLETE" not in out


def test_m02_http_error_and_missing_key_are_exit_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                   mocks: list[_Mock], capsys: pytest.CaptureFixture[str]) -> None:
    dt = _Mock(lambda m, p, q, b: _json(403, {"error": "forbidden"}))
    mocks.append(dt)
    monkeypatch.delenv("DT_API_KEY", raising=False)
    assert _dt(tmp_path, dt.base, "--allow-insecure-http") == 2
    assert dt.requests == []
    monkeypatch.setenv("DT_API_KEY", _DT_KEY)
    rc = _dt(tmp_path, dt.base, "--allow-insecure-http")
    out, err = capsys.readouterr()
    assert rc == 2 and "HTTP 403" in err and "BOM_UPLOAD" in err, out + err


# ==============================================================================================
# CR-G04: sync_xray_ignores.py
# ==============================================================================================

_XR_TOKEN = "geheim-TEST-G04-token"
_IGN = "/xray/api/v1/ignore_rules"


class _Xray:
    """Ignore-Rules-API nach der oeffentlichen JFrog-Doku (siehe Moduldocstring); Seitengroesse ohne Angabe 10."""

    def __init__(self, default_rows: int = 10) -> None:
        self.rules: dict[str, dict[str, Any]] = {}
        self.default_rows = default_rows
        self.counter = 0
        self.create_reply: Callable[[str], Reply] | None = None

    def seed(self, notes: str, filters: dict[str, Any], expires_at: str | None = "2028-12-31T23:59:59.000Z",
             is_expired: bool = False) -> str:
        self.counter += 1
        rid = str(uuid.uuid4())
        self.rules[rid] = {"id": rid, "author": "tester", "created": f"2026-01-01T00:00:{self.counter:02d}.000Z",
                           "notes": notes, "is_expired": is_expired, "expires_at": expires_at,
                           "ignore_filters": filters}
        return rid

    def route(self, method: str, path: str, query: dict[str, list[str]], body: bytes) -> Reply:
        if path == _IGN and method == "GET":
            page = int(query.get("page_num", ["1"])[0])
            rows = int(query.get("num_of_rows", [str(self.default_rows)])[0])
            items = sorted(self.rules.values(), key=lambda r: r["created"])
            return _json(200, {"data": items[(page - 1) * rows: page * rows], "total_count": len(items)})
        if path == _IGN and method == "POST":
            doc = json.loads(body)
            exp = doc.get("expires_at")
            # Xray antwortet mit Millisekunden (Schreibweise wie 'created' in der Doku): die Kit-Signatur muss das aushalten.
            exp_out = exp.replace("Z", ".000Z") if isinstance(exp, str) and exp.endswith("Z") else exp
            rid = self.seed(doc["notes"], doc["ignore_filters"], exp_out)
            if self.create_reply is not None:
                return self.create_reply(rid)
            return _json(201, {"info": f"Successfully added Ignore rule with id: {rid}"})
        if path.startswith(_IGN + "/") and method == "DELETE":
            rid = path[len(_IGN) + 1:]
            if rid in self.rules:
                del self.rules[rid]
                return 204, {}, b""
            return _json(404, {"error": f"Ignore rule '{rid}' doesn't exist"})
        return _json(404, {"error": "no route"})

    def by_cve(self, cve: str) -> list[dict[str, Any]]:
        return [r for r in self.rules.values() if cve in (r["ignore_filters"].get("cves") or [])]


def _manifest(tmp_path: Path, vex_exp: str | None = "2028-12-31", lic_exp: str | None = "2028-12-31",
              op_exp: str | None = "2028-12-31", product: str | None = "DemoNetzApp") -> Path:
    waivers: dict[str, list[dict[str, Any]]] = {"security_vex": [], "licenses": [], "operational_risks": []}
    if vex_exp:
        waivers["security_vex"].append({
            "cve": "CVE-2026-0001", "purl_prefix": "pkg:npm/left-pad", "status": "not_affected",
            "justification": "code_not_reachable", "impact_statement": "not used", "ticket": "T-1",
            "approver": "sec", "created_at": "2026-11-01", "expires_at": vex_exp})
    if lic_exp:
        waivers["licenses"].append({
            "component": "dual-lib", "purl_prefix": "pkg:npm/dual-lib", "detected_license": "GPL-2.0-only OR MIT",
            "concluded_license": "MIT", "justification": "MIT elected", "ticket": "L-1", "approver": "legal",
            "created_at": "2026-11-01", "expires_at": lic_exp})
    if op_exp:
        waivers["operational_risks"].append({
            "component": "old-bridge", "version": "1.4.2", "risk_level": "medium", "reason": "EOL",
            "remediation_plan": "migrate", "ticket": "A-1", "approver": "eng", "created_at": "2026-11-01",
            "expires_at": op_exp})
    doc: dict[str, Any] = {"schema_version": "1.0", "waivers": waivers}
    if product:
        doc["product"] = {"name": product}
    path = tmp_path / f"manifest-{len(list(tmp_path.glob('manifest-*')))}.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _sync(manifest: Path, url: str, *extra: str, today: str = "2026-11-29", scope: bool = True) -> int:
    args = ["--manifest", str(manifest), "--xray-url", url, "--today", today, *extra]
    if scope:
        args += ["--watch", "prod-watch"]
    if url.startswith("http://") and "--allow-insecure-http" not in extra:
        args.append("--allow-insecure-http")
    return sync_xray_ignores.main(args)


@pytest.fixture()
def xray(mocks: list[_Mock], monkeypatch: pytest.MonkeyPatch) -> tuple[_Xray, _Mock]:
    monkeypatch.setenv("JF_ACCESS_TOKEN", _XR_TOKEN)
    state = _Xray()
    srv = _Mock(state.route)
    mocks.append(srv)
    return state, srv


def test_g04_shortened_waiver_replaces_the_rule(tmp_path: Path, xray: tuple[_Xray, _Mock],
                                                capsys: pytest.CaptureFixture[str]) -> None:
    state, srv = xray
    assert _sync(_manifest(tmp_path), srv.base) == 0
    assert len(state.rules) == 3
    capsys.readouterr()
    # G2-release-01/02: Ersetzen = Loeschen der alten Regel, nur mit --prune (sonst gemeldet, rc 1)
    rc = _sync(_manifest(tmp_path, vex_exp="2027-01-31"), srv.base, "--prune")
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    rules = state.by_cve("CVE-2026-0001")
    assert len(rules) == 1, rules
    assert rules[0]["expires_at"].startswith("2027-01-31"), "shortened waiver was skipped as a duplicate"
    assert len(state.rules) == 3


def test_g04_rerun_without_change_touches_nothing(tmp_path: Path, xray: tuple[_Xray, _Mock],
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    state, srv = xray
    man = _manifest(tmp_path)
    assert _sync(man, srv.base) == 0
    before = dict(state.rules)
    n_req = len(srv.requests)
    capsys.readouterr()
    assert _sync(man, srv.base) == 0
    out = capsys.readouterr().out
    assert state.rules == before
    assert all(r["method"] == "GET" for r in srv.requests[n_req:]), "unchanged rules were recreated or deleted"
    assert "XRAY_SYNC_RESULT: 3 of 3 desired rule(s) in place (created 0, unchanged 3)" in out, out


def test_g04_removed_and_expired_waivers_lose_their_rules(tmp_path: Path, xray: tuple[_Xray, _Mock],
                                                          capsys: pytest.CaptureFixture[str]) -> None:
    state, srv = xray
    assert _sync(_manifest(tmp_path, op_exp="2026-12-15"), srv.base) == 0
    assert len(state.rules) == 3
    capsys.readouterr()
    # Waiver entfernt (security_vex) und Waiver abgelaufen (operational_risks, today nach dem Ablauf)
    rc = _sync(_manifest(tmp_path, vex_exp=None, op_exp="2026-12-15"), srv.base, "--prune", today="2026-12-20")
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    assert state.by_cve("CVE-2026-0001") == []
    assert [r for r in state.rules.values() if "operational_risk" in r["ignore_filters"]] == []
    assert len(state.rules) == 1
    assert "deleted 2 of 2 stale owned rule(s)" in out, out


def test_g04_stale_rules_with_no_prune_are_a_finding(tmp_path: Path, xray: tuple[_Xray, _Mock],
                                                     capsys: pytest.CaptureFixture[str]) -> None:
    state, srv = xray
    assert _sync(_manifest(tmp_path), srv.base) == 0
    capsys.readouterr()
    rc = _sync(_manifest(tmp_path, vex_exp=None), srv.base, "--no-prune")
    out, err = capsys.readouterr()
    assert rc == 1, out + err
    assert len(state.rules) == 3 and "STALE_IGNORE_RULE" in out


def test_g04_foreign_and_other_owner_rules_are_never_touched(tmp_path: Path, xray: tuple[_Xray, _Mock],
                                                             capsys: pytest.CaptureFixture[str]) -> None:
    state, srv = xray
    assert _sync(_manifest(tmp_path), srv.base) == 0
    foreign = state.seed("manual rule by security team", {"cves": ["CVE-2026-0001"], "watches": ["prod-watch"]})
    legacy = state.seed("[Ticket: T-9] [Approver: x] status=not_affected", {"cves": ["CVE-2026-0002"]})
    other = state.seed(next(r["notes"] for r in state.rules.values() if r["id"] not in (foreign, legacy))
                       .replace("owner=DemoNetzApp", "owner=OtherApp"), {"cves": ["CVE-2026-0003"]})
    capsys.readouterr()
    rc = _sync(_manifest(tmp_path, vex_exp=None, lic_exp=None, op_exp=None), srv.base, "--prune")
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    assert set(state.rules) == {foreign, legacy, other}, "a rule the kit (this owner) did not create was deleted"
    assert "deleted 3 of 3 stale owned rule(s)" in out
    assert "1 unmarked" in out, "legacy kit-looking rules must be announced"


def test_g04_without_scope_is_exit_2_unless_platform_wide_is_explicit(
    tmp_path: Path, xray: tuple[_Xray, _Mock], capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch,
) -> None:
    state, srv = xray
    rc = _sync(_manifest(tmp_path), srv.base, scope=False)
    out, err = capsys.readouterr()
    assert rc == 2, out + err
    assert srv.requests == [] and "FATAL_XRAY_NO_SCOPE" in err and "--allow-platform-wide" in err
    assert _sync(_manifest(tmp_path), srv.base, "--allow-platform-wide", scope=False) == 0
    assert len(state.rules) == 3 and all("watches" not in r["ignore_filters"] for r in state.rules.values())
    monkeypatch.setenv("SBOMKIT_XRAY_ALLOW_PLATFORM_WIDE", "true")
    assert _sync(_manifest(tmp_path), srv.base, scope=False) == 0


def test_g04_repo_scope_is_refused(tmp_path: Path, xray: tuple[_Xray, _Mock],
                                   capsys: pytest.CaptureFixture[str]) -> None:
    """Die Ignore-Rules-API kennt laut Doku keinen Schluessel 'repositories' (nur watches/projects/artifacts/...)."""
    state, srv = xray
    rc = _sync(_manifest(tmp_path), srv.base, "--repo", "libs-release", scope=False)
    out, err = capsys.readouterr()
    assert rc == 2 and srv.requests == [], out + err
    assert "repositories" in err


def test_g04_watch_scope_reaches_the_payload(tmp_path: Path, xray: tuple[_Xray, _Mock]) -> None:
    state, srv = xray
    assert _sync(_manifest(tmp_path), srv.base) == 0
    assert all(r["ignore_filters"].get("watches") == ["prod-watch"] for r in state.rules.values())
    assert all("repositories" not in r["ignore_filters"] for r in state.rules.values())


def test_g04_dry_run_says_what_it_would_do(tmp_path: Path, xray: tuple[_Xray, _Mock],
                                           capsys: pytest.CaptureFixture[str]) -> None:
    state, srv = xray
    assert _sync(_manifest(tmp_path), srv.base) == 0
    dump = tmp_path / "existing.json"
    dump.write_text(json.dumps({"data": list(state.rules.values()), "total_count": len(state.rules)}), encoding="utf-8")
    n_req = len(srv.requests)
    capsys.readouterr()
    rc = _sync(_manifest(tmp_path, vex_exp="2027-01-31", op_exp=None), srv.base, "--dry-run", "--existing-rules", str(dump),
               "--prune")
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    assert len(srv.requests) == n_req, "dry run sent requests"
    assert "DRY_RUN_XRAY_PLAN: would create 1 of 2 desired rule(s) (1 unchanged); would delete 2 of 3 owned rule(s)" in out, out
    # ohne bekannte Bestandsliste sagt der Probelauf, dass er nichts verglichen hat
    capsys.readouterr()
    assert _sync(_manifest(tmp_path), srv.base, "--dry-run") == 0
    out = capsys.readouterr().out
    assert "0 of 3 desired rule(s) compared" in out, out


def test_g04_existing_rules_file_is_refused_for_a_live_run(tmp_path: Path, xray: tuple[_Xray, _Mock]) -> None:
    state, srv = xray
    dump = tmp_path / "existing.json"
    dump.write_text('{"data": [], "total_count": 0}', encoding="utf-8")
    assert _sync(_manifest(tmp_path), srv.base, "--existing-rules", str(dump)) == 2
    assert srv.requests == []


def test_g04_pagination_reads_every_rule_before_deciding(tmp_path: Path, xray: tuple[_Xray, _Mock],
                                                         capsys: pytest.CaptureFixture[str]) -> None:
    state, srv = xray
    for i in range(240):
        state.seed(f"foreign {i}", {"cves": [f"CVE-2020-{i:04d}"]})
    assert _sync(_manifest(tmp_path), srv.base) == 0
    capsys.readouterr()
    rc = _sync(_manifest(tmp_path, vex_exp="2027-01-31"), srv.base, "--prune")
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    assert len(state.by_cve("CVE-2026-0001")) == 1, "owned rule beyond the first page was not seen"
    assert "read 243 of 243 rule(s)" in out, out


@pytest.mark.parametrize("reply", [_json(200, {"rules": []}), _json(200, {"data": {}}), _json(200, "x"),
                                   (200, {"Content-Type": "text/html"}, b"<html>login</html>")],
                         ids=["other-key", "data-not-list", "string", "html"])
def test_g04_unknown_list_form_is_exit_2(tmp_path: Path, mocks: list[_Mock], monkeypatch: pytest.MonkeyPatch,
                                         capsys: pytest.CaptureFixture[str], reply: Reply) -> None:
    monkeypatch.setenv("JF_ACCESS_TOKEN", _XR_TOKEN)
    srv = _Mock(lambda m, p, q, b: reply)
    mocks.append(srv)
    rc = _sync(_manifest(tmp_path), srv.base)
    out, err = capsys.readouterr()
    assert rc == 2, out + err
    assert [r["method"] for r in srv.requests] == ["GET"], "kit wrote although the rule list was unreadable"


@pytest.mark.parametrize("reply", [_json(200, {}), _json(201, {"info": "ok"}), (204, {}, b"")],
                         ids=["empty", "no-id", "204"])
def test_g04_create_without_confirmation_is_exit_2(tmp_path: Path, xray: tuple[_Xray, _Mock],
                                                   capsys: pytest.CaptureFixture[str], reply: Reply) -> None:
    state, srv = xray
    state.create_reply = lambda rid: reply
    rc = _sync(_manifest(tmp_path), srv.base)
    out, err = capsys.readouterr()
    assert rc == 2, out + err
    assert "FATAL_XRAY_CREATE_UNCONFIRMED" in err
    assert "SYNCED_IGNORE_RULE" not in out


def test_g04_redirect_never_carries_the_token(tmp_path: Path, mocks: list[_Mock], monkeypatch: pytest.MonkeyPatch,
                                              capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("JF_ACCESS_TOKEN", _XR_TOKEN)
    foreign_state = _Xray()
    foreign = _Mock(foreign_state.route)
    mocks.append(foreign)
    srv = _Mock(lambda m, p, q, b: (302, {"Location": f"{foreign.base}{p}"}, b""))
    mocks.append(srv)
    rc = _sync(_manifest(tmp_path), srv.base)
    out, err = capsys.readouterr()
    assert foreign.secrets_seen(_XR_TOKEN) == [] and foreign.requests == [], "token followed the redirect"
    assert rc == 2 and "FATAL_XRAY_REDIRECT_REFUSED" in err, out + err
    assert _XR_TOKEN not in out + err


def test_g04_transport_rules(tmp_path: Path, xray: tuple[_Xray, _Mock], monkeypatch: pytest.MonkeyPatch,
                             capsys: pytest.CaptureFixture[str]) -> None:
    state, srv = xray
    man = _manifest(tmp_path)
    args = ["--manifest", str(man), "--xray-url", srv.base, "--watch", "w"]
    assert sync_xray_ignores.main(args) == 2, "plain http without the switch"
    assert "FATAL_XRAY_INSECURE_URL" in capsys.readouterr().err
    assert sync_xray_ignores.main(["--manifest", str(man), "--xray-url",
                                   "https://u:geheim-TEST-G04-url@127.0.0.1:9", "--watch", "w"]) == 2
    out, err = capsys.readouterr()
    assert "FATAL_XRAY_BAD_URL" in err, err
    assert "geheim-TEST-G04-url" not in out + err
    monkeypatch.delenv("JF_ACCESS_TOKEN")
    assert _sync(man, srv.base) == 2
    assert srv.requests == []


def test_g04_owner_is_required(tmp_path: Path, xray: tuple[_Xray, _Mock], capsys: pytest.CaptureFixture[str]) -> None:
    state, srv = xray
    man = _manifest(tmp_path, product=None)
    assert _sync(man, srv.base) == 2
    assert srv.requests == []
    assert _sync(man, srv.base, "--owner", "team-netz") == 0
    assert all("owner=team-netz" in r["notes"] for r in state.rules.values())


def test_g04_api_paths_match_the_documented_endpoints(tmp_path: Path, xray: tuple[_Xray, _Mock]) -> None:
    state, srv = xray
    assert _sync(_manifest(tmp_path), srv.base, "--project", "myproj") == 0
    assert _sync(_manifest(tmp_path, vex_exp=None), srv.base, "--project", "myproj", "--prune") == 0
    seen = {(r["method"], r["path"].rsplit("/", 1)[0] if r["method"] == "DELETE" else r["path"]) for r in srv.requests}
    assert seen == {("GET", _IGN), ("POST", _IGN), ("DELETE", _IGN)}, seen
    assert all("projectKey=myproj" in r["query"] for r in srv.requests), [r["query"] for r in srv.requests]
    gets = [urllib.parse.parse_qs(r["query"]) for r in srv.requests if r["method"] == "GET"]
    assert all("page_num" in q and "num_of_rows" in q for q in gets)


# ==============================================================================================
# CR-L01: bootstrap_tools.py Cache-Treffer bei entpackten Werkzeugen
# ==============================================================================================

_GOOD = b"#!/bin/sh\necho syft 1.45.1 genuine\n"
_EVIL = b"#!/bin/sh\necho owned\n"


def _tar_mirror(tmp_path: Path) -> tuple[Path, Path]:
    mirror = tmp_path / "mirror"
    mirror.mkdir(exist_ok=True)
    tar_path = mirror / "syft.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        info = tarfile.TarInfo("syft")
        info.size = len(_GOOD)
        tf.addfile(info, io.BytesIO(_GOOD))
        extra = b"README"
        info2 = tarfile.TarInfo("README.md")
        info2.size = len(extra)
        tf.addfile(info2, io.BytesIO(extra))
    lock = tmp_path / "lock.json"
    lock.write_text(json.dumps({"schema_version": "1.0", "tools": {"syft": {"version": "1.45.1", "artifacts": {
        "linux_amd64": {"relative_path": "syft.tar.gz", "binary_name": "syft", "archive": True,
                        "sha256": hashlib.sha256(tar_path.read_bytes()).hexdigest()}}}}}), encoding="utf-8")
    return mirror, lock


def _boot_main(lock: Path, cache: Path, *extra: str) -> int:
    return bootstrap_tools.main(["--lockfile", str(lock), "--cache-dir", str(cache), "--platform", "linux_amd64", *extra])


def test_l01_swapped_extracted_binary_is_never_a_silent_cache_hit(tmp_path: Path,
                                                                  capsys: pytest.CaptureFixture[str]) -> None:
    mirror, lock = _tar_mirror(tmp_path)
    cache = tmp_path / "cache"
    assert _boot_main(lock, cache, "--source", "local-dir", "--local-mirror", str(mirror)) == 0
    binary = cache / "syft" / "1.45.1" / "syft"
    assert binary.read_bytes() == _GOOD
    binary.write_bytes(_EVIL)
    capsys.readouterr()
    rc = _boot_main(lock, cache, "--source", "artifactory", "--offline")
    out, err = capsys.readouterr()
    assert binary.read_bytes() == _GOOD or rc == 2, "swapped syft ran as pinned"
    assert rc == 0 and binary.read_bytes() == _GOOD, out + err
    assert "TOOL_CACHE_MISMATCH" in err and "syft" in err, err
    assert f"sha256={hashlib.sha256(_GOOD).hexdigest()}" in out, out


def test_l01_swapped_binary_and_marker_together_are_caught(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Der Marker neben der Binaerdatei ist kein Vertrauensanker: wer die Binaerdatei tauscht, kann ihn mitschreiben."""
    mirror, lock = _tar_mirror(tmp_path)
    cache = tmp_path / "cache"
    assert _boot_main(lock, cache, "--source", "local-dir", "--local-mirror", str(mirror)) == 0
    tool_dir = cache / "syft" / "1.45.1"
    (tool_dir / "syft").write_bytes(_EVIL)
    # Der alte Vertrauensanker: Marker mit dem Archiv-Hash aus der Lockdatei (den der Angreifer ja kennt).
    archive_pin = json.loads(lock.read_text(encoding="utf-8"))["tools"]["syft"]["artifacts"]["linux_amd64"]["sha256"]
    (tool_dir / ".syft.archive.sha256").write_text(archive_pin + "\n", encoding="utf-8")
    capsys.readouterr()
    rc = _boot_main(lock, cache, "--source", "local-dir", "--local-mirror", str(mirror))
    out, err = capsys.readouterr()
    assert (tool_dir / "syft").read_bytes() == _GOOD, out + err
    assert rc == 0 and "TOOL_CACHE_MISMATCH" in err


@pytest.mark.parametrize("tamper", ["archive-deleted", "archive-swapped"])
def test_l01_offline_without_a_verified_archive_is_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                                          tamper: str) -> None:
    mirror, lock = _tar_mirror(tmp_path)
    cache = tmp_path / "cache"
    assert _boot_main(lock, cache, "--source", "local-dir", "--local-mirror", str(mirror)) == 0
    tool_dir = cache / "syft" / "1.45.1"
    (tool_dir / "syft").write_bytes(_EVIL)
    archives = [p for p in tool_dir.rglob("syft.tar.gz") if p.is_file()]
    assert len(archives) == 1, "the verified archive must be kept in the cache"
    if tamper == "archive-deleted":
        archives[0].unlink()
    else:
        with tarfile.open(archives[0], "w:gz") as tf:
            info = tarfile.TarInfo("syft")
            info.size = len(_EVIL)
            tf.addfile(info, io.BytesIO(_EVIL))
    capsys.readouterr()
    rc = _boot_main(lock, cache, "--source", "artifactory", "--offline")
    out, err = capsys.readouterr()
    assert rc == 2, out + err
    assert "TOOL_READY" not in out
    assert "FATAL_TOOL_BOOTSTRAP" in err
    # online (lokaler Spiegel) wird neu geladen statt dem Cache zu glauben
    rc = _boot_main(lock, cache, "--source", "local-dir", "--local-mirror", str(mirror))
    assert rc == 0 and (tool_dir / "syft").read_bytes() == _GOOD


def test_l01_genuine_cache_hit_still_works_and_needs_no_mirror(tmp_path: Path,
                                                               capsys: pytest.CaptureFixture[str]) -> None:
    mirror, lock = _tar_mirror(tmp_path)
    cache = tmp_path / "cache"
    assert _boot_main(lock, cache, "--source", "local-dir", "--local-mirror", str(mirror)) == 0
    capsys.readouterr()
    (mirror / "syft.tar.gz").unlink()
    rc = _boot_main(lock, cache, "--source", "artifactory", "--offline")
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    assert "(cache)" in out and "TOOL_CACHE_MISMATCH" not in err


def test_l01_plain_binary_cache_is_still_checked_against_the_lock(tmp_path: Path,
                                                                  capsys: pytest.CaptureFixture[str]) -> None:
    mirror = tmp_path / "mirror"
    mirror.mkdir()
    (mirror / "grype").write_bytes(_GOOD)
    lock = tmp_path / "lock.json"
    lock.write_text(json.dumps({"schema_version": "1.0", "tools": {"grype": {"version": "1.0", "artifacts": {
        "linux_amd64": {"relative_path": "grype", "binary_name": "grype",
                        "sha256": hashlib.sha256(_GOOD).hexdigest()}}}}}), encoding="utf-8")
    cache = tmp_path / "cache"
    assert _boot_main(lock, cache, "--source", "local-dir", "--local-mirror", str(mirror)) == 0
    (cache / "grype" / "1.0" / "grype").write_bytes(_EVIL)
    capsys.readouterr()
    rc = _boot_main(lock, cache, "--source", "artifactory", "--offline")
    out, err = capsys.readouterr()
    assert rc == 2 and "TOOL_READY" not in out, out + err


def test_l01_bootstrap_failure_is_exit_2_with_a_fatal_line(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    mirror, lock = _tar_mirror(tmp_path)
    doc = json.loads(lock.read_text(encoding="utf-8"))
    doc["tools"]["syft"]["artifacts"]["linux_amd64"]["sha256"] = "ab" * 32
    lock.write_text(json.dumps(doc), encoding="utf-8")
    rc = _boot_main(lock, tmp_path / "cache", "--source", "local-dir", "--local-mirror", str(mirror))
    out, err = capsys.readouterr()
    assert rc == 2 and "FATAL_TOOL_BOOTSTRAP" in err and "SHA-256 mismatch" in err, out + err


# ----------------------------------------------------------------------------------------------
# TLS fuer den https-Fall (selbstsigniertes Zertifikat nur fuer 127.0.0.1)
# ----------------------------------------------------------------------------------------------

def _tls_pair(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ssl.SSLContext:
    try:
        import ipaddress

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
    except ImportError:
        pytest.skip("'cryptography' not available for a loopback test certificate")
    pkey = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    crt = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(pkey.public_key())
           .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
           .not_valid_after(now + datetime.timedelta(days=1))
           .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
           .sign(pkey, hashes.SHA256()))
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert.write_bytes(crt.public_bytes(serialization.Encoding.PEM))
    key.write_bytes(pkey.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(str(cert), str(key))
    client_ctx = ssl.create_default_context(cafile=str(cert))
    monkeypatch.setattr(ssl, "_create_default_https_context", lambda *a, **k: client_ctx)
    return server_ctx
