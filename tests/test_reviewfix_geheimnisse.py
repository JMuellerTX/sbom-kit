"""Review fixes 2026-11-29: secrets in reports and towards foreign hosts (CR-A02, A03, L06, V03) and
the TeamCity PowerShell exit-code template bug (CR-V01).

All secrets below are obviously invented test values ("geheim-TEST-..."). Network traffic stays on
127.0.0.1/localhost (local HTTP and HTTPS servers started by the tests themselves).
"""
from __future__ import annotations

import datetime
import hashlib
import http.server
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import textwrap
import threading
import urllib.request
from pathlib import Path
from typing import Any, Iterator

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
TEMPLATES_DIR = KIT_ROOT / "templates"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import analyze_ci_build  # noqa: E402
import audit_build_findings  # noqa: E402
import bootstrap_tools  # noqa: E402
import discover_environment  # noqa: E402

_PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY")


def _isolate_proxies(monkeypatch: pytest.MonkeyPatch) -> None:
    """Loopback traffic must never go through a proxy of this machine (environment or Windows registry)."""
    for key in list(os.environ):
        if key.upper() in _PROXY_VARS:
            monkeypatch.delenv(key, raising=False)
    # A non-empty environment proxy map stops urllib from consulting the Windows registry; '*' bypasses all.
    monkeypatch.setenv("NO_PROXY", "*")


# ==============================================================================================
# CR-A02: proxy credentials must never reach env_capabilities.json / ci_analysis.json / reports
# ==============================================================================================

_A02_SECRETS = ("geheim-TEST-A02a", "geheim-TEST-A02b", "geheim-TEST-A02c")


def test_a02_proxy_credentials_are_stripped_from_every_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for key in list(os.environ):
        if key.upper() in _PROXY_VARS:
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HTTP_PROXY", "http://proxyuser:geheim-TEST-A02a@proxy.example.invalid:3128")
    # curl-style value without scheme; password contains an unencoded '@' and '/'
    monkeypatch.setenv("HTTPS_PROXY", "svc:geheim-TEST-A02b/x@y@proxy2.example.invalid:8443")
    monkeypatch.setenv("NO_PROXY", "localhost,.example.invalid")
    # The tool probes are irrelevant for this seam (host environment -> report files) and slow.
    # probe_tools(repo_root) since G2-pipeline-01 (tools inside the repository are never run)
    monkeypatch.setattr(discover_environment, "probe_tools", lambda *a, **k: {})

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("requests==2.32.3\n", encoding="utf-8")
    (repo / "VERSION").write_text("1.2.3\n", encoding="utf-8")
    out = tmp_path / "out"
    out.mkdir()

    assert discover_environment.main([
        "--repo-root", str(repo), "--out-json", str(out / "env_capabilities.json"),
        "--out-md", str(out / "env.md"), "--out-draft-manifest", str(out / "draft.json"),
    ]) == 0
    assert analyze_ci_build.main([
        "--repo-root", str(repo), "--out-json", str(out / "ci_analysis.json"), "--out-md", str(out / "ci.md"),
        "--out-manifest", str(out / "manifest.json"), "--out-jenkins-snippet", str(out / "snippet.groovy"),
    ]) == 0

    written = sorted(out.iterdir())
    assert len(written) == 7, [p.name for p in written]
    for path in written:
        text = path.read_text(encoding="utf-8")
        for secret in (*_A02_SECRETS, "proxyuser", "svc:"):
            assert secret not in text, f"{path.name} leaks proxy credential fragment {secret!r}"

    for report_name in ("env_capabilities.json", "ci_analysis.json"):
        host = json.loads((out / report_name).read_text(encoding="utf-8"))["host"]
        assert host["proxies"]["HTTP_PROXY"] == "http://proxy.example.invalid:3128", report_name
        assert host["proxies"]["HTTPS_PROXY"] == "proxy2.example.invalid:8443", report_name
        assert host["proxies"]["NO_PROXY"] == "localhost,.example.invalid", report_name
        assert host["proxy_credentials_redacted"] == ["HTTP_PROXY", "HTTPS_PROXY"], report_name
        assert any("HTTP_PROXY" in w and "credentials" in w for w in host["warnings"]), report_name
    assert "credentials removed" in (out / "env.md").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("raw", "expected", "had_credentials"),
    [
        ("", "", False),
        ("proxy.example.invalid:3128", "proxy.example.invalid:3128", False),
        ("http://proxy.example.invalid:3128/", "http://proxy.example.invalid:3128/", False),
        ("http://u:geheim-TEST-1@proxy.example.invalid:3128", "http://proxy.example.invalid:3128", True),
        ("http://geheim-TEST-2@proxy.example.invalid", "http://proxy.example.invalid", True),
        ("socks5h://u:p%40ss@[::1]:1080", "socks5h://[::1]:1080", True),
        ("u:geheim-TEST-3@proxy.example.invalid:8080", "proxy.example.invalid:8080", True),
        ("http://u:a/b#c@d@proxy.example.invalid:1", "http://proxy.example.invalid:1", True),
        ("localhost,.example.invalid,127.0.0.1", "localhost,.example.invalid,127.0.0.1", False),
    ],
)
def test_a02_redact_url_credentials_unit(raw: str, expected: str, had_credentials: bool) -> None:
    assert discover_environment.redact_url_credentials(raw) == (expected, had_credentials)


# ==============================================================================================
# CR-A03: secret_exposure evidence must never echo the secret value (and no other rule either)
# ==============================================================================================

_A03_SH = [
    'curl -fsSL -H "Authorization: Bearer geheim-TEST-001" https://repo.example.invalid/a.tgz -o a.tgz',
    "curl -fsSL -u admin:geheim-TEST-002 https://repo.example.invalid/b.tgz -o b.tgz",
    "curl -fsSL https://admin:geheim-TEST-003@repo.example.invalid/c.tgz -o c.tgz",
    'curl -fsSL "https://repo.example.invalid/d.tgz?token=geheim-TEST-004" -o d.tgz',
    'curl -fsSL -H "X-JFrog-Art-Api: geheim-TEST-005" https://repo.example.invalid/e.tgz -o e.tgz',
    'wget --header="PRIVATE-TOKEN: geheim-TEST-006" https://repo.example.invalid/f.tgz',
    "curl --oauth2-bearer geheim-TEST-007 https://repo.example.invalid/g.tgz -o g.tgz",
    'curl -d "password=geheim-TEST-012" https://repo.example.invalid/login',
    'curl --cookie "session=geheim-TEST-013; theme=dark" https://repo.example.invalid/h.tgz -o h.tgz',
    "wget --password=geheim-TEST-014 --user=admin https://repo.example.invalid/i.tgz",
    'curl -H "Authorization: Basic geheim-TEST-015" https://repo.example.invalid/j.tgz -o j.tgz',
    'curl -fsSL --user "admin:geheim-TEST-016" https://repo.example.invalid/k.tgz -o k.tgz',
    'curl -fsSL "https://repo.example.invalid/l.tgz?api_key=geheim-TEST-017&x=1" -o l.tgz',
    'curl -fsSL -H "Authorization: Bearer ${MIRROR_TOKEN}" https://repo.example.invalid/m.tgz -o m.tgz',
    "curl -fsSL -H 'Cookie: sid=geheim-TEST-018' https://repo.example.invalid/n.tgz -o n.tgz",
]
_A03_PS = [
    'Invoke-WebRequest -Uri https://repo.example.invalid/n.zip -Headers @{Authorization="Bearer geheim-TEST-008"} -OutFile n.zip',
    'Invoke-WebRequest -Uri https://repo.example.invalid/o.zip -Headers @{ "X-Api-Key" = "geheim-TEST-009" } -OutFile o.zip',
    'Invoke-RestMethod -Uri https://repo.example.invalid/api -Headers @{ Authorization = "token geheim-TEST-010" }',
]


def _a03_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "build.sh").write_text("#!/bin/sh\n" + "\n".join(_A03_SH) + "\n", encoding="utf-8")
    (repo / "fetch.ps1").write_text("\n".join(_A03_PS) + "\n", encoding="utf-8")
    return repo


def test_a03_secret_exposure_evidence_never_contains_the_secret(tmp_path: Path) -> None:
    repo = _a03_repo(tmp_path)
    out = tmp_path / "out"
    rc = audit_build_findings.main(["--repo-root", str(repo), "--out-json", str(out / "audit.json"),
                                    "--out-md", str(out / "audit.md")])
    assert rc == 0
    report_text = (out / "audit.json").read_text(encoding="utf-8")
    md_text = (out / "audit.md").read_text(encoding="utf-8")
    secrets = sorted(set(re.findall(r"geheim-TEST-\d+", "\n".join(_A03_SH + _A03_PS))))
    assert len(secrets) == 17
    leaks = [s for s in secrets if s in report_text or s in md_text]
    assert leaks == [], f"{len(leaks)} of {len(secrets)} secrets leak into the audit report: {leaks}"

    report = json.loads(report_text)
    f006 = {(f["file"], int(f["line"])): f for f in report["findings"] if f["rule_id"] == "FIND-006"}
    expected_lines = [("build.sh", i + 2) for i in range(len(_A03_SH))] + [("fetch.ps1", i + 1) for i in range(len(_A03_PS))]
    missing = [loc for loc in expected_lines if loc not in f006]
    assert missing == [], f"{len(missing)} of {len(expected_lines)} secret-bearing lines without FIND-006: {missing}"
    for loc, finding in f006.items():
        assert finding["category"] == "secret_exposure"
        assert finding["evidence"].startswith("Redacted"), (loc, finding["evidence"])
        assert "value not shown" in finding["evidence"], (loc, finding["evidence"])
    # The kind of hit and the variable name stay visible so the finding can be triaged.
    assert "Authorization header" in f006[("build.sh", 2)]["evidence"]
    assert "literal" in f006[("build.sh", 2)]["evidence"]
    assert "MIRROR_TOKEN" in f006[("build.sh", 15)]["evidence"]
    assert "variable reference" in f006[("build.sh", 15)]["evidence"]
    assert "X-JFrog-Art-Api header" in f006[("build.sh", 6)]["evidence"]
    assert "URL userinfo" in f006[("build.sh", 4)]["evidence"]
    assert "URL query parameter 'token'" in f006[("build.sh", 5)]["evidence"]
    # FIND-004 (unverified download) is still reported for the same lines, also without the value.
    f004 = {(f["file"], int(f["line"])) for f in report["findings"] if f["rule_id"] == "FIND-004"}
    assert ("build.sh", 6) in f004 and ("fetch.ps1", 1) in f004


def test_a03_redact_line_secrets_covers_cli_and_powershell_forms() -> None:
    for line in _A03_SH + _A03_PS:
        red = audit_build_findings._redact_line_secrets(line)
        assert not re.search(r"geheim-TEST-\d+", red), red
    # Variable references are not secrets and stay readable.
    red = audit_build_findings._redact_line_secrets('curl -H "Authorization: Bearer ${MIRROR_TOKEN}" https://x.example.invalid')
    assert "<REDACTED>" in red


# N4: the generalised forms the reviewer still found in FIND-003/004/005/009 evidence (and the carrier rule for
# each line: the secret must reach a finding, otherwise "no leak" proves nothing).
_N04_SH = [
    "curl -fsSL -H 'Circle-Token: geheim-TEST-N04a' https://repo.example.invalid/a.tgz -o a.tgz",
    'curl -fsSL -H "X-Gitlab-Token: geheim-TEST-N04b" https://repo.example.invalid/b.tgz -o b.tgz',
    'wget --header="X-NuGet-ApiKey: geheim-TEST-N04c" https://repo.example.invalid/c.nupkg',
    "git clone https://scm.example.invalid/r.git && docker login -u ci -p geheim-TEST-N04d registry.example.invalid",
    "git clone https://scm.example.invalid/s.git && docker login --username ci --password geheim-TEST-N04k registry.example.invalid",
    'curl -fsSL -o h.zip "https://acct.example.invalid/c/h.zip?sv=2022-11-02&se=2030-01-01&sp=r&sig=geheim-TEST-N04j"',
    "git clone https://scm.example.invalid/t.git && mysql -u ci -pgeheim-TEST-N04l -e 'select 1'",
    'curl -fsSL -H "Deploy-Key:geheim-TEST-N04m" https://repo.example.invalid/m.tgz -o m.tgz',
]
_N04_PS = [
    'Invoke-WebRequest -Uri https://repo.example.invalid/d.zip -Headers @{ "Deploy-Token" = "geheim-TEST-N04e" } -OutFile d.zip',
    '$wc = New-Object Net.WebClient; $wc.Headers.Add("Authorization", "Bearer geheim-TEST-N04f"); $wc.DownloadFile("https://repo.example.invalid/e.zip", "e.zip")',
    '$env:NUGET_API_KEY = "geheim-TEST-N04g"; Invoke-WebRequest -Uri https://repo.example.invalid/f.zip -OutFile f.zip',
    'Invoke-WebRequest -Uri "https://bucket.example.invalid/g.zip?X-Amz-Credential=geheim-TEST-N04h&X-Amz-Signature=geheim-TEST-N04i" -OutFile g.zip',
    '$wc = New-Object Net.WebClient; $wc.Headers["X-Api-Key"] = "geheim-TEST-N04n"; $wc.DownloadFile("https://repo.example.invalid/n.zip", "n.zip")',
    '$ApiToken = "geheim-TEST-N04o"; Invoke-WebRequest -Uri https://repo.example.invalid/o.zip -OutFile o.zip',
]


def test_n04_no_rule_writes_a_secret_into_the_json_or_markdown_report(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "fetch.sh").write_text("#!/bin/sh\n" + "\n".join(_N04_SH) + "\n", encoding="utf-8")
    (repo / "fetch.ps1").write_text("\n".join(_N04_PS) + "\n", encoding="utf-8")
    out = tmp_path / "out"
    assert audit_build_findings.main(["--repo-root", str(repo), "--out-json", str(out / "audit.json"),
                                      "--out-md", str(out / "audit.md")]) == 0
    texts = {"audit.json": (out / "audit.json").read_text(encoding="utf-8"),
             "audit.md": (out / "audit.md").read_text(encoding="utf-8")}
    secrets = sorted(set(re.findall(r"geheim-TEST-N04[a-z]", "\n".join(_N04_SH + _N04_PS))))
    assert len(secrets) == 15
    leaks = [(s, name) for s in secrets for name, text in texts.items() if s in text]
    assert leaks == [], f"{len(leaks)} leak(s) of {len(secrets)} secrets x 2 reports: {leaks}"
    # Every secret-bearing line reached at least one finding (so the reports were actually exercised).
    report = json.loads(texts["audit.json"])
    hit = {(f["file"], int(f["line"])) for f in report["findings"]}
    expected = [("fetch.sh", i + 2) for i in range(len(_N04_SH))] + [("fetch.ps1", i + 1) for i in range(len(_N04_PS))]
    missing = [loc for loc in expected if loc not in hit]
    assert missing == [], f"{len(missing)} of {len(expected)} secret-bearing lines produced no finding: {missing}"
    rules = {f["rule_id"] for f in report["findings"]}
    assert {"FIND-003", "FIND-004", "FIND-006"} <= rules, rules


def test_n04_redaction_is_enforced_where_findings_are_written_not_per_rule(tmp_path: Path,
                                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    """A rule that forgets to redact (here: a stand-in for any future rule) still cannot leak."""
    leaky = {
        "rule_id": "FIND-001", "severity": "HIGH", "category": "version_mismatch", "file": "x.sh", "line": 1,
        "message": "raw: curl -H 'X-Custom-Token: geheim-TEST-N04x' https://repo.example.invalid/x",
        "evidence": "$client.Headers.Add('PRIVATE-TOKEN', 'geheim-TEST-N04y') ?X-Amz-Signature=geheim-TEST-N04z",
        "remediation": "none",
    }
    monkeypatch.setattr(audit_build_findings, "_audit_find_001", lambda *a, **k: [dict(leaky)])
    repo = tmp_path / "repo"
    repo.mkdir()
    # CR-A04: a repository without any CI/build file is "nothing audited" (exit 2); one harmless file keeps
    # the audit running without adding a finding of its own.
    (repo / "Jenkinsfile").write_text("node { echo 'build' }\n", encoding="utf-8")
    out = tmp_path / "out"
    assert audit_build_findings.main(["--repo-root", str(repo), "--out-json", str(out / "a.json"),
                                      "--out-md", str(out / "a.md")]) == 0
    for name in ("a.json", "a.md"):
        text = (out / name).read_text(encoding="utf-8")
        assert "FIND-001" in text, f"{name}: the planted finding is missing - nothing was checked"
        for secret in ("geheim-TEST-N04x", "geheim-TEST-N04y", "geheim-TEST-N04z"):
            assert secret not in text, f"{name} leaks {secret}"
    report = audit_build_findings.audit_repository(repo)
    assert len(report["findings"]) == 1 and "<REDACTED>" in report["findings"][0]["evidence"]


@pytest.mark.parametrize(
    ("line", "must_stay"),
    [
        ("curl -fsSL https://repo.example.invalid/a.tgz -o a.tgz", "https://repo.example.invalid/a.tgz"),
        ("mkdir -p build/out && cp -a dist build/out", "mkdir -p build/out"),
        ('if ($key -eq "x") { Write-Host "Authorization: Bearer ${env:MIRROR}" }', '$key -eq "x"'),
        ("uses: actions/checkout@main", "actions/checkout@main"),
    ],
)
def test_n04_redaction_keeps_harmless_text_readable(line: str, must_stay: str) -> None:
    assert must_stay in audit_build_findings._redact_line_secrets(line)


# ==============================================================================================
# CR-L06 / CR-V03: bootstrap_tools.py token handling (local HTTP/HTTPS servers on 127.0.0.1)
# ==============================================================================================

_TOOL_BYTES = b"#!/bin/sh\necho fake-syft 1.0.0\n"


class _Recorder:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.lock = threading.Lock()


def _make_handler(recorder: _Recorder, routes: dict[str, tuple[int, dict[str, str], bytes]]):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            with recorder.lock:
                recorder.requests.append({"path": self.path, "authorization": self.headers.get("Authorization")})
            code, headers, body = routes.get(self.path, (404, {}, b"not found"))
            self.send_response(code)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: Any) -> None:
            return

    return Handler


class _Server:
    def __init__(self, routes: dict[str, tuple[int, dict[str, str], bytes]], tls_ctx: ssl.SSLContext | None = None) -> None:
        self.recorder = _Recorder()
        self.routes = routes
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self.recorder, routes))
        if tls_ctx is not None:
            self.httpd.socket = tls_ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture()
def servers() -> Iterator[list[_Server]]:
    started: list[_Server] = []
    yield started
    for srv in started:
        srv.close()


def _lockfile(tmp_path: Path) -> Path:
    lock = tmp_path / "tools-lock.json"
    lock.write_text(json.dumps({
        "schema_version": "1.0",
        "tools": {"syft": {"version": "1.0.0", "artifacts": {"linux_amd64": {
            "relative_path": "syft/1.0.0/syft", "binary_name": "syft",
            "sha256": hashlib.sha256(_TOOL_BYTES).hexdigest()}}}},
    }), encoding="utf-8")
    return lock


def _bootstrap_args(tmp_path: Path, base_url: str, source: str, *extra: str) -> list[str]:
    return ["--lockfile", str(_lockfile(tmp_path)), "--cache-dir", str(tmp_path / "cache"), "--source", source,
            "--base-url", base_url, "--platform", "linux_amd64", *extra]


def test_l06_url_source_without_token_env_sends_no_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                          servers: list[_Server]) -> None:
    _isolate_proxies(monkeypatch)
    monkeypatch.setenv("JF_ACCESS_TOKEN", "geheim-TEST-L06a")
    srv = _Server({"/mirror/syft/1.0.0/syft": (200, {}, _TOOL_BYTES)})
    servers.append(srv)
    rc = bootstrap_tools.main(_bootstrap_args(tmp_path, f"http://127.0.0.1:{srv.port}/mirror", "url"))
    assert rc == 0
    assert len(srv.recorder.requests) == 1
    assert srv.recorder.requests[0]["authorization"] is None, "JF_ACCESS_TOKEN went to a --source url mirror"


@pytest.mark.parametrize(("source", "token_env"), [("url", "SBOM_MIRROR_TOKEN"), ("artifactory", None)])
def test_l06_token_over_plain_http_is_refused_before_any_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, servers: list[_Server], capsys: pytest.CaptureFixture[str],
    source: str, token_env: str | None,
) -> None:
    _isolate_proxies(monkeypatch)
    env_name = token_env or "JF_ACCESS_TOKEN"
    monkeypatch.setenv(env_name, "geheim-TEST-L06b")
    srv = _Server({"/mirror/syft/1.0.0/syft": (200, {}, _TOOL_BYTES)})
    servers.append(srv)
    extra = ("--token-env", token_env) if token_env else ()
    rc = bootstrap_tools.main(_bootstrap_args(tmp_path, f"http://127.0.0.1:{srv.port}/mirror", source, *extra))
    err = capsys.readouterr().err
    assert rc == 2
    assert srv.recorder.requests == [], "a request was sent although the token must not travel over http"
    assert "https" in err and env_name in err
    assert "geheim-TEST-L06b" not in err


def test_l06_explicit_https_token_is_dropped_on_redirect_to_another_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, servers: list[_Server],
) -> None:
    _isolate_proxies(monkeypatch)
    cert, key = _self_signed_cert(tmp_path)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(str(cert), str(key))
    client_ctx = ssl.create_default_context(cafile=str(cert))
    monkeypatch.setattr(ssl, "_create_default_https_context", lambda *a, **k: client_ctx)

    other = _Server({"/elsewhere/syft": (200, {}, _TOOL_BYTES)}, tls_ctx=server_ctx)
    servers.append(other)
    first = _Server({
        "/mirror/syft/1.0.0/syft": (302, {"Location": "/mirror/moved/syft"}, b""),
        "/mirror/moved/syft": (302, {"Location": f"https://localhost:{other.port}/elsewhere/syft"}, b""),
    }, tls_ctx=server_ctx)
    servers.append(first)
    monkeypatch.setenv("SBOM_MIRROR_TOKEN", "geheim-TEST-L06c")

    rc = bootstrap_tools.main(_bootstrap_args(tmp_path, f"https://127.0.0.1:{first.port}/mirror", "url",
                                              "--token-env", "SBOM_MIRROR_TOKEN"))
    assert rc == 0
    assert [r["authorization"] for r in first.recorder.requests] == ["Bearer geheim-TEST-L06c"] * 2, \
        "same-origin requests carry the explicitly requested token"
    assert [r["authorization"] for r in other.recorder.requests] == [None], "token followed the redirect to another host"
    assert (tmp_path / "cache" / "syft" / "1.0.0" / "syft").read_bytes() == _TOOL_BYTES


def test_l06_credentials_in_the_url_are_refused_and_never_echoed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, servers: list[_Server], capsys: pytest.CaptureFixture[str],
) -> None:
    _isolate_proxies(monkeypatch)
    srv = _Server({"/mirror/syft/1.0.0/syft": (200, {}, _TOOL_BYTES)})
    servers.append(srv)
    rc = bootstrap_tools.main(_bootstrap_args(tmp_path, f"https://user:geheim-TEST-L06d@127.0.0.1:{srv.port}/mirror", "url"))
    err = capsys.readouterr().err
    assert rc == 2
    assert srv.recorder.requests == []
    assert "geheim-TEST-L06d" not in err and "127.0.0.1" in err


def test_l06_download_errors_show_the_url_without_secrets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                          servers: list[_Server]) -> None:
    _isolate_proxies(monkeypatch)
    srv = _Server({})  # every path -> HTTP 404
    servers.append(srv)
    with pytest.raises(RuntimeError) as exc_info:
        bootstrap_tools._download_file(f"http://127.0.0.1:{srv.port}/x?token=geheim-TEST-L06e", tmp_path / "dl", {})
    assert "HTTP 404" in str(exc_info.value)
    assert "geheim-TEST-L06e" not in str(exc_info.value) and "127.0.0.1" in str(exc_info.value)


def _tls_pair(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ssl.SSLContext:
    cert, key = _self_signed_cert(tmp_path)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(str(cert), str(key))
    client_ctx = ssl.create_default_context(cafile=str(cert))
    monkeypatch.setattr(ssl, "_create_default_https_context", lambda *a, **k: client_ctx)
    return server_ctx


def _url_lockfile(tmp_path: Path, urls: dict[str, str], template: str | None = None) -> Path:
    tools = {}
    for tool, url in urls.items():
        art = {"relative_path": f"{tool}/1.0.0/{tool}", "binary_name": tool, "sha256": hashlib.sha256(_TOOL_BYTES).hexdigest()}
        if url:
            art["url"] = url
        tools[tool] = {"version": "1.0.0", "artifacts": {"linux_amd64": art}}
    doc: dict[str, Any] = {"schema_version": "1.0", "tools": tools}
    if template is not None:
        doc["base_url_template"] = template
    lock = tmp_path / f"lock-{len(list(tmp_path.glob('lock-*')))}.json"
    lock.write_text(json.dumps(doc), encoding="utf-8")
    return lock


def _boot(tmp_path: Path, lock: Path, *extra: str) -> int:
    cache = tmp_path / f"cache-{len(list(tmp_path.glob('cache-*')))}"
    return bootstrap_tools.main(["--lockfile", str(lock), "--cache-dir", str(cache), "--platform", "linux_amd64", *extra])


def _two_origins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, servers: list[_Server]) -> tuple[_Server, _Server]:
    _isolate_proxies(monkeypatch)
    ctx = _tls_pair(tmp_path, monkeypatch)
    a = _Server({"/mirror/syft/1.0.0/syft": (200, {}, _TOOL_BYTES), "/a/syft": (200, {}, _TOOL_BYTES)}, tls_ctx=ctx)
    b = _Server({"/b/grype": (200, {}, _TOOL_BYTES), "/landed": (200, {}, _TOOL_BYTES)}, tls_ctx=ctx)
    servers.extend([a, b])
    return a, b


def test_n08_token_goes_only_to_the_token_origin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                 servers: list[_Server], capsys: pytest.CaptureFixture[str]) -> None:
    """N8: without --base-url every lockfile URL used to get the bearer token, whatever its origin."""
    a, b = _two_origins(tmp_path, monkeypatch, servers)
    monkeypatch.setenv("JF_ACCESS_TOKEN", "geheim-TEST-N08a")
    lock = _url_lockfile(tmp_path, {"syft": f"https://127.0.0.1:{a.port}/a/syft",
                                    "grype": f"https://127.0.0.1:{b.port}/b/grype"})
    rc = _boot(tmp_path, lock, "--source", "artifactory", "--token-origin", f"https://127.0.0.1:{a.port}")
    err = capsys.readouterr().err
    assert rc == 0, err
    assert [r["authorization"] for r in a.recorder.requests] == ["Bearer geheim-TEST-N08a"]
    assert [r["authorization"] for r in b.recorder.requests] == [None], "token went to a second lockfile origin"
    info = [l for l in err.splitlines() if l.startswith("INFO:") and "grype" in l]
    assert len(info) == 1 and f"127.0.0.1:{b.port}" in info[0] and "JF_ACCESS_TOKEN" in info[0], err
    assert "geheim-TEST-N08a" not in err


def test_n08_token_without_a_determinable_origin_is_exit_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                           servers: list[_Server], capsys: pytest.CaptureFixture[str]) -> None:
    a, b = _two_origins(tmp_path, monkeypatch, servers)
    monkeypatch.setenv("JF_ACCESS_TOKEN", "geheim-TEST-N08b")
    lock = _url_lockfile(tmp_path, {"syft": f"https://127.0.0.1:{a.port}/a/syft",
                                    "grype": f"https://127.0.0.1:{b.port}/b/grype"})
    rc = _boot(tmp_path, lock, "--source", "artifactory")
    err = capsys.readouterr().err
    assert rc == 2, err
    assert a.recorder.requests == [] and b.recorder.requests == []
    assert "--token-origin" in err and "--base-url" in err and "geheim-TEST-N08b" not in err


def test_n08_lockfile_template_is_the_token_origin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                   servers: list[_Server]) -> None:
    a, b = _two_origins(tmp_path, monkeypatch, servers)
    monkeypatch.setenv("SBOM_MIRROR_TOKEN", "geheim-TEST-N08c")
    lock = _url_lockfile(tmp_path, {"syft": "", "grype": f"https://127.0.0.1:{b.port}/b/grype"},
                         template=f"https://127.0.0.1:{a.port}/mirror")
    rc = _boot(tmp_path, lock, "--source", "url", "--token-env", "SBOM_MIRROR_TOKEN")
    assert rc == 0
    assert [r["authorization"] for r in a.recorder.requests] == ["Bearer geheim-TEST-N08c"]
    assert [r["authorization"] for r in b.recorder.requests] == [None]


@pytest.mark.parametrize("value", [None, "", "   "], ids=["unset", "empty", "blank"])
def test_n08_token_env_naming_an_unset_variable_is_exit_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                          servers: list[_Server], capsys: pytest.CaptureFixture[str],
                                                          value: str | None) -> None:
    """--token-env X with X unset/empty used to download anonymously without a word."""
    _isolate_proxies(monkeypatch)
    srv = _Server({"/mirror/syft/1.0.0/syft": (200, {}, _TOOL_BYTES)})
    servers.append(srv)
    if value is None:
        monkeypatch.delenv("SBOM_MIRROR_TOKEN_N08", raising=False)
    else:
        monkeypatch.setenv("SBOM_MIRROR_TOKEN_N08", value)
    rc = bootstrap_tools.main(_bootstrap_args(tmp_path, f"http://127.0.0.1:{srv.port}/mirror", "url",
                                              "--token-env", "SBOM_MIRROR_TOKEN_N08"))
    err = capsys.readouterr().err
    assert rc == 2, err
    assert srv.recorder.requests == []
    assert "SBOM_MIRROR_TOKEN_N08" in err


def test_n08_redirect_to_the_same_host_on_another_port_drops_the_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, servers: list[_Server],
) -> None:
    """Origin = scheme + host + port: the existing redirect test changed host and port at once (mutation M08)."""
    a, b = _two_origins(tmp_path, monkeypatch, servers)
    a.routes["/mirror/syft/1.0.0/syft"] = (302, {"Location": f"https://127.0.0.1:{b.port}/landed"}, b"")
    monkeypatch.setenv("SBOM_MIRROR_TOKEN", "geheim-TEST-N08d")
    rc = bootstrap_tools.main(_bootstrap_args(tmp_path, f"https://127.0.0.1:{a.port}/mirror", "url",
                                              "--token-env", "SBOM_MIRROR_TOKEN"))
    assert rc == 0
    assert [r["authorization"] for r in a.recorder.requests] == ["Bearer geheim-TEST-N08d"]
    assert [r["authorization"] for r in b.recorder.requests] == [None], "token followed a redirect to another port"


@pytest.mark.parametrize(
    "case", ["origin-conflicts-with-base-url", "origin-without-token", "origin-with-credentials", "origin-over-http"]
)
def test_n08_inconsistent_token_origin_is_exit_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                 servers: list[_Server], capsys: pytest.CaptureFixture[str],
                                                 case: str) -> None:
    a, b = _two_origins(tmp_path, monkeypatch, servers)
    monkeypatch.setenv("JF_ACCESS_TOKEN", "geheim-TEST-N08e")
    lock = _url_lockfile(tmp_path, {"syft": f"https://127.0.0.1:{a.port}/a/syft"})
    extra = {
        "origin-conflicts-with-base-url": ("--source", "artifactory", "--base-url", f"https://127.0.0.1:{a.port}/mirror",
                                           "--token-origin", f"https://127.0.0.1:{b.port}"),
        "origin-without-token": ("--source", "url", "--token-origin", f"https://127.0.0.1:{a.port}"),
        "origin-with-credentials": ("--source", "artifactory", "--token-origin", f"https://u:geheim-TEST-N08f@127.0.0.1:{a.port}"),
        "origin-over-http": ("--source", "artifactory", "--token-origin", f"http://127.0.0.1:{a.port}"),
    }[case]
    rc = _boot(tmp_path, lock, *extra)
    err = capsys.readouterr().err
    assert rc == 2, err
    assert a.recorder.requests == [] and b.recorder.requests == []
    assert "geheim-TEST-N08" not in err


def _self_signed_cert(tmp_path: Path) -> tuple[Path, Path]:
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        import ipaddress
    except ImportError:
        openssl = shutil.which("openssl")
        if not openssl:
            pytest.skip("neither 'cryptography' nor 'openssl' available to create a loopback test certificate")
        proc = subprocess.run(
            [openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-keyout", str(key), "-out", str(cert), "-days", "2", "-subj", "/CN=localhost",
             "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
        )
        assert proc.returncode == 0, proc.stderr
        return cert, key
    pkey = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    crt = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(pkey.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                    x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(pkey, hashes.SHA256())
    )
    cert.write_bytes(crt.public_bytes(serialization.Encoding.PEM))
    key.write_bytes(pkey.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    return cert, key


def _git_bash() -> str | None:
    if os.name == "nt":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        return str(git_bash) if git_bash.is_file() else None
    return shutil.which("bash")


def test_v03_gitlab_tools_step_sends_no_token_to_the_mirror(tmp_path: Path, servers: list[_Server]) -> None:
    yaml = pytest.importorskip("yaml", reason="PyYAML is needed to extract the GitLab before_script")
    bash = _git_bash()
    if not bash:
        pytest.skip("bash not available")
    gl = yaml.safe_load((TEMPLATES_DIR / "gitlab-ci.sbom.yml").read_text(encoding="utf-8"))
    steps = [s for s in gl[".sbomkit_job"]["before_script"] if "bootstrap_tools.py" in str(s)]
    assert len(steps) == 1, f"{len(steps)} GitLab before_script entries call bootstrap_tools.py"
    script = steps[0]
    url_calls = [line for line in script.splitlines()
                 if "bootstrap_tools.py" in line and "--source url" in line and not line.lstrip().startswith("#")]
    assert len(url_calls) == 1 and "--token-env" not in url_calls[0], url_calls

    srv = _Server({"/mirror/syft/1.0.0/syft": (200, {}, _TOOL_BYTES)})
    servers.append(srv)
    env = {k: v for k, v in os.environ.items() if k.upper() not in _PROXY_VARS and not k.startswith(("SBOM", "CI_"))}
    env.update({
        "NO_PROXY": "*",
        "JF_ACCESS_TOKEN": "geheim-TEST-V03",  # visible in the job when the anchor runs in the publish job
        "SBOMKIT_KIT_DIR": KIT_ROOT.as_posix(),
        "SBOMKIT_TOOLS_LOCK": _lockfile(tmp_path).as_posix(),
        "SBOMKIT_TOOLS_BASE_URL": f"http://127.0.0.1:{srv.port}/mirror",
        "SBOMKIT_PYTHON_BIN": Path(sys.executable).as_posix(),
        "CI_PROJECT_DIR": tmp_path.as_posix(),
    })
    f = tmp_path / "tools.sh"
    # the template's bootstrap call has no --platform; pin it so the test is host independent
    f.write_bytes(script.replace("--source url", "--source url --platform linux_amd64").replace("\r\n", "\n").encode("utf-8"))
    proc = subprocess.run([bash, "-e", "-o", "pipefail", str(f)], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=120)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert len(srv.recorder.requests) == 1
    assert srv.recorder.requests[0]["authorization"] is None, "JF_ACCESS_TOKEN went to the anonymous tool mirror"


def test_v03_every_template_bootstrap_call_is_token_safe() -> None:
    """--source url sends a token only with an explicit --token-env; artifactory always needs one (https only)."""
    calls = 0
    for path in sorted(TEMPLATES_DIR.rglob("*")):
        if not path.is_file():
            continue
        for no, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if "bootstrap_tools.py" not in line or "--lockfile" not in line:
                continue
            calls += 1
            if "--source url" in line:
                assert "--token-env" not in line, f"{path.name}:{no}: --source url with a token"
    assert calls == 3, f"expected 3 bootstrap_tools.py calls in templates, found {calls}"


# ==============================================================================================
# CR-V01: TeamCity PowerShell steps must not turn 'script not found' into exit 0
# ==============================================================================================

_TC = TEMPLATES_DIR / "teamcity-settings.kts"


def _kotlin_raw_to_script(raw: str) -> str:
    assert "$" not in raw.replace("${'$'}", ""), "unescaped '$' in a Kotlin raw string is a Kotlin template"
    text = raw.replace("${'$'}", "$")
    return textwrap.dedent(text).strip("\n") + "\n"


def _tc_blocks() -> dict[str, dict[str, str]]:
    text = _TC.read_text(encoding="utf-8")
    blocks: dict[str, dict[str, str]] = {}
    for m in re.finditer(r'name = "([^"]+)"(.*?)(?=\n\s*(?:script|powerShell) \{|\n\s*\}\n\n\s*failureConditions)', text, re.S):
        name, body = m.group(1), m.group(2)
        ps = re.search(r'content = """(.*?)"""\.trimIndent\(\)', body, re.S)
        sh = re.search(r'scriptContent = """(.*?)"""', body, re.S)
        if ps:
            blocks[name] = {"kind": "ps", "code": _kotlin_raw_to_script(ps.group(1))}
        elif sh:
            blocks[name] = {"kind": "sh", "code": _kotlin_raw_to_script(sh.group(1))}
    # R4-F1: the four "SBOM evidence:" steps never call the kit (they read the run marker and publish artifacts; their
    # own tests: test_r4_jenkins_fix). Every other step is a kit step - bound here so that no kit step hides behind
    # the prefix and no evidence step calls a kit entry point.
    evidence = {n: b for n, b in blocks.items() if n.startswith("SBOM evidence: ")}
    assert len(evidence) == 4, sorted(evidence)
    assert not [n for n, b in evidence.items() if "sbomkit_ci.sh" in b["code"] or "Invoke-SbomKitCi.ps1" in b["code"]]
    kit_steps = {n: b for n, b in blocks.items() if n not in evidence}
    assert all("sbomkit_ci.sh" in b["code"] or "Invoke-SbomKitCi.ps1" in b["code"] for b in kit_steps.values()), \
        sorted(kit_steps)
    return kit_steps


def _tc_subst(code: str, kit_dir: str, gate_hard: str) -> str:
    code = code.replace("%env.SBOMKIT_KIT_DIR%", kit_dir).replace("%env.SBOMKIT_GATE_HARD%", gate_hard)
    assert "%" not in code, f"unresolved TeamCity reference or unescaped '%': {code}"
    return code


def _ps_editions() -> list[str]:
    found = [exe for exe in ("powershell.exe", "pwsh") if shutil.which(exe)]
    if not found:
        pytest.skip("neither Windows PowerShell nor pwsh available")
    return found


def _run_ps(exe: str, code: str, tmp_path: Path, name: str) -> subprocess.CompletedProcess:
    f = tmp_path / f"{name}.ps1"
    f.write_text(code, encoding="utf-8-sig")
    return subprocess.run([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(f)],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)


def _fake_ps_kit(tmp_path: Path, body: str) -> str:
    kit = tmp_path / "fakekit"
    (kit / "scripts").mkdir(parents=True, exist_ok=True)
    (kit / "scripts" / "Invoke-SbomKitCi.ps1").write_text(body, encoding="utf-8-sig")
    return kit.as_posix()


# Merge 02.12.2026: six steps per shell - generate, sign, deliver (E6), upload JFrog, upload Dependency-Track, policy
# gate; every count below is bound to this number (before the merge: 5, the deliver step was missing from the count)
TC_STEPS = 6


def test_v01_teamcity_blocks_are_complete() -> None:
    blocks = _tc_blocks()
    assert sum(1 for b in blocks.values() if b["kind"] == "ps") == TC_STEPS, sorted(blocks)
    assert sum(1 for b in blocks.values() if b["kind"] == "sh") == TC_STEPS, sorted(blocks)
    assert sum(1 for n in blocks if n.startswith("SBOM deliver")) == 2, sorted(blocks)


def test_v01_missing_kit_script_fails_every_powershell_step_with_exit_2(tmp_path: Path) -> None:
    missing = (tmp_path / "no-such-kit").as_posix()
    results = []
    for exe in _ps_editions():
        for name, block in _tc_blocks().items():
            if block["kind"] != "ps":
                continue
            for hard in ("0", "1"):
                proc = _run_ps(exe, _tc_subst(block["code"], missing, hard), tmp_path, "step")
                results.append((exe, name, hard, proc.returncode))
    bad = [r for r in results if r[3] != 2]
    assert len(results) == TC_STEPS * 2 * len(_ps_editions())
    assert bad == [], f"{len(bad)} of {len(results)} runs did not end with exit 2: {bad}"


@pytest.mark.parametrize(("body", "expected"), [("exit 0\n", 0), ("exit 3\n", 3), ("Write-Output 'no exit'\n", 2)])
def test_v01_powershell_step_propagates_the_kit_exit_code(tmp_path: Path, body: str, expected: int) -> None:
    kit = _fake_ps_kit(tmp_path, body)
    code = _tc_subst(_tc_blocks()["SBOM generate (Windows)"]["code"], kit, "0")
    for exe in _ps_editions():
        proc = _run_ps(exe, code, tmp_path, "gen")
        assert proc.returncode == expected, (exe, proc.stdout, proc.stderr)


@pytest.mark.parametrize(("hard", "expected"), [("0", 0), ("1", 1)])
def test_v01_powershell_gate_soft_warns_hard_fails_on_findings(tmp_path: Path, hard: str, expected: int) -> None:
    kit = _fake_ps_kit(tmp_path, "exit 1\n")
    code = _tc_subst(_tc_blocks()["SBOM policy gate (Windows)"]["code"], kit, hard)
    for exe in _ps_editions():
        proc = _run_ps(exe, code, tmp_path, "gate")
        assert proc.returncode == expected, (exe, proc.stdout, proc.stderr)
        if hard == "0":
            assert "SBOM soft gate" in proc.stdout


def _fake_sh_kit(tmp_path: Path, body: str) -> str:
    kit = tmp_path / "fakekit_sh"
    (kit / "scripts").mkdir(parents=True, exist_ok=True)
    (kit / "scripts" / "sbomkit_ci.sh").write_bytes(body.encode("utf-8"))
    return kit.as_posix()


def _run_sh_step(code: str, tmp_path: Path, name: str) -> subprocess.CompletedProcess:
    bash = _git_bash()
    if not bash:
        pytest.skip("bash not available")
    f = tmp_path / f"{name}.sh"
    f.write_bytes(code.encode("utf-8"))
    return subprocess.run([bash, str(f)], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)


_GATE_ON = ("1", "true", "TRUE", "Yes", "on", " On ")
_GATE_OFF = ("0", "false", "No", "OFF", "")
_GATE_UNKNOWN = ("2", "hart", "enable", "y")


@pytest.mark.parametrize(
    ("hard", "kit_body", "expected"),
    [(v, "exit 1\n", 1) for v in _GATE_ON] + [(v, "exit 1\n", 0) for v in _GATE_OFF]
    + [(v, "exit 0\n", 2) for v in _GATE_UNKNOWN] + [("true", "exit 0\n", 0)],
)
def test_n06_gate_hard_is_read_like_the_kit_in_both_gate_steps(tmp_path: Path, hard: str, kit_body: str,
                                                               expected: int) -> None:
    """N6: 'true' used to make a violation green in TeamCity (only '1' was hard); unknown values are exit 2."""
    blocks = _tc_blocks()
    results = []
    sh = _run_sh_step(_tc_subst(blocks["SBOM policy gate (Linux/macOS)"]["code"], _fake_sh_kit(tmp_path, kit_body), hard),
                      tmp_path, "gate")
    results.append(("bash", sh.returncode, sh.stdout + sh.stderr))
    ps_code = _tc_subst(blocks["SBOM policy gate (Windows)"]["code"], _fake_ps_kit(tmp_path, kit_body), hard)
    for exe in _ps_editions():
        proc = _run_ps(exe, ps_code, tmp_path, "gate")
        results.append((exe, proc.returncode, proc.stdout + proc.stderr))
    bad = [r for r in results if r[1] != expected]
    assert len(results) == 1 + len(_ps_editions())
    assert bad == [], f"SBOMKIT_GATE_HARD={hard!r}: expected rc {expected}: {bad}"
    if expected == 2:
        assert all("SBOMKIT_GATE_HARD" in out for _, _, out in results), results
    if expected == 0 and kit_body == "exit 1\n":
        assert all("SBOM soft gate" in out for _, _, out in results), results


def test_n06_teamcity_gate_values_are_bound_to_the_kit_reading() -> None:
    """Source binding: the TeamCity 'hard' lists (bash and PowerShell) equal the one kit reading.

    30.11.2026: the reading moved from Test-On (Invoke-SbomKitCi.ps1) to Get-SbomKitSwitchState (SbomKitEnv.ps1),
    sbomkit_switch_state (sbomkit_env.sh) and sbom_common.env_switch; Test-On only asks that function.
    """
    ci = (SCRIPTS_DIR / "Invoke-SbomKitCi.ps1").read_text(encoding="utf-8")
    assert re.search(r"function Test-On \{[^}]*Get-SbomKitSwitchState -Name \$Name\) -eq 'on'", ci), "Test-On reads on its own"
    kit = (SCRIPTS_DIR / "SbomKitEnv.ps1").read_text(encoding="utf-8")
    kit_on = re.search(
        r"function Get-SbomKitSwitchState \{.*?if \(@\(([^)]*)\) -contains \$v\) \{ return 'on' \}", kit, re.S
    ).group(1)
    kit_sh = (SCRIPTS_DIR / "sbomkit_env.sh").read_text(encoding="utf-8")
    kit_sh_on = re.search(r"sbomkit_switch_state\(\) \{.*?^\s*([0-9a-z|]+)\) echo on ;;", kit_sh, re.S | re.M).group(1)
    kit_py = (SCRIPTS_DIR / "sbom_common.py").read_text(encoding="utf-8")
    kit_py_on = re.search(r"def env_switch\(.*?if value in \(([^)]*)\):\n\s+return True", kit_py, re.S).group(1)
    tc = _TC.read_text(encoding="utf-8")
    ps_on = re.search(r"if \(@\(([^)]*)\) -contains \$\{'\$'\}gateHard\) \{ \$\{'\$'\}gateHard = '1' \}", tc).group(1)
    sh_on = re.search(r"^\s*([0-9a-z|]+)\) gate_hard=1 ;;", tc, re.M).group(1)
    parse = lambda s: sorted(x.strip().strip("'") for x in s.split(","))  # noqa: E731
    assert parse(kit_on) == parse(ps_on) == sorted(sh_on.split("|")) == ["1", "on", "true", "yes"]
    assert sorted(kit_sh_on.split("|")) == sorted(x.strip().strip('"') for x in kit_py_on.split(",")) == parse(kit_on)


def test_n10_empty_kit_entry_point_is_exit_2_in_every_step(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """N10: an empty sbomkit_ci.sh used to be rc 0 in bash (PowerShell: no exit code -> 2); now 2 everywhere."""
    # S21 (CR-V04): the sign steps decide about a missing key before they call the kit; with a key they reach the kit
    monkeypatch.setenv("COSIGN_KEY", "/keys/cosign.key")
    monkeypatch.delenv("SBOMKIT_SIGNING", raising=False)
    results = []
    for name, block in _tc_blocks().items():
        for hard in ("0", "1"):
            if block["kind"] == "sh":
                proc = _run_sh_step(_tc_subst(block["code"], _fake_sh_kit(tmp_path, ""), hard), tmp_path, "step")
                results.append(("bash", name, hard, proc.returncode))
            else:
                code = _tc_subst(block["code"], _fake_ps_kit(tmp_path, ""), hard)
                for exe in _ps_editions():
                    results.append((exe, name, hard, _run_ps(exe, code, tmp_path, "step").returncode))
    assert len(results) == TC_STEPS * 2 * (1 + len(_ps_editions()))
    bad = [r for r in results if r[3] != 2]
    assert bad == [], f"{len(bad)} of {len(results)} runs did not end with exit 2: {bad}"


def test_n10_every_powershell_step_turns_a_missing_exit_code_into_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The null check must be in all five PowerShell blocks, not only in 'generate' (mutation M12)."""
    monkeypatch.setenv("COSIGN_KEY", "/keys/cosign.key")   # S21 (CR-V04): else the sign step stops before the kit
    monkeypatch.delenv("SBOMKIT_SIGNING", raising=False)
    kit = _fake_ps_kit(tmp_path, "Write-Output 'no exit'\n")
    results = []
    for name, block in _tc_blocks().items():
        if block["kind"] != "ps":
            continue
        for exe in _ps_editions():
            proc = _run_ps(exe, _tc_subst(block["code"], kit, "1"), tmp_path, "step")
            results.append((exe, name, proc.returncode))
    assert len(results) == TC_STEPS * len(_ps_editions())
    assert [r for r in results if r[2] != 2] == [], results


def test_n10_every_bash_step_propagates_the_kit_exit_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("COSIGN_KEY", "/keys/cosign.key")   # S21 (CR-V04): else the sign step stops before the kit
    monkeypatch.delenv("SBOMKIT_SIGNING", raising=False)
    kit = _fake_sh_kit(tmp_path, "exit 3\n")
    results = []
    for name, block in _tc_blocks().items():
        if block["kind"] == "sh":
            proc = _run_sh_step(_tc_subst(block["code"], kit, "1"), tmp_path, "step")
            results.append((name, proc.returncode))
    assert len(results) == TC_STEPS
    assert [r for r in results if r[1] != 3] == [], results


@pytest.mark.parametrize("hard", ["0", "1"])
def test_v01_bash_gate_missing_kit_script_is_exit_2_not_a_soft_warning(tmp_path: Path, hard: str) -> None:
    bash = _git_bash()
    if not bash:
        pytest.skip("bash not available")
    code = _tc_subst(_tc_blocks()["SBOM policy gate (Linux/macOS)"]["code"], (tmp_path / "no-such-kit").as_posix(), hard)
    f = tmp_path / "gate.sh"
    f.write_bytes(code.encode("utf-8"))
    proc = subprocess.run([bash, str(f)], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    assert proc.returncode == 2, (proc.stdout, proc.stderr)
