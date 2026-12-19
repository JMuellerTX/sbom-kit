"""Nachbesserung nach der Gegenpruefung (29./30.11.2026), Bereich analyse.

G2-pipeline-07: Die Schwaerzung erkannte Geheimnisse nur am NAMEN des Feldes/Schalters. Token-Formate in
Kopfzeilen mit harmlosem Namen (ghp_, glpat-, npm_, AIza, JWT), Slack-Webhook-Pfade, curl -b/-E, pw=/code=,
X-Private:/X-Custom:-Kopfzeilen, PowerShell -Headers @{ "X-Request-Id" = ... } standen im JSON- und Markdown-Bericht
des Audits im Klartext. Jetzt: eine gemeinsame Schwaerzung nach Name UND Wert
(discover_environment.redact_secrets), benutzt von audit_build_findings.py, analyze_ci_build.py und
discover_environment.py; FIND-006 meldet die Wertformen als Fund.

G2-pipeline-08: Ein Verzeichnis mit Legacy-Namen (*-archive, *-legacy, *-old ...) wurde im Auto-Manifest
ausgeschlossen, auch wenn der Build es referenziert (Cargo-Workspace-Member, path-Abhaengigkeit), und
ANALYSIS_STATUS sagte "complete". Jetzt: vom Build referenzierte Verzeichnisse werden nie wegen ihres Namens
ausgeschlossen; ein reiner Namenstreffer ist nur ein Vorschlag (ci_analysis.json legacy_review), kein Ausschluss.

G2-pipeline-01 (Teil analyse): discover_environment.py fand Werkzeuge mit shutil.which, das unter Windows zuerst
im Arbeitsverzeichnis (= gepruefter Checkout) sucht. Jetzt: discover_environment.resolve_tool (nur absolute
PATH-Eintraege, nie im Repo), Proben laufen in einem neutralen Arbeitsverzeichnis.

Alle Geheimnisse sind erkennbar kuenstlich (Kennung "CNY"); Hosts sind *.example / *.example.invalid.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import analyze_ci_build  # noqa: E402
import audit_build_findings  # noqa: E402
import discover_environment  # noqa: E402
import validate_manifest  # noqa: E402
from py39_compat import write_text_nl  # Path.write_text(newline=) needs Python 3.10

DL = "curl -o a.zip https://e.example/a.zip"  # carrier: FIND-004 echoes the whole line as evidence


def _w(path: Path, text: str, newline: str = "\n") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    write_text_nl(path, text, encoding="utf-8", newline=newline)


# ==============================================================================================
# G2-pipeline-07: Kanarienwerte x Dateiarten x Berichtsform
# ==============================================================================================

# (Kennung, geheimer Wert, Zeile ohne DL-Traeger). Jeder Wert ist fuer sich ein Geheimnis; er darf in keinem Bericht
# im Klartext stehen. Die Zeilen tragen alle den DL-Traeger, damit FIND-004 sie als Beleg ausgeben wuerde.
_HEX40 = "deadbeef" * 5
CANARIES: list[tuple[str, str, str]] = [
    ("C01", "ghp_CNY01aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", '-H "X-Custom: {v}"'),
    ("C02", "zzghp_CNY02cccccccccccccccccccccccccccccc", "-H 'X-Request-Id: {v}'"),
    ("C03", "CNY03secretvalue", '--header="X-Private: {v}"'),
    ("C04", "T0000/B0000/CNY04xxxxxxxxxxxxxxxx", "-d @m.json https://hooks.slack.com/services/{v}"),
    ("C05", "CNY05oauthcode", '"https://e.example/cb?code={v}"'),
    ("C06", "CNY06pw", '--data-urlencode "pw={v}"'),
    ("C07", "Q05ZMDd1c2VyOnB3", '-H "X-Basic: {v}"'),
    ("C08", "session=CNY08cookie", '-b "{v}"'),
    ("C09", "CNY09certpw", "-E client.pem:{v}"),
    ("C10", "AIzaCNY10aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", '-H "X-Goog-Api-Client: {v}"'),
    ("C11", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJDTlkxMSJ9.CNY11sig", '-H "X-Signed: {v}"'),
    ("C12", "glpat-CNY12xxxxxxxxxxxxxxxx", '"https://e.example/x?glpat={v}"'),
    ("C13", "npm_CNY13aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", '-H "X-Npm: {v}"'),
    ("C14", "AKIACNY14ABCDEFGHIJK", "--aws-sigv4 aws:amz --user-agent k {v}"),
    ("C15", "wJalrXUtnFEMI/K7MDENG/bPxRfiCNY15LEKEYx9", "--data aws_s {v}"),
    ("C16", "xoxb-CNY16-1234567890-abcdef", '-H "X-Slack: {v}"'),
    ("C17", "MIIEvQIBADANBgkqhkiG9wCNY17", '--data "-----BEGIN PRIVATE KEY-----{v}"'),
    ("C18", "CNY18x9y8z7w6", "--data 'Bearer {v}'"),
    ("C19", "Zx9Qm2Lp8Rt4CNY19Vw6Yb1Nc3Kd5", "https://e.example/dl/{v}/b.zip"),
    ("C20", _HEX40, "https://e.example/files/{v}/c.zip"),
    ("C21", "CNY21phrase", "--key k.pem --pass {v}"),
    ("C22", "CNY22pw", "&& openssl pkcs12 -in c.p12 -passin pass:{v}"),
    ("C23", "proxyuser:CNY23", "-U {v}"),
    ("C24", "sk_live_CNY24aaaaaaaaaaaaaaaa", '-H "X-Pay: {v}"'),
    ("C25", "odt_CNY25aaaaaaaaaaaaaaaaaaaa", '-H "X-Dt: {v}"'),
    ("C26", "CNY26value", "; httpRequest customHeaders: [[name: 'X-Custom', value: '{v}']]"),
    ("C27", "CNY27value", '; $wc.Headers.Add("X-Custom", "{v}")'),
    ("C28", "CNY28value", '; requests.get(u, headers={{"X-Custom": "{v}"}})'),
    ("C29", "CNY29value", '; Invoke-WebRequest -Uri u -Headers @{{ "X-Request-Id" = "{v}" }}'),
    ("C30", "CNY30value", "; run_command('curl', '-H', 'X-Custom: {v}')"),
    ("C31", "CNY31value", "--config-secret {v}"),
]
# Formen, die FIND-006 als Fund melden soll (Wertformen; nicht: reine Kopfzeilenwerte ohne Token-Form, Hex)
FIND006_KINDS = {"C01", "C02", "C04", "C08", "C09", "C10", "C11", "C12", "C13", "C14", "C15", "C16", "C17", "C18",
                 "C21", "C22", "C24", "C25"}

# Dateiarten, die das Audit liest (analyze_ci_build.classify_ci_build_file), mit ihrer Kommentarsyntax
FILE_KINDS: list[tuple[str, str]] = [
    ("build.sh", "# {c}"), ("build.ps1", "# {c}"), ("mod.psm1", "<# {c} #>"), ("build.bat", "REM {c}"),
    ("helper.cmd", ":: {c}"), ("Jenkinsfile", "// {c}"), ("vars/lib.groovy", "/* {c} */"), ("Makefile", "# {c}"),
    (".github/workflows/ci.yml", "# {c}"), (".gitlab-ci.yml", "# {c}"), ("azure-pipelines.yml", "# {c}"),
    (".circleci/config.yml", "# {c}"), ("bitbucket-pipelines.yml", "# {c}"), (".teamcity/settings.kts", "// {c}"),
    ("CMakeLists.txt", "# {c}"), ("cmake/deps.cmake", "# {c}"), ("meson.build", "# {c}"), ("BUILD.bazel", "# {c}"),
    ("defs.bzl", "# {c}"), ("pom.xml", "<!-- {c} -->"), ("build.gradle", "// {c}"), ("settings.gradle.kts", "// {c}"),
    ("build.xml", "<!-- {c} -->"), ("pyproject.toml", "# {c}"), ("setup.py", "# {c}"), ("setup.cfg", "# {c}"),
    ("Cargo.toml", "# {c}"), ("go.mod", "// {c}"), ("conanfile.py", "# {c}"), ("conanfile.txt", "# {c}"),
    ("App.sln", "# {c}"), ("App.vcxproj", "<!-- {c} -->"), ("Svc.csproj", "<!-- {c} -->"),
    ("Directory.Build.props", "<!-- {c} -->"), ("Source/Game/Game.Build.cs", "// {c}"),
    ("Source/Game.Target.cs", "// {c}"), ("packages.config", "<!-- {c} -->"), ("vcpkg.json", "// {c}"),
]
COMMENT_TOKEN = "ghp_CNYCMTbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"


def _canary_lines() -> list[str]:
    return [f"{DL} {tmpl.format(v=value)}" for _, value, tmpl in CANARIES]


def _canary_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    for rel, comment in FILE_KINDS:
        body = [comment.format(c=f"leaked {COMMENT_TOKEN}")] + _canary_lines()
        _w(repo / rel, "\n".join(body) + "\n", newline="\r\n" if rel.endswith((".ps1", ".bat", ".cmd")) else "\n")
    # analysis-only carriers: orbit hint lines, agent labels, shared library names, conan profiles
    _w(repo / "Jenkinsfile.release",
       "@Library('corelib@ghp_CNYLIBaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa') _\n"
       "pipeline { agent { label 'ghp_CNYLBLaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' }\n"
       "stages { stage('b') { steps { bat 'orbit fetch -H \"X-Custom: CNYORBvalue\" --pass CNYORBpass' } } } }\n"
       "// conan install . -pr:h glpat-CNYCONxxxxxxxxxxxxxxxx\n"
       "sh 'conan install . -pr:h glpat-CNYCONxxxxxxxxxxxxxxxx'\n")
    return repo


def _secret_values() -> list[str]:
    return [v for _, v, _ in CANARIES] + [COMMENT_TOKEN, "CNYLIB", "CNYLBL", "CNYORB", "CNYCON"]


def _leaks(text: str) -> list[str]:
    found = []
    for value in _secret_values():
        # the value itself, and for composite values its distinctive part
        probes = {value} | set(re.findall(r"CNY\w+", value))
        if any(p in text for p in probes):
            found.append(value)
    return found


def test_g07_no_canary_in_any_audit_report_form(tmp_path: Path) -> None:
    repo = _canary_repo(tmp_path)
    out = tmp_path / "out"
    script = SCRIPTS_DIR / "audit_build_findings.py"
    cp = subprocess.run([sys.executable, str(script), "--repo-root", str(repo), "--out-json", str(out / "f.json"),
                         "--out-md", str(out / "f.md")], capture_output=True, text=True, encoding="utf-8")
    assert cp.returncode == 0, cp.stderr
    report = json.loads((out / "f.json").read_text(encoding="utf-8"))
    # whoever checked nothing does not pass: every file kind was audited, every canary line reached a finding
    assert report["coverage"]["audited"] == report["coverage"]["considered"] >= len(FILE_KINDS), report["coverage"]
    audited = set(report["coverage"]["audited_files"])
    missing_kinds = [rel for rel, _ in FILE_KINDS if rel not in audited]
    assert missing_kinds == [], missing_kinds
    f004 = {(f["file"], int(f["line"])) for f in report["findings"] if f["rule_id"] == "FIND-004"}
    no_carrier = [(rel, i + 2) for rel, _ in FILE_KINDS for i in range(len(CANARIES)) if (rel, i + 2) not in f004]
    assert no_carrier == [], f"{len(no_carrier)} canary line(s) without FIND-004 evidence: {no_carrier[:10]}"
    forms = {"json": (out / "f.json").read_text(encoding="utf-8"), "md": (out / "f.md").read_text(encoding="utf-8"),
             "console": cp.stdout + cp.stderr}
    leaks = {name: _leaks(text) for name, text in forms.items()}
    assert all(not v for v in leaks.values()), leaks
    # the carrier evidence stays readable (rule, URL, flags) - redaction replaced values, not the line
    ev = next(f["evidence"] for f in report["findings"] if f["rule_id"] == "FIND-004" and f["file"] == "build.sh"
              and int(f["line"]) == 2)
    assert ev.startswith(DL) and "<REDACTED>" in ev, ev


def test_g07_find006_reports_the_value_forms_also_in_comments(tmp_path: Path) -> None:
    repo = _canary_repo(tmp_path)
    report = audit_build_findings.audit_repository(repo)
    f006 = {(f["file"], int(f["line"])): f for f in report["findings"] if f["rule_id"] == "FIND-006"}
    want = [(rel, i + 2) for rel, _ in FILE_KINDS for i, (cid, _, _) in enumerate(CANARIES) if cid in FIND006_KINDS]
    missing = [loc for loc in want if loc not in f006]
    assert missing == [], f"{len(missing)} of {len(want)} value-form lines without FIND-006: {missing[:12]}"
    comments = [(rel, 1) for rel, _ in FILE_KINDS]
    missing_c = [loc for loc in comments if loc not in f006]
    assert missing_c == [], f"token in a comment not reported: {missing_c}"
    assert "in a comment" in f006[("build.sh", 1)]["message"]
    assert "GitHub token" in f006[("build.sh", 1)]["evidence"]
    for finding in f006.values():
        assert "value not shown" in finding["evidence"]


def test_g07_analysis_and_environment_reports_use_the_same_redaction(tmp_path: Path,
                                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _canary_repo(tmp_path)
    for key in list(os.environ):
        if key.upper() in {"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY"}:
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example.invalid:3128/?token=CNYPRX1value&x=ghp_CNYPRX2aaaaaaaaaaaaaaaaaaaaaaaaaa")
    monkeypatch.setenv("VCToolsVersion", "14.44 ghp_CNYVCTaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    monkeypatch.setattr(discover_environment, "probe_tools", lambda *a, **k: {})
    out = tmp_path / "out"
    out.mkdir()
    assert discover_environment.main(["--repo-root", str(repo), "--out-json", str(out / "env.json"),
                                      "--out-md", str(out / "env.md"), "--out-draft-manifest",
                                      str(out / "draft.json")]) == 0
    assert analyze_ci_build.main(["--repo-root", str(repo), "--out-json", str(out / "ci.json"), "--out-md",
                                  str(out / "ci.md"), "--out-manifest", str(out / "m.json"),
                                  "--out-jenkins-snippet", str(out / "s.groovy")]) == 0
    analysis = json.loads((out / "ci.json").read_text(encoding="utf-8"))
    # the carriers were really read (labels, libraries, orbit hints): otherwise "no leak" proves nothing
    assert analysis["shared_libraries"] and analysis["agent_labels"], analysis["agent_labels"]
    assert any("orbit fetch" in h for h in analysis["toolchains"]["orbit_hints"]), analysis["toolchains"]
    assert analysis["toolchains"]["conan_profiles"], analysis["toolchains"]
    extra = ["CNYPRX1", "CNYPRX2", "CNYVCT"]
    for p in sorted(out.iterdir()):
        text = p.read_text(encoding="utf-8")
        assert _leaks(text) == [] and not [e for e in extra if e in text], (p.name, _leaks(text))
    env = json.loads((out / "env.json").read_text(encoding="utf-8"))
    assert env["host"]["proxies"]["HTTPS_PROXY"].startswith("http://proxy.example.invalid:3128/?token=<REDACTED>")
    assert "HTTPS_PROXY" in env["host"]["proxy_credentials_redacted"]
    # repository paths are not touched by the redaction
    assert analysis["repo_root"] == str(repo.resolve())
    assert "Jenkinsfile.release" in {cf["path"] for cf in analysis["ci_files"]}


@pytest.mark.parametrize(
    ("line", "must_stay"),
    [
        ("git clone https://scm.example/r.git && git checkout " + "3f2a9c" + "1" * 34, "3f2a9c" + "1" * 34),
        ("docker pull alpine@sha256:" + "ab" * 32, "alpine@sha256:" + "ab" * 32),
        ('echo "' + "0f" * 32 + '  tool.zip" | sha256sum -c -', "0f" * 32 + "  tool.zip"),
        ('"integrity": "sha512-' + "Ab3+" * 21 + 'Q=="', "sha512-" + "Ab3+" * 21 + "Q=="),
        ("uses: actions/checkout@" + "b4ffde65" * 5, "actions/checkout@" + "b4ffde65" * 5),
        ("curl -o s.tgz https://github.com/org/repo/archive/" + "c0ffee12" * 5 + ".tar.gz", "c0ffee12" * 5),
        ("project id 123e4567-e89b-12d3-a456-426614174000", "123e4567-e89b-12d3-a456-426614174000"),
        ('curl -H "Accept: application/vnd.github+json" -H "User-Agent: kit/1.0" -H "Content-Type: application/json" '
         "https://e.example/a.zip", '-H "Accept: application/vnd.github+json" -H "User-Agent: kit/1.0" '
         '-H "Content-Type: application/json"'),
        ("cp -a target-rel/release/build/aws-lc-sys-9e0a034e07e4b518/out/include dist/",
         "target-rel/release/build/aws-lc-sys-9e0a034e07e4b518/out/include"),
        ("agent { label 'windows-2022-vs2022-v143-builder' } Win64ReleaseBuildConfiguration2022",
         "windows-2022-vs2022-v143-builder' } Win64ReleaseBuildConfiguration2022"),
        ("cyclonedx-cli 0.27.2 and syft v1.18.1", "cyclonedx-cli 0.27.2 and syft v1.18.1"),
        ("curl -b cookies.txt -E client.pem -o a.zip https://e.example/a.zip", "-b cookies.txt -E client.pem"),
        (r"curl -E C:\certs\client.pem -o a.zip https://e.example/a.zip", r"-E C:\certs\client.pem"),
        ("git clone -b main https://scm.example/r.git", "git clone -b main https://scm.example/r.git"),
        ('curl -H "X-Custom: ${MY_HEADER}" -H "Authorization: Bearer ${TOKEN}" u', 'X-Custom: ${MY_HEADER}'),
        ("Redacted: Bearer/Basic credential; value not shown", "Redacted: Bearer/Basic credential; value not shown"),
        ("https://github.com/anchore/syft/releases/download/v1.18.1/syft_1.18.1_windows_amd64.zip",
         "v1.18.1/syft_1.18.1_windows_amd64.zip"),
        ("folder_version=1.2.11; header_version=1.3.1; macro='#define ZLIB_VERSION \"1.3.1\"'",
         "folder_version=1.2.11; header_version=1.3.1"),
        ("package=libfoo; version=2.0; path=staging/libfoo-2.0.nupkg; sha512=" + "a1" * 64,
         "sha512=" + "a1" * 64),
    ],
)
def test_g07_legitimate_evidence_stays_readable(line: str, must_stay: str) -> None:
    assert must_stay in discover_environment.redact_secrets(line)
    assert audit_build_findings._redact_line_secrets is discover_environment.redact_secrets


def test_g07_redaction_is_idempotent_and_keeps_rule_texts() -> None:
    for _, value, tmpl in CANARIES:
        once = discover_environment.redact_secrets(f"{DL} {tmpl.format(v=value)}")
        assert discover_environment.redact_secrets(once) == once
    for text in ("Direct file download lacks checksum or hash verification within +/- 12 lines.",
                 "Verify a pinned SHA-256 or SHA-512 digest immediately after download (e.g. Get-FileHash / "
                 "sha256sum) and abort on mismatch.",
                 "Pin the SCM reference to an immutable 40-character commit SHA or verified release tag variable "
                 "instead of a floating branch."):
        assert discover_environment.redact_secrets(text) == text


def test_g07_unexplained_long_hex_is_redacted_explained_hex_is_not() -> None:
    """Grenzfall zur sicheren Seite: 32+ Hex-Zeichen ohne Pruefsummen-/Commit-Kontext koennen ein API-Schluessel sein."""
    red = discover_environment.redact_secrets("X-Datadog: " + "0123456789abcdef" * 2 + " https://e.example/" + "ab12" * 10)
    assert "0123456789abcdef" * 2 not in red and "ab12" * 10 not in red, red
    assert "ab12" * 10 in discover_environment.redact_secrets("git rev-parse HEAD -> " + "ab12" * 10)


def test_g07_token_glued_to_other_characters_is_redacted_as_a_whole() -> None:
    red = discover_environment.redact_secrets('x "zzCNYGLUghp_aaaaaaaaaaaaaaaaaaaaaaaaaa-tail" y')
    assert red == 'x "<REDACTED>" y', red


def test_g07_curl_value_forms_get_the_http_client_finding(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _w(repo / "build.sh", f'{DL} -b "session=CNYB1"\n{DL} -E c.pem:CNYB2\n')
    report = audit_build_findings.audit_repository(repo)
    f006 = {int(f["line"]): f for f in report["findings"] if f["rule_id"] == "FIND-006"}
    assert set(f006) == {1, 2}, report["findings"]
    assert all("HTTP client" in f["message"] for f in f006.values()), f006
    assert "cookie value" in f006[1]["evidence"] and "certificate password" in f006[2]["evidence"], f006


def test_g07_find002_snippet_is_redacted_before_it_is_cut(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    pad = "x" * 140  # the 160-char cut leaves "ghp_CNYCUTaaa": too short for the token pattern
    # the token sits on the line the JSON error is reported for (line 1: comment)
    _w(repo / "cfg.json", '{"a": "' + pad + 'ghp_CNYCUTaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", // c\n "b": 1}\n')
    _w(repo / "build.sh", "echo ok\n")
    report = audit_build_findings.audit_repository(repo)
    f002 = [f for f in report["findings"] if f["rule_id"] == "FIND-002"]
    assert f002 and f002[0]["line"] == 1, report["findings"]
    assert "<REDACTED>" in f002[0]["evidence"], f002[0]["evidence"]
    assert "CNYCUT" not in json.dumps(report) and "ghp_CNY" not in json.dumps(report)


# ==============================================================================================
# G2-pipeline-08: vom Build referenzierte Verzeichnisse werden nie wegen ihres Namens ausgeschlossen
# ==============================================================================================

def _cargo_workspace_like_mxrav(repo: Path) -> str:
    """Form des echten Falls: Workspace-Member + workspace.dependencies path + Member-Abhaengigkeit."""
    _w(repo / "Cargo.toml", '[workspace]\nresolver = "2"\nmembers = [\n    "crates/app-core",\n    "crates/app-archive",\n'
       '    "crates/app-agent",\n]\n\n[workspace.dependencies]\napp-archive = { path = "crates/app-archive" }\n')
    _w(repo / "crates/app-core/Cargo.toml", '[package]\nname = "app-core"\nversion = "0.1.0"\n')
    _w(repo / "crates/app-archive/Cargo.toml", '[package]\nname = "app-archive"\nversion = "0.1.0"\n')
    _w(repo / "crates/app-archive/src/lib.rs", "pub fn a() {}\n")
    _w(repo / "crates/app-agent/Cargo.toml",
       '[package]\nname = "app-agent"\nversion = "0.1.0"\n[dependencies]\napp-archive.workspace = true\n')
    return "crates/app-archive"


def _nested_workspace_like_orqu(repo: Path) -> str:
    """Form des zweiten echten Falls: verschachtelter Workspace, Backend mit '-legacy' als optionale Abhaengigkeit."""
    _w(repo / "services/agent/Cargo.toml", '[workspace]\nmembers = ["crates/agent", "crates/backends/svc-backend-legacy"]\n'
       '[workspace.dependencies]\nsvc-backend-legacy = { path = "crates/backends/svc-backend-legacy" }\n')
    _w(repo / "services/agent/crates/agent/Cargo.toml", '[package]\nname = "agent"\nversion = "0.1.0"\n'
       '[dependencies]\nsvc-backend-legacy = { workspace = true, optional = true }\n[features]\nlegacy = ["dep:svc-backend-legacy"]\n')
    _w(repo / "services/agent/crates/backends/svc-backend-legacy/Cargo.toml",
       '[package]\nname = "svc-backend-legacy"\nversion = "0.1.0"\n')
    return "services/agent/crates/backends/svc-backend-legacy"


def _cargo_member_glob_only(repo: Path) -> str:
    _w(repo / "Cargo.toml", '[workspace]\nmembers = ["crates/*"]\nexclude = ["crates/skipped"]\n')
    _w(repo / "crates/io-deprecated/Cargo.toml", '[package]\nname = "io-deprecated"\nversion = "0.1.0"\n')
    return "crates/io-deprecated"


def _npm(repo: Path) -> str:
    _w(repo / "package.json", json.dumps({"name": "root", "private": True, "workspaces": ["packages/*"]}))
    _w(repo / "packages/ui-legacy/package.json", json.dumps({"name": "ui-legacy", "version": "1.0.0"}))
    return "packages/ui-legacy"


def _npm_file_dep(repo: Path) -> str:
    _w(repo / "package.json", json.dumps({"name": "root", "dependencies": {"x": "file:./vendor-old/x"}}))
    _w(repo / "vendor-old/x/package.json", json.dumps({"name": "x", "version": "1.0.0"}))
    return "vendor-old"


def _pnpm(repo: Path) -> str:
    _w(repo / "package.json", json.dumps({"name": "root", "private": True}))
    _w(repo / "pnpm-workspace.yaml", "packages:\n  - 'apps/*'\n  - '!apps/ignored'\n")
    _w(repo / "apps/web-deprecated/package.json", json.dumps({"name": "w", "version": "1.0.0"}))
    return "apps/web-deprecated"


def _gradle(repo: Path) -> str:
    _w(repo / "settings.gradle", "rootProject.name = 'r'\ninclude ':app', ':lib-old'\n")
    _w(repo / "lib-old/build.gradle", "plugins { id 'java' }\n")
    return "lib-old"


def _maven(repo: Path) -> str:
    _w(repo / "pom.xml", "<project><modules><module>core</module><module>core-legacy</module></modules></project>\n")
    _w(repo / "core-legacy/pom.xml", "<project/>\n")
    return "core-legacy"


def _sln(repo: Path) -> str:
    _w(repo / "App.sln", 'Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "Old", "Svc_Old\\Old.csproj", "{1}"\n')
    _w(repo / "Svc_Old/Old.csproj", '<Project Sdk="Microsoft.NET.Sdk"></Project>\n')
    return "Svc_Old"


def _cmake(repo: Path) -> str:
    _w(repo / "CMakeLists.txt", "project(x)\nadd_subdirectory(legacy)\nadd_executable(app main.c)\n")
    _w(repo / "main.c", "int main(void){return 0;}\n")
    _w(repo / "legacy/CMakeLists.txt", "add_library(l l.c)\n")
    _w(repo / "legacy/l.c", "int l(void){return 0;}\n")
    return "legacy"


def _go(repo: Path) -> str:
    _w(repo / "go.mod", "module example.invalid/m\n\ngo 1.22\n\nreplace example.invalid/x => ./x-obsolete\n")
    _w(repo / "x-obsolete/go.mod", "module example.invalid/x\n")
    return "x-obsolete"


def _go_work(repo: Path) -> str:
    _w(repo / "go.work", "go 1.22\n\nuse (\n\t./svc\n\t./tool-archived\n)\n")
    _w(repo / "tool-archived/go.mod", "module example.invalid/t\n")
    return "tool-archived"


def _python_path(repo: Path) -> str:
    _w(repo / "pyproject.toml", '[project]\nname = "p"\nversion = "1.0"\n[tool.uv.sources]\nlibx = { path = "libs/libx-old" }\n')
    _w(repo / "libs/libx-old/pyproject.toml", '[project]\nname = "libx"\nversion = "1.0"\n')
    return "libs/libx-old"


def _requirements(repo: Path) -> str:
    _w(repo / "requirements.txt", "requests==2.32.3\n-e ./client-legacy\n")
    _w(repo / "client-legacy/setup.py", "from setuptools import setup\nsetup(name='c')\n")
    return "client-legacy"


def _bazel(repo: Path) -> str:
    _w(repo / "WORKSPACE", 'local_repository(\n    name = "dep",\n    path = "third/dep-archive",\n)\n')
    _w(repo / "third/dep-archive/BUILD", "cc_library(name='d')\n")
    return "third/dep-archive"


@pytest.mark.parametrize(
    "make_repo",
    [_cargo_workspace_like_mxrav, _nested_workspace_like_orqu, _cargo_member_glob_only, _npm, _npm_file_dep, _pnpm, _gradle, _maven, _sln,
     _cmake, _go, _go_work, _python_path, _requirements, _bazel],
)
def test_g08_build_referenced_dir_is_never_excluded_for_its_name(tmp_path: Path, make_repo) -> None:
    repo = tmp_path / "repo"
    rel = make_repo(repo)
    assert discover_environment.LEGACY_DIR_RE.search(Path(rel).name), "fixture must carry a legacy-like name"
    analysis = analyze_ci_build.analyze_repo(repo)
    manifest = analyze_ci_build.build_auto_manifest(analysis)
    assert validate_manifest.validate_manifest_data(manifest, allow_missing_version_source=True) == []
    hits = [e["glob"] for e in manifest["exclude_paths"]
            if rel == e["glob"][:-3] or rel.startswith(e["glob"][:-3] + "/") or e["glob"][:-3].startswith(rel + "/")]
    assert hits == [], (rel, manifest["exclude_paths"])
    kept = {k["dir"]: k for k in analysis["legacy_review"]["build_referenced_kept"]}
    assert rel in kept and kept[rel]["references"], analysis["legacy_review"]
    assert rel not in analysis["candidate_legacy_dirs"]
    # the draft manifest of discover_environment follows the same rule
    draft = discover_environment.build_draft_manifest(analysis["discovery"])
    assert not [e for e in draft["exclude_paths"] if e["glob"] == f"{rel}/**"], draft["exclude_paths"]


def test_g08_name_only_candidate_is_a_proposal_not_an_exclusion(tmp_path: Path,
                                                                capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "repo"
    _w(repo / "package.json", json.dumps({"name": "root", "version": "1.0.0"}))
    _w(repo / "tools/old/package.json", json.dumps({"name": "old-tool", "version": "0.1.0"}))
    out = tmp_path / "out"
    assert analyze_ci_build.main(["--repo-root", str(repo), "--out-json", str(out / "a.json"),
                                  "--out-manifest", str(out / "m.json"), "--out-md", str(out / "a.md")]) == 0
    printed = capsys.readouterr().out
    manifest = json.loads((out / "m.json").read_text(encoding="utf-8"))
    analysis = json.loads((out / "a.json").read_text(encoding="utf-8"))
    assert manifest["exclude_paths"] == [], manifest["exclude_paths"]
    proposals = {p["dir"]: p for p in analysis["legacy_review"]["name_only_proposals"]}
    assert "tools/old" in proposals, analysis["legacy_review"]
    assert proposals["tools/old"]["status"] == "proposed_not_excluded"
    assert proposals["tools/old"]["proposed_exclude_path"]["glob"] == "tools/old/**"
    assert analysis["analysis_status"] == "complete"
    line = next(ln for ln in printed.splitlines() if ln.startswith("LEGACY_REVIEW:"))
    assert "1 legacy-named dir(s) only proposed (not excluded)" in line and "tools/old" in line, line
    assert "proposed, NOT excluded" in (out / "a.md").read_text(encoding="utf-8")


def test_g08_legacy_name_with_build_evidence_stays_excluded(tmp_path: Path) -> None:
    """Gegenprobe: Legacy-Name UND kein Bezug im regierenden C/C++-Build (Beleg) -> weiter ausgeschlossen."""
    repo = tmp_path / "repo"
    _w(repo / "Makefile", "app: src/main.o\n\t$(CC) -o app src/main.o\n")
    _w(repo / "src/main.c", "int main(void) { return 0; }\n")
    _w(repo / "old_engine/dead.c", "/* dead */\n")
    analysis = analyze_ci_build.analyze_repo(repo)
    manifest = analyze_ci_build.build_auto_manifest(analysis)
    entry = [e for e in manifest["exclude_paths"] if e["glob"] == "old_engine/**"]
    assert entry and entry[0]["reason"] == "CANDIDATE_LEGACY_NOT_SHIPPED" and entry[0]["verify_not_shipped"]
    assert analysis["legacy_review"]["excluded_with_build_evidence"] == ["old_engine"]


def test_g08_unreferenced_c_dir_referenced_by_another_build_is_kept(tmp_path: Path) -> None:
    """Geschwister: ein 'unreferenced' C/C++-Verzeichnis, das z. B. Cargo referenziert, wird nicht ausgeschlossen."""
    repo = tmp_path / "repo"
    _w(repo / "Makefile", "app: src/main.o\n\t$(CC) -o app src/main.o\n")
    _w(repo / "src/main.c", "int main(void) { return 0; }\n")
    _w(repo / "Cargo.toml", '[workspace]\nmembers = ["ffi"]\n')
    _w(repo / "ffi/Cargo.toml", '[package]\nname = "ffi"\nversion = "0.1.0"\n')
    _w(repo / "nativelib/x.c", "int x(void){return 0;}\n")
    # referenced only through a workspace glob in a file the C/C++ text match does not read
    _w(repo / "pnpm-workspace.yaml", "packages:\n  - 'nat*'\n")
    analysis = analyze_ci_build.analyze_repo(repo)
    assert "nativelib" in analysis["unreferenced_source_dirs"], analysis["unreferenced_source_dirs"]
    manifest = analyze_ci_build.build_auto_manifest(analysis)
    assert not [e for e in manifest["exclude_paths"] if e["glob"] == "nativelib/**"], manifest["exclude_paths"]
    assert "nativelib" in {k["dir"] for k in analysis["legacy_review"]["build_referenced_kept"]}


def test_g08_references_outside_the_repo_or_with_variables_are_ignored(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _w(repo / "Cargo.toml", '[workspace]\nmembers = ["../elsewhere-old", "${X}/a-old", "/abs/b-old"]\n')
    (repo / "a-old").mkdir()
    refs = discover_environment.find_build_references(repo)
    assert refs == {}, refs


# ==============================================================================================
# G2-pipeline-01: resolve_tool und die Werkzeugproben von discover_environment
# ==============================================================================================

windows_only = pytest.mark.skipif(os.name != "nt", reason="planted .cmd tools and PATHEXT are Windows behaviour")


def _plant(dirpath: Path, name: str, marker: Path, version: str = "planted 9.9.9") -> Path:
    dirpath.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        tool = dirpath / f"{name}.cmd"
        tool.write_text(f'@echo off\r\necho {name} ran in %CD% >> "{marker}"\r\necho {version}\r\n', encoding="ascii")
    else:
        tool = dirpath / name
        tool.write_text(f'#!/bin/sh\necho "{name} ran in $PWD" >> "{marker}"\necho "{version}"\n', encoding="ascii")
        tool.chmod(0o755)
    return tool


def test_g01_resolve_tool_signature_is_stable() -> None:
    import inspect

    sig = inspect.signature(discover_environment.resolve_tool)
    assert list(sig.parameters) == ["name", "repo_root", "path", "pathext", "rejected"]
    assert [p.kind.name for p in sig.parameters.values()][2:] == ["KEYWORD_ONLY"] * 3


def test_g01_resolve_tool_never_returns_a_tool_inside_the_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "repo"
    marker = tmp_path / "marker.txt"
    _plant(repo, "syft", marker)
    _plant(repo / "bin", "git", marker)
    good = _plant(tmp_path / "tools", "syft", marker)
    monkeypatch.chdir(repo)
    rejected: list[dict[str, str]] = []
    path = os.pathsep.join([str(repo), str(repo / "bin"), ".", "", "relative/bin", str(tmp_path / "tools")])
    found = discover_environment.resolve_tool("syft", repo, path=path, rejected=rejected)
    assert found and os.path.normcase(found) == os.path.normcase(str(good)), found
    assert discover_environment.resolve_tool("git", repo, path=path) is None
    reasons = {r.get("path") or r.get("entry"): r["reason"] for r in rejected}
    assert any("inside the repository" in v for k, v in reasons.items() if k and str(repo) in k), rejected
    assert reasons.get(".") == "relative PATH entry skipped" and "relative/bin" in reasons, rejected
    # without repo_root the current directory is still never searched, also not as a '.' PATH entry
    assert discover_environment.resolve_tool("git", None, path=str(tmp_path / "nothing")) is None
    assert discover_environment.resolve_tool("syft", None, path=".") is None
    assert discover_environment.resolve_tool("syft", None, path="") is None
    # a directory part must be absolute; an absolute path inside the repo is refused
    assert discover_environment.resolve_tool(os.path.join("bin", "git"), repo) is None
    planted_abs = str(repo / "bin" / ("git.cmd" if os.name == "nt" else "git"))
    assert discover_environment.resolve_tool(planted_abs, repo) is None
    assert discover_environment.resolve_tool(planted_abs, None) == planted_abs
    assert not marker.exists(), marker.read_text()


@windows_only
def test_g01_resolve_tool_follows_pathext(tmp_path: Path) -> None:
    tools = tmp_path / "tools"
    _plant(tools, "cdx", tmp_path / "m.txt")
    nc = os.path.normcase
    want = nc(str(tools / "cdx.cmd"))
    assert nc(discover_environment.resolve_tool("cdx", path=str(tools), pathext=".EXE;.CMD") or "") == want
    assert discover_environment.resolve_tool("cdx", path=str(tools), pathext=".EXE") is None
    assert nc(discover_environment.resolve_tool("cdx.cmd", path=str(tools), pathext=".EXE;.CMD") or "") == want
    assert discover_environment.resolve_tool("cdx", path="\\" + str(tools)[3:], pathext=".CMD") is None  # drive-relative


@windows_only
@pytest.mark.parametrize("script", ["discover_environment.py", "analyze_ci_build.py"])
def test_g01_planted_tools_in_the_checkout_are_never_run(tmp_path: Path, script: str) -> None:
    """Nachstellung p02: Arbeitsverzeichnis = Repo (wie im CI-Checkout), gepflanzte syft.cmd/git.cmd/cargo.cmd/
    python.cmd im Repo und ein Repo-Verzeichnis im PATH; keines davon darf laufen. Ein echtes Werkzeug ausserhalb
    des Repos wird gefunden und in einem neutralen Arbeitsverzeichnis gestartet."""
    repo = tmp_path / "repo"
    _w(repo / "requirements.txt", "requests==2.32.3\n")
    marker = tmp_path / "PLANTED_RAN.txt"
    for name in ("syft", "git", "cargo", "python", "python3", "cmake", "dotnet", "npm"):
        _plant(repo, name, marker)
        _plant(repo / "node_modules" / ".bin", name, marker)
    good_marker = tmp_path / "GOOD_RAN.txt"
    _plant(tmp_path / "tools", "grype", good_marker, version="grype 0.80.0")
    env = {k: v for k, v in os.environ.items() if k.upper() not in {"NODEFAULTCURRENTDIRECTORYINEXEPATH", "PYTHONPATH"}}
    env["PATH"] = os.pathsep.join([str(repo / "node_modules" / ".bin"), ".", str(tmp_path / "tools"),
                                   os.path.dirname(sys.executable), os.environ.get("SystemRoot", r"C:\Windows") + r"\System32"])
    out = tmp_path / "out.json"
    cp = subprocess.run([sys.executable, str(SCRIPTS_DIR / script), "--repo-root", str(repo), "--out-json", str(out)],
                        cwd=str(repo), env=env, capture_output=True, text=True, encoding="utf-8", timeout=300)
    assert cp.returncode == 0, cp.stdout + cp.stderr
    assert not marker.exists(), f"planted tool ran: {marker.read_text(errors='replace')}"
    data = json.loads(out.read_text(encoding="utf-8"))
    tools = data.get("tools") or data["discovery"]["tools"]
    assert tools["grype"]["available"] is True, tools["grype"]
    assert os.path.normcase(tools["grype"]["path"]) == os.path.normcase(str(tmp_path / "tools" / "grype.cmd"))
    ran_in = good_marker.read_text(errors="replace")
    assert str(repo) not in ran_in, ran_in
    assert not tools["syft"]["available"], tools["syft"]
    warnings = (data.get("host") or data["discovery"]["host"])["warnings"]
    assert any(w.startswith("TOOL_IN_REPO_IGNORED: syft") for w in warnings), warnings


def test_g01_no_bare_which_or_name_only_subprocess_in_the_analysis_scripts() -> None:
    """Quell-Waechter: in keinem Kit-Skript shutil.which oder subprocess mit Programmnamen.

    Erweitert am 09.12.2026 (Review der zusammengefuehrten Kopie aus dem Feldlauf): vorher nur die drei
    Analyse-Skripte; die Kopie rief in enrich_sbom.py 'go' mit nacktem Namen auf (Windows sucht zuerst im
    Arbeitsverzeichnis), das sah dieser Waechter nicht."""
    offenders = []
    names = sorted(p.name for p in SCRIPTS_DIR.glob("*.py"))
    assert {"discover_environment.py", "analyze_ci_build.py", "audit_build_findings.py", "enrich_sbom.py",
            "recipe_static_to_cdx.py"} <= set(names), names
    for name in names:
        text = (SCRIPTS_DIR / name).read_text(encoding="utf-8")
        code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith(("#", '"', "*", "``")))
        for m in re.finditer(r"shutil\.which\s*\(|subprocess\.\w+\(\s*\[\s*['\"]", code):
            offenders.append((name, m.group(0)))
    assert offenders == [], offenders
