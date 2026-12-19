"""Review 2026-11-28, area E (SBOM generators): CR-E01 (empty/unknown input is green) and CR-E07 (build
parameter values incl. credentials copied into the SBOM).

Contract checked here: exit 0 = generated, exit 2 = FATAL_NOTHING_VERIFIED. An input whose shape the reader does
not recognise is an error, never an empty SBOM. A recognised input with 0 components is exit 2 unless
--allow-empty is given (then a WARNING line is printed). The dispatcher reports "completed" only for a readable
CycloneDX part with N > 0 components and names N, or (Gegenpruefung 2026-11-29, B3) for a part whose only content is
a part root that merge_sboms.py keeps as a component: then N stays 0, the line says "0 components, part root only"
and the job carries the root in "part_root". Dispatcher and merge use one decision (_part_root_collapse_reason).
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import generate_subsystem_sboms as gss  # noqa: E402
import merge_sboms  # noqa: E402

FATAL = "FATAL_NOTHING_VERIFIED"


def _run(script: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / script), *args],
        capture_output=True, text=True, timeout=120,
    )


def _components(path: Path) -> list:
    return json.loads(path.read_text(encoding="utf-8"))["components"]


# --------------------------------------------------------------------------------------------------------------
# CR-E01 conan_graph_to_cdx.py
# --------------------------------------------------------------------------------------------------------------

_CONAN_ROOT_ONLY = {"graph": {"nodes": {"0": {"ref": "conanfile.py (app/1.0)", "recipe": "Cli", "dependencies": {}}}}}
_CONAN_ONE_DEP = {
    "graph": {
        "nodes": {
            "0": {"ref": "conanfile.py (app/1.0)", "recipe": "Cli", "dependencies": {"1": {"build": False}}},
            "1": {"ref": "zlib/1.3.1#abc", "context": "host", "license": "Zlib", "dependencies": {}},
        }
    }
}


@pytest.mark.parametrize("payload", ["{}", "[]", '{"graph": {}}', '{"result": {"nodes": {}}}', '{"graph": {"nodes": []}}'])
def test_conan_unrecognised_json_is_fatal_not_empty_sbom(tmp_path: Path, payload: str) -> None:
    src = tmp_path / "graph.json"
    src.write_text(payload, encoding="utf-8")
    out = tmp_path / "out.cdx.json"
    # --allow-empty must not help: an unrecognised shape is an error, not an empty graph
    proc = _run("conan_graph_to_cdx.py", "--in", str(src), "--out", str(out), "--allow-empty")
    assert proc.returncode == 2, (proc.returncode, proc.stdout, proc.stderr)
    assert FATAL in proc.stderr and "graph.nodes" in proc.stderr, proc.stderr
    assert "Traceback" not in proc.stderr
    assert not out.exists(), "an unrecognised input must not leave an SBOM behind"


def test_conan_recognised_graph_without_packages_needs_allow_empty(tmp_path: Path) -> None:
    src = tmp_path / "graph.json"
    src.write_text(json.dumps(_CONAN_ROOT_ONLY), encoding="utf-8")
    out = tmp_path / "out.cdx.json"
    proc = _run("conan_graph_to_cdx.py", "--in", str(src), "--out", str(out))
    assert proc.returncode == 2 and FATAL in proc.stderr and "0 components" in proc.stderr, proc.stderr
    assert not out.exists()

    proc = _run("conan_graph_to_cdx.py", "--in", str(src), "--out", str(out), "--allow-empty")
    assert proc.returncode == 0, proc.stderr
    assert "WARNING" in proc.stderr and "0 components" in proc.stderr, proc.stderr
    assert _components(out) == []


def test_conan_graph_with_a_package_still_converts(tmp_path: Path) -> None:
    src = tmp_path / "graph.json"
    src.write_text(json.dumps(_CONAN_ONE_DEP), encoding="utf-8")
    out = tmp_path / "out.cdx.json"
    proc = _run("conan_graph_to_cdx.py", "--in", str(src), "--out", str(out))
    assert proc.returncode == 0, proc.stderr
    assert "(components=1)" in proc.stdout
    assert [c["name"] for c in _components(out)] == ["zlib"]


def test_conan1_text_without_package_blocks_is_fatal(tmp_path: Path) -> None:
    src = tmp_path / "info.txt"
    src.write_text("Settings:\nOptions:\n", encoding="utf-8")
    proc = _run("conan_graph_to_cdx.py", "--in", str(src), "--out", str(tmp_path / "o.json"), "--allow-empty")
    assert proc.returncode == 2 and FATAL in proc.stderr and "Traceback" not in proc.stderr, proc.stderr


# --------------------------------------------------------------------------------------------------------------
# CR-E01 rpm_list_to_cdx.py
# --------------------------------------------------------------------------------------------------------------


def test_rpm_header_only_needs_allow_empty(tmp_path: Path) -> None:
    src = tmp_path / "rpms.csv"
    src.write_text("name,version,release,arch\n", encoding="utf-8")
    out = tmp_path / "out.cdx.json"
    proc = _run("rpm_list_to_cdx.py", "--in", str(src), "--out", str(out))
    assert proc.returncode == 2 and FATAL in proc.stderr and "0 components" in proc.stderr, proc.stderr
    assert not out.exists()

    proc = _run("rpm_list_to_cdx.py", "--in", str(src), "--out", str(out), "--allow-empty")
    assert proc.returncode == 0 and "WARNING" in proc.stderr, proc.stderr
    assert _components(out) == []


def test_rpm_unrecognised_csv_is_fatal_without_traceback(tmp_path: Path) -> None:
    src = tmp_path / "rpms.csv"
    src.write_text("package;ver\nopenssl;3.0\n", encoding="utf-8")
    proc = _run("rpm_list_to_cdx.py", "--in", str(src), "--out", str(tmp_path / "o.json"), "--allow-empty")
    assert proc.returncode == 2 and FATAL in proc.stderr and "Traceback" not in proc.stderr, proc.stderr


def test_rpm_list_with_rows_still_converts(tmp_path: Path) -> None:
    src = tmp_path / "rpms.csv"
    src.write_text("name,version,release,arch\nopenssl-libs,3.0.7,27.el9,x86_64\n", encoding="utf-8")
    out = tmp_path / "out.cdx.json"
    proc = _run("rpm_list_to_cdx.py", "--in", str(src), "--out", str(out))
    assert proc.returncode == 0 and "(components=1)" in proc.stdout, proc.stderr


# --------------------------------------------------------------------------------------------------------------
# CR-E01 build_bom_api_to_cdx.py
# --------------------------------------------------------------------------------------------------------------

_BOM_API_TWO_PROJECTS = [
    {"project": "Alpha", "build_number": "100", "name": "Alpha", "version": "1.0.0",
     "dependencies": [{"name": "mid-lib", "version": "2.0.0"}]},
    {"project": "Beta", "build_number": "200", "name": "Beta", "version": "9.0.0",
     "dependencies": [{"name": "beta-only-lib", "version": "9.9.9"}]},
]


@pytest.mark.parametrize(
    "payload",
    [
        {"result": {"name": "App", "version": "1", "dependencies": [{"name": "x", "version": "1"}]}},
        {"result": [{"name": "App", "version": "1"}]},
        {"items": [{"foo": 1}]},
        {"status": "ok"},
    ],
)
def test_bom_api_unrecognised_shape_is_fatal(tmp_path: Path, payload: object) -> None:
    src = tmp_path / "bom.json"
    src.write_text(json.dumps(payload), encoding="utf-8")
    out = tmp_path / "out.cdx.json"
    # --allow-empty must not help: an unrecognised shape is an error, not an empty export
    proc = _run("build_bom_api_to_cdx.py", "--in", str(src), "--out", str(out), "--allow-empty")
    assert proc.returncode == 2, (proc.returncode, proc.stdout, proc.stderr)
    assert FATAL in proc.stderr and "unrecognised" in proc.stderr and "Traceback" not in proc.stderr, proc.stderr
    assert not out.exists()


def test_bom_api_project_typo_is_fatal_and_names_known_projects(tmp_path: Path) -> None:
    src = tmp_path / "bom.json"
    src.write_text(json.dumps(_BOM_API_TWO_PROJECTS), encoding="utf-8")
    out = tmp_path / "out.cdx.json"
    proc = _run("build_bom_api_to_cdx.py", "--in", str(src), "--out", str(out), "--project", "Alpah", "--allow-empty")
    assert proc.returncode == 2 and FATAL in proc.stderr, proc.stderr
    assert "Alpah" in proc.stderr and "Alpha" in proc.stderr and "Beta" in proc.stderr, proc.stderr
    assert not out.exists()

    proc = _run("build_bom_api_to_cdx.py", "--in", str(src), "--out", str(out), "--project", "Alpha")
    assert proc.returncode == 0 and "(components=1)" in proc.stdout, (proc.stdout, proc.stderr)


def test_bom_api_recognised_empty_export_needs_allow_empty(tmp_path: Path) -> None:
    src = tmp_path / "bom.json"
    src.write_text('{"items": []}', encoding="utf-8")
    out = tmp_path / "out.cdx.json"
    proc = _run("build_bom_api_to_cdx.py", "--in", str(src), "--out", str(out))
    assert proc.returncode == 2 and FATAL in proc.stderr and "0 components" in proc.stderr, proc.stderr
    assert not out.exists()
    proc = _run("build_bom_api_to_cdx.py", "--in", str(src), "--out", str(out), "--allow-empty")
    assert proc.returncode == 0 and "WARNING" in proc.stderr, proc.stderr
    assert _components(out) == []


# --------------------------------------------------------------------------------------------------------------
# CR-E01 generate_subsystem_sboms.py (dispatcher)
# --------------------------------------------------------------------------------------------------------------

_SYFT_ONLY = {
    "conan_graph_to_cdx.py": {"available": False, "path": None, "conan_exe": None, "conan_major": 0},
    "cdxgen": {"available": False, "path": None},
    "dotnet-cyclonedx": {"available": False, "path": None, "dotnet_exe": None},
    "cyclonedx-npm": {"available": False, "path": None, "via_npx": False},
    "cyclonedx-py": {"available": False, "path": None, "version": ""},
    "cyclonedx-gomod": {"available": False, "path": None},
    "cargo-cyclonedx": {"available": False, "path": None, "cargo_exe": None},
    "syft": {"available": True, "path": "syft"},
}


def _dispatch_repo(tmp_path: Path) -> tuple[Path, Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("requests==2.32.0\n", encoding="utf-8")
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / ".syft.yaml").write_text("exclude: []\n", encoding="utf-8")
    return repo, cfg, tmp_path / "parts"


def _fake_syft_writing(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    monkeypatch.setattr(gss, "_probe_generator_availability", lambda conan_graph=None: _SYFT_ONLY)

    def fake(cmd: list[str], cwd: Path) -> dict:
        out = Path(cmd[cmd.index("-o") + 1].split("=", 1)[1])
        out.write_text(text, encoding="utf-8")
        return {"returncode": 0, "stdout_tail": "", "stderr_tail": ""}

    monkeypatch.setattr(gss, "_execute_command", fake)


def _main_args(repo: Path, cfg: Path, parts: Path, *extra: str) -> list[str]:
    return ["--repo-root", str(repo), "--config-dir", str(cfg), "--out-dir", str(parts), "--allow-syft-fallback", *extra]


def test_dispatcher_empty_part_is_not_completed_and_fails_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo, cfg, parts = _dispatch_repo(tmp_path)
    _fake_syft_writing(monkeypatch, '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}')
    rc = gss.main(_main_args(repo, cfg, parts))
    err = capsys.readouterr().err
    summary = json.loads((parts / "dispatch_summary.json").read_text(encoding="utf-8"))
    fb = next(j for j in summary["jobs"] if j["ecosystem"] == "fallback_dir_scan")
    assert fb["status"] == "empty", fb
    assert fb["component_count"] == 0
    assert rc == 2 and FATAL in err, (rc, err)

    rc = gss.main(_main_args(repo, cfg, parts, "--allow-empty"))
    captured = capsys.readouterr()
    summary = json.loads((parts / "dispatch_summary.json").read_text(encoding="utf-8"))
    fb = next(j for j in summary["jobs"] if j["ecosystem"] == "fallback_dir_scan")
    assert fb["status"] == "empty", "0 components is never 'completed', also not with --allow-empty"
    assert rc == 0 and "WARNING" in captured.err, (rc, captured.err)


def test_dispatcher_completed_names_component_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo, cfg, parts = _dispatch_repo(tmp_path)
    comps = [{"type": "library", "bom-ref": f"pkg:pypi/p{i}@1", "name": f"p{i}", "version": "1"} for i in range(3)]
    _fake_syft_writing(monkeypatch, json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": comps}))
    rc = gss.main(_main_args(repo, cfg, parts))
    out = capsys.readouterr().out
    summary = json.loads((parts / "dispatch_summary.json").read_text(encoding="utf-8"))
    fb = next(j for j in summary["jobs"] if j["ecosystem"] == "fallback_dir_scan")
    assert fb["status"] == "completed" and fb["component_count"] == 3, fb
    assert rc == 0
    assert "(3 components)" in out, out


@pytest.mark.parametrize("text", ['{"foo": 1}', '["CycloneDX"]', '{"bomFormat":"SPDX","components":[{"name":"x"}]}',
                                  '{"bomFormat":"CycloneDX","components":{"name":"x"}}'])
def test_dispatcher_unreadable_part_is_failed_and_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    repo, cfg, parts = _dispatch_repo(tmp_path)
    _fake_syft_writing(monkeypatch, text)
    summary = gss.dispatch_subsystems(repo, cfg, parts, allow_syft_fallback=True)
    fb = next(j for j in summary["jobs"] if j["ecosystem"] == "fallback_dir_scan")
    assert fb["status"] == "failed", fb
    assert not (parts / "syft-fallback.cdx.json").exists()


# Gegenpruefung 2026-11-29 B3: a crate/project without third-party dependencies is a part root only
_HELPER_ROOT = {"type": "library", "bom-ref": "pkg:cargo/helper@1.0.0", "name": "helper", "version": "1.0.0",
                "purl": "pkg:cargo/helper@1.0.0"}


def _root_only_part(root: dict | None) -> dict:
    part: dict = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}
    if root is not None:
        part["metadata"] = {"component": root}
    return part


def _merged_component_names(part: dict, product_name: str = "RealApp") -> list[str]:
    merged = merge_sboms.merge_cyclonedx_boms([part], product_name=product_name, product_version="1.0")
    return [c.get("name") or c.get("purl") for c in merged["components"]]


def test_dispatcher_part_with_only_a_kept_root_is_completed_and_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo, cfg, parts = _dispatch_repo(tmp_path)
    part = _root_only_part(_HELPER_ROOT)
    _fake_syft_writing(monkeypatch, json.dumps(part))
    rc = gss.main(_main_args(repo, cfg, parts, "--product-name", "RealApp"))  # no --allow-empty
    captured = capsys.readouterr()
    summary = json.loads((parts / "dispatch_summary.json").read_text(encoding="utf-8"))
    fb = next(j for j in summary["jobs"] if j["ecosystem"] == "fallback_dir_scan")
    assert rc == 0 and FATAL not in captured.err, (rc, captured.err)
    assert fb["status"] == "completed" and fb["component_count"] == 0, fb
    assert fb["part_root"] == {"name": "helper", "version": "1.0.0", "purl": "pkg:cargo/helper@1.0.0"}, fb
    assert "(0 components, part root only: helper 1.0.0)" in captured.out, captured.out
    # 2 jobs: the python ecosystem (covered by the fallback) and the fallback directory scan itself
    assert "DISPATCH_RESULT: 1 of 2 job(s) completed (1 with the part root only); empty=0" in captured.out, captured.out
    # the merge keeps exactly this root as a component: dispatcher and merge count alike
    assert _merged_component_names(part) == ["helper"]


@pytest.mark.parametrize(("root", "reason"), [
    pytest.param(None, "no root", id="no-root"),
    pytest.param({"type": "file", "bom-ref": "dir-root", "name": "/work/repo"}, "placeholder", id="syft-directory-root"),
    pytest.param({"type": "application", "name": "conan-root", "version": "0.0.0"}, "placeholder", id="placeholder-version"),
    pytest.param({"type": "application", "name": "RealApp", "version": "1.0"}, "product_shaped", id="product-shaped"),
    pytest.param({"type": "application", "bom-ref": "anon"}, "unnamed", id="unnamed"),
])
def test_dispatcher_part_root_the_merge_folds_away_is_still_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], root: dict | None, reason: str
) -> None:
    repo, cfg, parts = _dispatch_repo(tmp_path)
    part = _root_only_part(root)
    _fake_syft_writing(monkeypatch, json.dumps(part))
    rc = gss.main(_main_args(repo, cfg, parts, "--product-name", "RealApp"))
    err = capsys.readouterr().err
    summary = json.loads((parts / "dispatch_summary.json").read_text(encoding="utf-8"))
    fb = next(j for j in summary["jobs"] if j["ecosystem"] == "fallback_dir_scan")
    assert fb["status"] == "empty" and fb["component_count"] == 0 and fb["part_root"] is None, fb
    assert rc == 2 and FATAL in err, (rc, err)
    assert _merged_component_names(part) == []
    if root is not None:
        assert merge_sboms._part_root_collapse_reason(root, "RealApp") == reason


@pytest.mark.parametrize("explicit", [None, "OtherProduct"])
def test_dispatcher_product_name_default_and_explicit_follow_the_merge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, explicit: str | None
) -> None:
    """The dispatcher passes the merge's own product name (explicit, else product.name of the manifest) into the
    merge's decision; whatever that decision is for a root, the dispatcher's status follows it."""
    repo, cfg, parts = _dispatch_repo(tmp_path)
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"product": {"name": "RealApp"}}), encoding="utf-8")
    product = explicit or "RealApp"
    for root in ({"type": "application", "name": "RealApp", "version": "1.0"},
                 {"type": "application", "name": "RealApp", "version": "1.0", "purl": "pkg:generic/RealApp@1.0"}):
        part = _root_only_part(root)
        _fake_syft_writing(monkeypatch, json.dumps(part))
        summary = gss.dispatch_subsystems(repo, cfg, parts, manifest_path=manifest, allow_syft_fallback=True,
                                          product_name=explicit)
        fb = next(j for j in summary["jobs"] if j["ecosystem"] == "fallback_dir_scan")
        kept = merge_sboms._part_root_collapse_reason(root, product) is None
        assert fb["status"] == ("completed" if kept else "empty"), (root, fb)
        assert (fb["part_root"] is not None) == kept == (len(_merged_component_names(part, product)) == 1), (root, fb)


def test_dispatcher_and_merge_share_one_part_root_decision(tmp_path: Path) -> None:
    """The decision is imported, not copied, and both sides agree root by root."""
    assert gss._part_root_collapse_reason is merge_sboms._part_root_collapse_reason
    roots = [
        _HELPER_ROOT,
        {"name": "lib", "version": "2.0"},
        {"name": "lib", "version": "0.0.0", "cpe": "cpe:2.3:a:x:lib:*:*:*:*:*:*:*:*"},
        {"name": "RealApp", "version": "1.0"},
        {"name": "RealApp", "version": "1.0", "purl": "pkg:generic/RealApp@1.0"},
        {"name": "realapp", "hashes": [{"alg": "SHA-256", "content": "ab" * 32}]},
        {"name": "x", "version": "unknown"},
        {"purl": "pkg:npm/only-purl@1"},
        {"bom-ref": "nothing"},
    ]
    for idx, root in enumerate(roots):
        path = tmp_path / f"p{idx}.cdx.json"
        path.write_text(json.dumps(_root_only_part(root)), encoding="utf-8")
        count, error, kept = gss._inspect_part(path, "RealApp")
        assert (count, error) == (0, ""), root
        assert (kept is not None) == (len(_merged_component_names(_root_only_part(root))) == 1), root


# --------------------------------------------------------------------------------------------------------------
# CR-E07 build_bom_api_to_cdx.py --params-json
# --------------------------------------------------------------------------------------------------------------

# Obviously fake values, never real credentials.
_PARAMS = {
    "NEXUS_PASS": "fake-nexus-value-1",
    "DB_PASS": "fake-db-value-2",
    "SONAR_LOGIN": "fake-sonar-value-3",
    "DEPLOY_PW": "fake-pw-value-4",
    "BRANCH": "main",
    "CORE_TO_CONSUME": "26.8.0.410.2",
    "REPO_URL": "https://ci:fake-userinfo-5@repo.example.invalid/pkg",
}
_SECRET_VALUES = ("fake-nexus-value-1", "fake-db-value-2", "fake-sonar-value-3", "fake-pw-value-4", "fake-userinfo-5")


def _param_props(bom_path: Path) -> dict[str, str]:
    props = json.loads(bom_path.read_text(encoding="utf-8"))["metadata"]["properties"]
    return {p["name"]: p.get("value") for p in props if p["name"].startswith("ci:param:")}


def _bom_api_with_params(tmp_path: Path, *extra: str) -> tuple[subprocess.CompletedProcess, Path]:
    src = tmp_path / "bom.json"
    src.write_text(json.dumps(_BOM_API_TWO_PROJECTS[0]), encoding="utf-8")
    params = tmp_path / "params.json"
    params.write_text(json.dumps(_PARAMS), encoding="utf-8")
    out = tmp_path / "out.cdx.json"
    proc = _run("build_bom_api_to_cdx.py", "--in", str(src), "--out", str(out), "--params-json", str(params), *extra)
    return proc, out


def test_build_params_values_are_not_recorded_by_default(tmp_path: Path) -> None:
    proc, out = _bom_api_with_params(tmp_path)
    assert proc.returncode == 0, proc.stderr
    text = out.read_text(encoding="utf-8")
    for secret in _SECRET_VALUES:
        assert secret not in text, secret
    props = _param_props(out)
    assert set(props) == {f"ci:param:{k}" for k in _PARAMS}, "names stay as evidence"
    assert "main" not in props.values() and "26.8.0.410.2" not in props.values(), props


def test_build_params_allowlist_records_values_but_never_secret_names(tmp_path: Path) -> None:
    proc, out = _bom_api_with_params(
        tmp_path, "--param-allow", "BRANCH", "core_to_consume", "NEXUS_PASS", "SONAR_LOGIN", "DB_PASS", "REPO_URL"
    )
    assert proc.returncode == 0, proc.stderr
    text = out.read_text(encoding="utf-8")
    for secret in _SECRET_VALUES:
        assert secret not in text, secret
    props = _param_props(out)
    assert props["ci:param:BRANCH"] == "main"
    assert props["ci:param:CORE_TO_CONSUME"] == "26.8.0.410.2"
    assert props["ci:param:REPO_URL"] == "https://[REDACTED]@repo.example.invalid/pkg"
    for secret_name in ("NEXUS_PASS", "SONAR_LOGIN", "DB_PASS"):
        assert props[f"ci:param:{secret_name}"] == "[REDACTED]", "allowlisting a secret-like name never records it"


@pytest.mark.parametrize("name", ["NEXUS_PASS", "DB_PASS", "SONAR_LOGIN", "DEPLOY_PW", "nexusPass", "API_TOKEN",
                                  "DB_PASSWORD", "GPG_PASSPHRASE", "AWS_SECRET_ACCESS_KEY", "SIGNING_KEY",
                                  "NEXUSPASS", "AWSCREDS"])
def test_secret_like_parameter_names_are_detected(name: str) -> None:
    import build_bom_api_to_cdx as bom_api

    assert bom_api._is_sensitive_param_key(name, "fake-value-123") is True, name


_CONAN_TXT_ROOT_ONLY = {"graph": {"nodes": {"0": {"ref": "conanfile.txt", "recipe": "Cli", "dependencies": {}}}}}


@pytest.mark.parametrize(("graph", "count"), [
    # consumer conanfile.py (app/1.0) without packages: whether its root counts is the merge's decision (B3)
    (_CONAN_ROOT_ONLY, 0),
    # a conanfile.txt consumer has no name/version of its own
    (_CONAN_TXT_ROOT_ONLY, 0),
    (_CONAN_ONE_DEP, 1),
    ({}, None),
])
def test_dispatcher_runs_real_conan_helper_and_classifies_its_part(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, graph: dict, count: int | None
) -> None:
    """Naht dispatcher -> conan_graph_to_cdx.py: an unrecognised graph fails; a readable part is "completed" with its
    component count when it has components or a part root merge_sboms.py keeps (then "part_root" names it), and
    "empty" otherwise (not "failed" and not "completed"). Dispatcher and merge decide alike (Gegenpruefung B3)."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "conanfile.txt").write_text("[requires]\n", encoding="utf-8")
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    graph_file = tmp_path / "graph.json"
    graph_file.write_text(json.dumps(graph), encoding="utf-8")
    avail = {k: dict(v) for k, v in _SYFT_ONLY.items()}
    avail["conan_graph_to_cdx.py"] = {"available": True, "path": str(SCRIPTS_DIR / "conan_graph_to_cdx.py"),
                                      "conan_exe": None, "conan_major": 0}
    monkeypatch.setattr(gss, "_probe_generator_availability", lambda conan_graph=None: avail)
    real_execute = gss._execute_command

    def execute(cmd: list[str], cwd: Path) -> dict:
        if str(cmd[1]).endswith("conan_graph_to_cdx.py"):
            return real_execute(cmd, cwd)
        out = Path(cmd[cmd.index("-o") + 1].split("=", 1)[1])
        out.write_text('{"bomFormat":"CycloneDX","components":[{"name":"x"}]}', encoding="utf-8")
        return {"returncode": 0, "stdout_tail": "", "stderr_tail": ""}

    monkeypatch.setattr(gss, "_execute_command", execute)
    summary = gss.dispatch_subsystems(repo, cfg, tmp_path / "parts", conan_graph=graph_file, product_name="RealApp")
    job = next(j for j in summary["jobs"] if j["ecosystem"] == "cpp_conan")
    if count is None:
        assert job["status"] == "failed", job
        return
    part = json.loads(Path(job["output_file"]).read_text(encoding="utf-8"))
    root = part["metadata"]["component"]
    kept = merge_sboms._part_root_collapse_reason(root, "RealApp") is None
    assert job["component_count"] == count, job
    assert job["status"] == ("completed" if count or kept else "empty"), (job, root)
    assert (job["part_root"] or {}).get("name") == (root["name"] if kept else None), (job, root)
    assert kept == (_merged_component_names({**part, "components": []}) != []), root


def test_param_secret_name_hint_matches_the_audit_rule() -> None:
    """The copied FIND-006 name hint must stay identical to audit_build_findings (one rule, two places)."""
    import audit_build_findings
    import build_bom_api_to_cdx as bom_api

    assert bom_api._SECRET_NAME_HINT_RE.pattern == audit_build_findings._SECRET_NAME_HINT_RE.pattern
    assert bom_api._SECRET_NAME_HINT_RE.flags == audit_build_findings._SECRET_NAME_HINT_RE.flags


# --------------------------------------------------------------------------------------------------------------
# Gegenpruefung 2026-11-29: B4 (--param-allow and nested parameters, secrets inside allowed values),
# B6 (records under an unknown key are not an "empty export"), B7 (one source for the name keys)
# --------------------------------------------------------------------------------------------------------------

# Obviously fake values, never real credentials.
_JENKINS_FORM = {"parameters": [{"name": "BRANCH", "value": "main"}, {"name": "DB_PASS", "value": "fake-db-value-2"}]}


def _params_run(tmp_path: Path, params: object, *allow: str) -> tuple[subprocess.CompletedProcess, dict[str, str], str]:
    src = tmp_path / "bom.json"
    src.write_text(json.dumps(_BOM_API_TWO_PROJECTS[0]), encoding="utf-8")
    params_file = tmp_path / "params.json"
    params_file.write_text(json.dumps(params), encoding="utf-8")
    out = tmp_path / "out.cdx.json"
    extra = ["--param-allow", *allow] if allow else []
    proc = _run("build_bom_api_to_cdx.py", "--in", str(src), "--out", str(out), "--params-json", str(params_file), *extra)
    assert proc.returncode == 0, proc.stderr
    return proc, _param_props(out), out.read_text(encoding="utf-8")


def test_params_jenkins_name_value_list_is_resolved_into_single_parameters(tmp_path: Path) -> None:
    _, props, _ = _params_run(tmp_path, _JENKINS_FORM, "BRANCH")
    assert props == {"ci:param:BRANCH": "main", "ci:param:DB_PASS": "[NOT RECORDED]"}, props
    # allowing the collection key never records the raw nested values
    _, props, text = _params_run(tmp_path, _JENKINS_FORM, "parameters")
    assert "fake-db-value-2" not in text and "main" not in props.values(), props
    assert props == {"ci:param:BRANCH": "[NOT RECORDED]", "ci:param:DB_PASS": "[NOT RECORDED]"}, props
    # an allowed secret-like name stays redacted on every level
    _, props, text = _params_run(tmp_path, _JENKINS_FORM, "BRANCH", "DB_PASS")
    assert props == {"ci:param:BRANCH": "main", "ci:param:DB_PASS": "[REDACTED]"} and "fake-db-value-2" not in text


def test_params_nested_objects_and_lists_are_single_parameters_on_every_level(tmp_path: Path) -> None:
    params = {
        "deploy": {"password": "fake-pw-value-4", "host": "h.example.invalid", "credentials": {"user": "ci-user"}},
        "actions": [{"_class": "hudson.model.ParametersAction",
                     "parameters": [{"name": "CORE", "value": "26.8.0"}, {"name": "NEXUS_PASS", "value": "fake-nexus-value-1"},
                                    {"name": "KEY", "value": "fake-key-value-7"}]}],
        "signing": {"key": "fake-key-value-8"},
        "MIRRORS": ["https://u:fake-userinfo-5@m.example.invalid", "https://m2.example.invalid/x?token=fake-token-6"],
        "matrix": [["a", "b"]],
    }
    _, props, text = _params_run(tmp_path, params, "deploy", "deploy.password", "deploy.host", "deploy.credentials.user",
                                 "actions", "CORE", "NEXUS_PASS", "KEY", "signing.key", "MIRRORS", "matrix")
    for secret in ("fake-pw-value-4", "fake-nexus-value-1", "fake-userinfo-5", "fake-token-6", "ci-user",
                   "fake-key-value-7", "fake-key-value-8"):
        assert secret not in text, secret
    # a bare "key" is a secret name only as a name of its own: the full path alone (two or more tokens) would not
    # catch it, the per-name rule does
    assert props["ci:param:actions[0].parameters.KEY"] == "[REDACTED]"
    assert props["ci:param:signing.key"] == "[REDACTED]"
    assert props["ci:param:deploy.password"] == "[REDACTED]"
    assert props["ci:param:deploy.host"] == "h.example.invalid"
    # a credential-like name anywhere on the path redacts the leaf
    assert props["ci:param:deploy.credentials.user"] == "[REDACTED]"
    assert props["ci:param:actions[0].parameters.CORE"] == "26.8.0"
    assert props["ci:param:actions[0].parameters.NEXUS_PASS"] == "[REDACTED]"
    # 'actions' is allowed, but a collection key allows nothing below it
    assert props["ci:param:actions[0]._class"] == "[NOT RECORDED]"
    assert props["ci:param:MIRRORS"] == "https://[REDACTED]@m.example.invalid,https://m2.example.invalid/x?token=[REDACTED]"
    assert props["ci:param:matrix[0]"] == "[NOT RECORDED]", "a nested list is its own parameter, allowed by its own name"
    assert "ci:param:deploy" not in props and "ci:param:actions" not in props and "ci:param:matrix" not in props
    for value in props.values():
        assert "{" not in value and "'name'" not in value, f"raw nested value recorded: {value}"


@pytest.mark.parametrize(("value", "secret", "kept"), [
    ("https://git.example.invalid/r.git?access_token=fake-token-a1", "fake-token-a1", "/r.git?access_token=[REDACTED]"),
    ("https://gl.example.invalid/api/v4/x?private_token=fake-token-a2&ref=main", "fake-token-a2",
     "?private_token=[REDACTED]&ref=main"),
    ("https://acct.blob.core.windows.invalid/c/f?sv=2022-11-02&sig=FakeSig%2Babc123&se=2030-01-01", "FakeSig%2Babc123",
     "?sv=2022-11-02&sig=[REDACTED]&se=2030-01-01"),
    ("https://s3.example.invalid/o?X-Amz-Credential=FAKEID&X-Amz-Signature=fake-sig-a9", "fake-sig-a9",
     "X-Amz-Signature=[REDACTED]"),
    ("-Xmx1g -Dpassword=fake-pw-a3 -Dfoo=bar", "fake-pw-a3", "-Xmx1g -Dpassword=[REDACTED] -Dfoo=bar"),
    ("-Ddb.password=fake-pw-a4", "fake-pw-a4", "-Ddb.password=[REDACTED]"),
    ("--user ci --password fake-pw-a5 --verbose", "fake-pw-a5", "--user ci --password [REDACTED] --verbose"),
    ("--token=fake-token-a10 --dry-run", "fake-token-a10", "--token=[REDACTED] --dry-run"),
    ("//registry.example.invalid/:_authToken=fake-npm-a6", "fake-npm-a6", "//registry.example.invalid/:_authToken=[REDACTED]"),
    ('{"auths":{"r.example.invalid":{"auth":"ZmFrZTpmYWtlLWE3"}}}', "ZmFrZTpmYWtlLWE3", '{"auth":"[REDACTED]"}'),
    ("password=fake-pw-a8", "fake-pw-a8", "password=[REDACTED]"),
    ("token: fake-token-a11", "fake-token-a11", "token: [REDACTED]"),
])
def test_allowed_parameter_values_with_embedded_secrets_are_redacted(value: str, secret: str, kept: str) -> None:
    import build_bom_api_to_cdx as bom_api

    out = bom_api._sanitize_param_value("SOME_SETTING", value)
    assert secret not in out, out
    assert kept in out, out


@pytest.mark.parametrize("value", ["main", "26.8.0.410.2", "https://repo.example.invalid/pkg?ref=main&depth=1",
                                   "--verbose --threads 4", "author=Jane Doe", "design:modern", "-Dfile.encoding=UTF-8",
                                   '{"auths":{}}'])
def test_harmless_parameter_values_are_kept_verbatim(value: str) -> None:
    import build_bom_api_to_cdx as bom_api

    assert bom_api._sanitize_param_value("SOME_SETTING", value) == value


def test_allowed_parameters_with_embedded_secrets_are_redacted_in_the_sbom(tmp_path: Path) -> None:
    """Naht --params-json/--param-allow -> SBOM file: the value rule applies to every allowed parameter."""
    params = {"REPO_URL": "https://git.example.invalid/r.git?access_token=fake-token-b1",
              "BLOB_URL": "https://a.blob.core.windows.invalid/c/f?sv=2022&sig=FakeSigB2",
              "MAVEN_OPTS": "-Xmx1g -Dpassword=fake-pw-b3", "DEPLOY_ARGS": "--user ci --password fake-pw-b4",
              "NPMRC": "//registry.example.invalid/:_authToken=fake-npm-b5",
              "DOCKER_CFG": '{"auths":{"r.example.invalid":{"auth":"ZmFrZWI2"}}}'}
    _, props, text = _params_run(tmp_path, params, *params)
    for secret in ("fake-token-b1", "FakeSigB2", "fake-pw-b3", "fake-pw-b4", "fake-npm-b5", "ZmFrZWI2"):
        assert secret not in text, secret
    assert props["ci:param:MAVEN_OPTS"] == "-Xmx1g -Dpassword=[REDACTED]"


def test_bom_api_records_under_an_unknown_key_are_not_an_empty_export(tmp_path: Path) -> None:
    """B6: {"results": [], "result": [...]} carries data under an unknown key: unrecognised (exit 2), not empty."""
    src = tmp_path / "bom.json"
    out = tmp_path / "out.cdx.json"
    src.write_text(json.dumps({"results": [], "result": [{"name": "hidden", "version": "1"}]}), encoding="utf-8")
    proc = _run("build_bom_api_to_cdx.py", "--in", str(src), "--out", str(out), "--allow-empty")
    assert proc.returncode == 2 and FATAL in proc.stderr and "unrecognised" in proc.stderr, proc.stderr
    assert not out.exists()
    # a really empty export with harmless paging metadata stays a recognised empty export
    for payload in ({"results": [], "total": 0, "page": 1}, {"items": [], "meta": {"page": 1, "size": 50}},
                    {"items": [], "links": []}):
        src.write_text(json.dumps(payload), encoding="utf-8")
        proc = _run("build_bom_api_to_cdx.py", "--in", str(src), "--out", str(out), "--allow-empty")
        assert proc.returncode == 0 and "WARNING" in proc.stderr, (payload, proc.stderr)
        assert _components(out) == []
        out.unlink()


def test_bom_api_name_keys_have_one_source() -> None:
    """B7: the name-key tuple stood four times in the converter; one definition, used everywhere."""
    import build_bom_api_to_cdx as bom_api

    text = (SCRIPTS_DIR / "build_bom_api_to_cdx.py").read_text(encoding="utf-8")
    literal = '"name", "component_name", "ComponentLongName", "ComponentName", "title"'
    assert text.count(literal) == 1, text.count(literal)
    assert bom_api._NAME_KEYS == ("name", "component_name", "ComponentLongName", "ComponentName", "title")
    assert text.count("*_NAME_KEYS") >= 5
