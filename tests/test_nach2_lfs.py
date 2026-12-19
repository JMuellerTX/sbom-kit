"""Nachbesserung nach der Gegenpruefung 2 (30.11.2026), Bereich lfs.

G2-hygiene-08  Submodule/Worktrees/eingebettete Klone/Sparse: Binaerdateien in Submodulen galten als "not tracked"
               und fehlten in der SBOM; nicht ausgecheckte Submodule werden als nicht geprueft ausgewiesen.
               Grundsatz: nicht versionierte, nicht ignorierte Binaerdateien werden erfasst (git:tracked=false);
               nur von git ignorierte (Build-Ausgabe) werden gezaehlt, genannt und uebersprungen
               (--include-ignored-binaries erfasst auch sie).
G2-hygiene-09  GIT_DIR & Co. aus der Umgebung lenken git nicht mehr um; core.fsmonitor aus dem gepruefen Repo
               wird nicht ausgefuehrt.
G2-hygiene-13  Erzeuger: falsch typisierte Felder = rc 2; eine purl-Kodierung fuer alle; Versionsbereich ist keine
               Version; license.id nur fuer SPDX-Bezeichner, die CycloneDX 1.6 kennt.
G2-hygiene-14  Dispatcher: 0 von N erledigt = rc 2 auch mit --allow-partial; Kind-rc 2 eines Kit-Erzeugers bleibt 2.
L03 / L07      ueberlebende Mutationen; in Anfuehrungszeichen gesetzte .gitattributes-Muster.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import build_bom_api_to_cdx  # noqa: E402
import conan_graph_to_cdx  # noqa: E402
import generate_subsystem_sboms as gss  # noqa: E402
import rpm_list_to_cdx  # noqa: E402
import sbom_generator_common as sgc  # noqa: E402
import scan_lfs_and_staging as sls  # noqa: E402
import unreal_project_to_cdx  # noqa: E402

FATAL = "FATAL_NOTHING_VERIFIED"
CDX_CLI = os.environ.get("SBOMKIT_TEST_CYCLONEDX_CLI", "")
needs_cli = pytest.mark.skipif(not (CDX_CLI and Path(CDX_CLI).is_file()),
                               reason="SBOMKIT_TEST_CYCLONEDX_CLI (cyclonedx-cli 0.27.2) not set")
PE = b"MZ" + b"\x00" * 100
AE = chr(0xE4)  # a-Umlaut, ASCII-sicher im Quelltext


def _clean_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    # protocol.file.allow=always nur fuer den Testaufbau (lokale Submodule), per -c, nie global
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                           "-c", "protocol.file.allow=always", "-c", "init.defaultBranch=main", *args],
                          check=check, capture_output=True, env=_clean_env())


def _git_ok() -> bool:
    if not shutil.which("git"):
        return False
    return subprocess.run(["git", "lfs", "version"], capture_output=True).returncode == 0


needs_git = pytest.mark.skipif(not _git_ok(), reason="git with git-lfs not available")


def _run(script: str, *args: str, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / script), *args],
                          capture_output=True, text=True, timeout=300, env=env)


def _prop(item: dict, name: str):
    for p in item.get("properties", []):
        if p.get("name") == name:
            return p.get("value")
    return None


def _by_path(bom: dict) -> dict[str, dict]:
    return {_prop(c, "bsi:component:filename") or c["name"]: c for c in bom["components"]}


def _validate(path: Path) -> subprocess.CompletedProcess:
    return subprocess.run([CDX_CLI, "validate", "--input-file", str(path), "--input-format", "json",
                           "--input-version", "v1_6", "--fail-on-errors"], capture_output=True, text=True, timeout=300)


def _bom_with_licenses(entries: list[dict]) -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "components": [{"type": "library", "name": f"c{i}", "version": "1", "licenses": [e]}
                           for i, e in enumerate(entries)]}


# ============================================================================================ G2-hygiene-08


def _commit_all(repo: Path, msg: str = "c") -> None:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", msg)


@pytest.fixture(scope="module")
def superproject(tmp_path_factory) -> dict[str, Path]:
    """Superprojekt mit ausgechecktem Submodul (DLL + LFS-Datei) und einem nicht ausgecheckten Submodul."""
    if not _git_ok():
        pytest.skip("git with git-lfs not available")
    base = tmp_path_factory.mktemp("g208")
    sdk = base / "sdk_src"
    sdk.mkdir()
    _git(sdk, "init", "-q")
    _git(sdk, "lfs", "install", "--local")
    _git(sdk, "lfs", "track", "*.bin")
    (sdk / "vendor.dll").write_bytes(PE)
    (sdk / "model.bin").write_bytes(b"lfs content in the submodule\n")
    _commit_all(sdk)
    other = base / "other_src"
    other.mkdir()
    _git(other, "init", "-q")
    (other / "other.dll").write_bytes(PE)
    _commit_all(other)
    sup = base / "super"
    sup.mkdir()
    _git(sup, "init", "-q")
    (sup / "top.dll").write_bytes(PE)
    _commit_all(sup)
    _git(sup, "submodule", "add", "-q", str(sdk), "third_party/sdk")
    _git(sup, "submodule", "add", "-q", str(other), "third_party/other")
    _git(sup, "commit", "-qm", "subs")
    _git(sup, "submodule", "deinit", "-q", "-f", "third_party/other")
    return {"super": sup, "base": base}


def test_g208_submodule_binaries_are_tracked_and_recorded(superproject, tmp_path: Path) -> None:
    sup = superproject["super"]
    out = tmp_path / "o.json"
    p = _run("scan_lfs_and_staging.py", "--repo-root", str(sup), "--out", str(out))
    assert p.returncode == 0, p.stdout + p.stderr
    found = _by_path(json.loads(out.read_text(encoding="utf-8")))
    dll = found.get("third_party/sdk/vendor.dll")
    assert dll is not None, (sorted(found), p.stdout)
    assert _prop(dll, "git:tracked") == "true"
    assert "vendor.dll" not in p.stdout.split("LFS_UNTRACKED")[-1] if "LFS_UNTRACKED" in p.stdout else True
    model = found["third_party/sdk/model.bin"]
    assert "git-lfs-ls-files" in (_prop(model, "git-lfs:tracked_source") or "")
    assert _prop(model, "git-lfs:oid_match") == "true"
    assert _prop(found["top.dll"], "git:tracked") == "true"
    # nicht ausgechecktes Submodul: kein stilles Weniger
    assert "LFS_SUBMODULES_NOT_CHECKED: 1 of 2 submodule(s) not checked out" in p.stderr, p.stderr
    assert "third_party/other" in p.stderr
    assert "submodules: 1 of 2 checked out and scanned" in p.stdout, p.stdout
    meta = json.loads(out.read_text(encoding="utf-8"))["metadata"]
    assert _prop(meta, "sbomkit:scan:submodules_not_checked_out") == "1 of 2"
    assert _prop(meta, "sbomkit:scan:untracked_binaries") == "0"


def test_g208_repo_root_below_superproject_and_inside_submodule(superproject) -> None:
    sup = superproject["super"]
    sub_bom = sls.scan_to_cdx(repo_root=sup / "third_party")
    found = _by_path(sub_bom)
    assert _prop(found["sdk/vendor.dll"], "git:tracked") == "true", sorted(found)
    assert _prop(found["sdk/model.bin"], "git-lfs:oid_match") == "true"
    in_sub = _by_path(sls.scan_to_cdx(repo_root=sup / "third_party" / "sdk"))
    assert _prop(in_sub["vendor.dll"], "git:tracked") == "true"
    assert "git-lfs-ls-files" in (_prop(in_sub["model.bin"], "git-lfs:tracked_source") or "")


@needs_git
def test_g208_worktree_and_embedded_clone(tmp_path: Path) -> None:
    main = tmp_path / "main"
    main.mkdir()
    _git(main, "init", "-q")
    (main / "lib.dll").write_bytes(PE)
    _commit_all(main)
    wt = tmp_path / "wt"
    _git(main, "worktree", "add", "-q", str(wt))
    assert _prop(_by_path(sls.scan_to_cdx(repo_root=wt))["lib.dll"], "git:tracked") == "true"
    # eingebetteter Klon (z. B. von der CI geholte Abhaengigkeit), in main per info/exclude ignoriert
    _git(tmp_path, "clone", "-q", str(main), str(main / "deps" / "clone"))
    (main / ".git" / "info" / "exclude").write_text("deps/\n", encoding="utf-8")
    found = _by_path(sls.scan_to_cdx(repo_root=main))
    emb = found.get("deps/clone/lib.dll")
    assert emb is not None and _prop(emb, "git:tracked") == "true", sorted(found)


@needs_git
def test_g208_sparse_checkout_and_skip_worktree(tmp_path: Path) -> None:
    repo = tmp_path / "r"
    (repo / "a").mkdir(parents=True)
    (repo / "b").mkdir()
    _git(repo, "init", "-q")
    (repo / "a" / "in.dll").write_bytes(PE)
    (repo / "b" / "out.dll").write_bytes(PE)
    (repo / "keep.dll").write_bytes(PE)
    (repo / "flag.dll").write_bytes(PE)
    _commit_all(repo)
    _git(repo, "sparse-checkout", "set", "--no-cone", "/a/", "/*.dll")
    _git(repo, "update-index", "--assume-unchanged", "flag.dll")
    assert not (repo / "b" / "out.dll").exists()
    out = tmp_path / "o.json"
    p = _run("scan_lfs_and_staging.py", "--repo-root", str(repo), "--out", str(out))
    assert p.returncode == 0, p.stderr
    found = _by_path(json.loads(out.read_text(encoding="utf-8")))
    for rel in ("a/in.dll", "keep.dll", "flag.dll"):
        assert _prop(found[rel], "git:tracked") == "true", (rel, sorted(found))
    assert "LFS_SPARSE_NOT_IN_WORKTREE: 1 tracked file(s) outside the sparse checkout" in p.stdout, p.stdout
    assert "b/out.dll" in p.stdout


@needs_git
def test_g208_untracked_not_ignored_is_recorded_ignored_is_skipped_and_named(tmp_path: Path) -> None:
    """Grundsatzentscheidung: nicht versioniert + nicht ignoriert = erfasst; ignoriert (Build-Ausgabe) = gezaehlt,
    genannt, uebersprungen; --include-ignored-binaries erfasst auch diese."""
    repo = tmp_path / "r"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / ".gitignore").write_text("bin/\nobj/\n", encoding="utf-8")
    (repo / "tracked.dll").write_bytes(PE)
    _commit_all(repo)
    (repo / "downloads").mkdir()
    (repo / "downloads" / "sdk.dll").write_bytes(PE)  # heruntergeladen, nicht ignoriert
    (repo / "bin").mkdir()
    (repo / "bin" / "app.exe").write_bytes(PE)  # Build-Ausgabe, ignoriert
    out = tmp_path / "o.json"
    p = _run("scan_lfs_and_staging.py", "--repo-root", str(repo), "--out", str(out))
    assert p.returncode == 0, p.stderr
    found = _by_path(json.loads(out.read_text(encoding="utf-8")))
    assert _prop(found["downloads/sdk.dll"], "git:tracked") == "false"
    assert "bin/app.exe" not in found
    assert "LFS_UNTRACKED_BINARIES_RECORDED: 1" in p.stdout and "downloads/sdk.dll" in p.stdout, p.stdout
    assert "LFS_UNTRACKED_BINARIES_SKIPPED: 1" in p.stdout and "bin/app.exe" in p.stdout, p.stdout
    assert "untracked_recorded=1, untracked_ignored_skipped=1" in p.stdout
    meta = json.loads(out.read_text(encoding="utf-8"))["metadata"]
    assert _prop(meta, "sbomkit:scan:untracked_binaries") == "1"
    assert _prop(meta, "sbomkit:scan:untracked_binaries_recorded") == "1"

    p2 = _run("scan_lfs_and_staging.py", "--repo-root", str(repo), "--out", str(out), "--include-ignored-binaries")
    assert p2.returncode == 0, p2.stderr
    found2 = _by_path(json.loads(out.read_text(encoding="utf-8")))
    assert _prop(found2["bin/app.exe"], "git:ignored") == "true"
    assert "LFS_UNTRACKED_BINARIES_SKIPPED" not in p2.stdout


@needs_git
def test_g208_repo_root_in_a_repository_that_tracks_nothing_there_is_no_basis(tmp_path: Path) -> None:
    """--repo-root liegt in einem fremden Repo, das darunter nichts versioniert (und es sogar ignoriert): das ist
    keine Grundlage fuer "untracked" - vorher waeren alle Binaerdateien uebersprungen worden (falsches Gruen)."""
    outer = tmp_path / "outer"
    outer.mkdir()
    _git(outer, "init", "-q")
    (outer / ".gitignore").write_text("build/\n", encoding="utf-8")
    (outer / "readme.txt").write_text("x\n", encoding="utf-8")
    _commit_all(outer)
    src = outer / "build" / "extracted"
    src.mkdir(parents=True)
    (src / "a.dll").write_bytes(PE)
    (src / "b.so").write_bytes(b"\x7fELF" + b"\x00" * 60)
    out = tmp_path / "o.json"
    p = _run("scan_lfs_and_staging.py", "--repo-root", str(src), "--out", str(out))
    assert p.returncode == 0, p.stderr
    assert "LFS_GIT_STATUS: no_tracked_files" in p.stdout, p.stdout
    assert len(json.loads(out.read_text(encoding="utf-8"))["components"]) == 2


@needs_git
def test_g208_nested_work_tree_git_cannot_list_is_unknown_not_untracked(tmp_path: Path) -> None:
    """Mutation M24: ein eingebetteter Arbeitsbaum, den git nicht lesen kann (kaputte .git-Datei), ist 'unknown':
    seine Binaerdateien werden erfasst und das wird gemeldet - nicht als 'untracked' des aeusseren Repos gewertet."""
    repo = tmp_path / "r"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / ".gitignore").write_text("vendor/\n", encoding="utf-8")
    (repo / "t.dll").write_bytes(PE)
    _commit_all(repo)
    (repo / "vendor" / "lib").mkdir(parents=True)
    (repo / "vendor" / "lib" / ".git").write_text("gitdir: ../does-not-exist\n", encoding="utf-8")
    (repo / "vendor" / "lib" / "x.dll").write_bytes(PE)
    out = tmp_path / "o.json"
    p = _run("scan_lfs_and_staging.py", "--repo-root", str(repo), "--out", str(out))
    assert p.returncode == 0, p.stderr
    found = _by_path(json.loads(out.read_text(encoding="utf-8")))
    assert _prop(found["vendor/lib/x.dll"], "git:tracked") == "unknown", sorted(found)
    assert "LFS_NESTED_WORK_TREES_NOT_LISTED" in p.stderr and "vendor/lib" in p.stderr, p.stderr


# ============================================================================================ G2-hygiene-09


@needs_git
def test_g209_git_environment_of_the_caller_is_ignored(tmp_path: Path) -> None:
    repo = tmp_path / "r"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "a.dll").write_bytes(PE)
    (repo / "b.dll").write_bytes(PE)
    _commit_all(repo)
    empty = tmp_path / "empty"
    empty.mkdir()
    _git(empty, "init", "-q")
    env = _clean_env()
    env.update({"GIT_DIR": str(empty / ".git"), "GIT_WORK_TREE": str(empty), "GIT_INDEX_FILE": str(empty / "nix"),
                "GIT_CEILING_DIRECTORIES": str(tmp_path), "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_KEY_0": "core.excludesFile", "GIT_CONFIG_VALUE_0": str(tmp_path / "nix")})
    out = tmp_path / "o.json"
    p = _run("scan_lfs_and_staging.py", "--repo-root", str(repo), "--out", str(out), env=env)
    assert p.returncode == 0, p.stderr
    assert "LFS_GIT_STATUS: ok" in p.stdout
    found = _by_path(json.loads(out.read_text(encoding="utf-8")))
    assert {r: _prop(c, "git:tracked") for r, c in found.items()} == {"a.dll": "true", "b.dll": "true"}
    # Kanarienvogel: dieselbe Umgebung lenkt ein nacktes git wirklich um
    raw = subprocess.run(["git", "-C", str(repo), "ls-files"], capture_output=True, text=True, env=env)
    assert "a.dll" not in raw.stdout


@needs_git
def test_g209_repository_fsmonitor_is_not_executed(tmp_path: Path) -> None:
    repo = tmp_path / "r"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "lfs", "install", "--local")
    _git(repo, "lfs", "track", "*.bin")
    (repo / "a.dll").write_bytes(PE)
    (repo / "m.bin").write_bytes(b"lfs\n")
    _commit_all(repo)
    marker = tmp_path / "MARKER"
    hook = tmp_path / "hook.sh"
    hook.write_text(f"#!/bin/sh\necho ran >> '{marker.as_posix()}'\n", encoding="utf-8")
    _git(repo, "config", "core.fsmonitor", f"sh '{hook.as_posix()}'")
    (repo / "a.dll").write_bytes(PE + b"x")  # stat-dirty
    env = _clean_env()
    env.update({"GIT_CONFIG_PARAMETERS": f"'core.fsmonitor'='sh {hook.as_posix()}'"})
    out = tmp_path / "o.json"
    p = _run("scan_lfs_and_staging.py", "--repo-root", str(repo), "--out", str(out), env=env)
    assert p.returncode == 0, p.stderr
    assert not marker.exists(), "core.fsmonitor of the scanned repository was executed"
    # Kanarienvogel: ein nacktes git ls-files fuehrt den Hook wirklich aus
    subprocess.run(["git", "-C", str(repo), "ls-files"], capture_output=True, env=_clean_env())
    assert marker.exists()


def test_g209_git_calls_carry_the_safe_overrides() -> None:
    env_before = dict(os.environ)
    os.environ["GIT_DIR"] = "x"
    try:
        env = sls._git_env()
    finally:
        os.environ.clear()
        os.environ.update(env_before)
    assert not [k for k in env if k.upper().startswith("GIT_") and k not in
                ("GIT_TERMINAL_PROMPT", "GIT_OPTIONAL_LOCKS", "GIT_NO_LAZY_FETCH")], env.keys()
    assert "core.fsmonitor=false" in sls._GIT_SAFE_CONFIG and "protocol.allow=never" in sls._GIT_SAFE_CONFIG


# ============================================================================================ L03 / L07 / Quoting


@needs_git
def test_l03_ignored_staging_dir_inside_the_repo_is_no_skipped_untracked_binary(tmp_path: Path) -> None:
    repo = tmp_path / "r"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / ".gitignore").write_text("out/\n", encoding="utf-8")
    (repo / "t.dll").write_bytes(PE)
    _commit_all(repo)
    (repo / "out").mkdir()
    (repo / "out" / "ship.dll").write_bytes(PE)
    out = tmp_path / "o.json"
    p = _run("scan_lfs_and_staging.py", "--repo-root", str(repo), "--staging-dir", str(repo / "out"), "--out", str(out))
    assert p.returncode == 0, p.stderr
    bom = json.loads(out.read_text(encoding="utf-8"))
    ship = _by_path(bom)["out/ship.dll"]
    assert _prop(ship, "staging:artifact") == "true"
    assert _prop(ship, "git:tracked") == "false", "recorded by the repo pass (staging input), not skipped there"
    assert _prop(bom["metadata"], "sbomkit:scan:untracked_binaries") == "0"
    assert "LFS_UNTRACKED_BINARIES_SKIPPED" not in p.stdout, p.stdout


def _check_attr_truth(repo: Path, rels: list[str]) -> set[str]:
    _git(repo, "init", "-q")
    out = _git(repo, "-c", "core.ignorecase=false", "check-attr", "-z", "--stdin", "filter").stdout if False else \
        subprocess.run(["git", "-C", str(repo), "-c", "core.ignorecase=false", "check-attr", "-z", "--stdin", "filter"],
                       input=b"\x00".join(r.encode("utf-8") for r in rels) + b"\x00", capture_output=True,
                       env=_clean_env(), check=True).stdout
    f = out.split(b"\x00")
    return {f[i].decode("utf-8") for i in range(0, len(f) - 2, 3) if f[i + 2] == b"lfs"}


def test_l07_quoted_and_overriding_gitattributes_match_git_check_attr(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(sls, "_find_git", lambda: None)
    repo = tmp_path / "r"
    files = {
        ".gitattributes": ("*.zip filter=lfs\nkeep.zip -filter\n*.psd filter=lfs\nplain.psd filter\n"
                           "\"my file.dat\" filter=lfs\n\"\\303\\244.dat\" filter=lfs\n*.tex filter=lfs\n"
                           "late.tex !filter\n").encode("utf-8"),
        "k.zip": b"z", "keep.zip": b"z", "a.psd": b"p", "plain.psd": b"p", "my file.dat": b"d",
        "" + AE + ".dat": b"u", "x.tex": b"t", "late.tex": b"t",
        "sub/.gitattributes": b"*.psd -filter\n", "sub/b.psd": b"p", "sub/deep/c.psd": b"p",
    }
    for rel, data in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    walk = [(repo / r, r) for r in sorted(files)]
    fallback = set(sls._gitattributes_lfs(walk))
    expected = {"k.zip", "a.psd", "my file.dat", "" + AE + ".dat", "x.tex"}
    assert fallback == expected, (sorted(fallback), sorted(expected))
    if _git_ok():
        assert _check_attr_truth(repo, sorted(files)) == expected  # git selbst entscheidet genauso


# ============================================================================================ G2-hygiene-13


def _ue(tmp_path: Path, doc) -> Path:
    d = tmp_path / "ue"
    d.mkdir(exist_ok=True)
    (d / "x.uproject").write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")
    return d


@pytest.mark.parametrize(("doc", "needle"), [
    ([], "x.uproject must be an object"),
    ({"Plugins": {"a": 1}}, "Plugins must be an array"),
    ({"Plugins": ["Foo"]}, "Plugins[0] must be an object"),
    ({"Plugins": [{"Name": 5, "Enabled": True}]}, "Plugins[0].Name must be a string"),
    ({"Plugins": [{"Name": "P", "Enabled": "false"}]}, "Plugins[0].Enabled must be a boolean"),
    ({"Modules": "x"}, "Modules must be an array"),
    ({"Modules": [{"Name": "G", "AdditionalDependencies": "Engine"}]}, "AdditionalDependencies must be an array"),
    ({"EngineAssociation": 5.3}, "EngineAssociation must be a string"),
], ids=["list", "plugins-dict", "plugin-str", "name-num", "enabled-str", "modules-str", "adddeps-str", "assoc-num"])
def test_g213_unreal_wrong_types_are_exit2(tmp_path: Path, doc, needle: str) -> None:
    out = tmp_path / "o.json"
    p = _run("unreal_project_to_cdx.py", "--project-dir", str(_ue(tmp_path, doc)), "--out", str(out))
    assert p.returncode == 2, (p.returncode, p.stderr)
    assert FATAL in p.stderr and needle in p.stderr and "Traceback" not in p.stderr, p.stderr
    assert not out.exists()


def test_g213_unreal_broken_descriptor_of_an_enabled_plugin_is_exit2(tmp_path: Path) -> None:
    d = _ue(tmp_path, {"EngineAssociation": "5.3", "Plugins": [{"Name": "Loc", "Enabled": True}]})
    (d / "Plugins" / "Loc").mkdir(parents=True)
    (d / "Plugins" / "Loc" / "Loc.uplugin").write_text("[1, 2]", encoding="utf-8")
    # s21 CR-E03: unter Plugins/ waere 'Stray' ohne Eintrag ein aktives Projekt-Plugin; ungenutzt ist es ausserhalb
    (d / "Extras" / "Stray").mkdir(parents=True)
    (d / "Extras" / "Stray" / "Stray.uplugin").write_text("{broken", encoding="utf-8")
    p = _run("unreal_project_to_cdx.py", "--project-dir", str(d), "--out", str(tmp_path / "o.json"))
    assert p.returncode == 2 and "enabled plugin 'Loc'" in p.stderr, p.stderr
    (d / "Plugins" / "Loc" / "Loc.uplugin").write_text('{"VersionName": "1.0"}', encoding="utf-8")
    p = _run("unreal_project_to_cdx.py", "--project-dir", str(d), "--out", str(tmp_path / "o.json"))
    assert p.returncode == 0, "an unused broken descriptor does not stop the run: " + p.stderr


def _conan(tmp_path: Path, extra: dict, name: str = "g.json") -> Path:
    nodes = {"0": {"ref": "conanfile", "context": "host", "dependencies": {"1": {}}},
             "1": {"ref": "zlib/1.3.1", "name": "zlib", "version": "1.3.1", "context": "host", "license": "Zlib",
                   "dependencies": {}}}
    nodes["1"].update(extra)
    p = tmp_path / name
    p.write_text(json.dumps({"graph": {"nodes": nodes}}), encoding="utf-8")
    return p


@pytest.mark.parametrize(("extra", "needle"), [
    ({"name": ["zlib"]}, "name must be a string"),
    ({"version": {"v": 1}}, "version must be a string"),
    ({"license": {"x": 1}}, "license must be a string"),
    ({"license": [1, 2]}, "license[0] must be a string"),
    ({"dependencies": ["2"]}, "dependencies must be an object"),
    ({"context": 5}, "context must be a string"),
], ids=["name-list", "version-dict", "license-dict", "license-nums", "deps-list", "context-int"])
def test_g213_conan_wrong_types_are_exit2(tmp_path: Path, extra: dict, needle: str) -> None:
    out = tmp_path / "o.json"
    p = _run("conan_graph_to_cdx.py", "--in", str(_conan(tmp_path, extra)), "--out", str(out))
    assert p.returncode == 2 and FATAL in p.stderr and needle in p.stderr, p.stderr
    assert not out.exists()


def test_g213_conan_non_object_node_is_exit2_not_skipped(tmp_path: Path) -> None:
    src = tmp_path / "g.json"
    src.write_text(json.dumps({"graph": {"nodes": {"0": {"ref": "conanfile"}, "1": "zlib/1.0",
                                                   "2": {"ref": "a/1", "name": "a", "version": "1"}}}}), encoding="utf-8")
    p = _run("conan_graph_to_cdx.py", "--in", str(src), "--out", str(tmp_path / "o.json"))
    assert p.returncode == 2 and "graph.nodes['1'] must be an object" in p.stderr, p.stderr


def test_g213_conan_version_range_is_no_version(tmp_path: Path) -> None:
    src = _conan(tmp_path, {"ref": "weird/[>1 <2]", "name": "weird", "version": ""})
    out = tmp_path / "o.json"
    p = _run("conan_graph_to_cdx.py", "--in", str(src), "--out", str(out))
    assert p.returncode == 0, p.stderr
    comp = json.loads(out.read_text(encoding="utf-8"))["components"][0]
    assert comp["version"] == "unknown" and comp["purl"] == "pkg:conan/weird", comp  # s21 CR-E13: kein '@unknown'
    assert _prop(comp, "conan:version_range") == "[>1 <2]"
    assert "CONAN_VERSION_RANGE_UNRESOLVED: weird [>1 <2]" in p.stderr
    assert "(components=1) unresolved_version_ranges=1" in p.stdout


@pytest.mark.parametrize(("mut", "needle"), [
    ({"ComponentLongName": ["Comp"]}, "field 'ComponentLongName' must be a string or number"),
    ({"ComponentLongName": True}, "got boolean"),
    ({"ComponentVersion": {"a": 1}}, "field 'ComponentVersion' must be a string or number"),
    ({"License": 5}, "license must be a string, array or object"),
], ids=["name-list", "name-bool", "version-dict", "license-num"])
def test_g213_bom_api_wrong_types_are_exit2(tmp_path: Path, mut: dict, needle: str) -> None:
    doc = {"BuildRecordID": 1, "ComponentName": "Suite", "ComponentVersion": "1.0",
           "UpstreamOrbitDependencies": [{"ProductLongName": "P", "ComponentLongName": "Comp", "ComponentVersion": "2",
                                          "Type": "Orbit", "License": "MIT"}]}
    doc["UpstreamOrbitDependencies"][0].update(mut)
    src = tmp_path / "b.json"
    src.write_text(json.dumps(doc), encoding="utf-8")
    p = _run("build_bom_api_to_cdx.py", "--in", str(src), "--out", str(tmp_path / "o.json"))
    assert p.returncode == 2 and FATAL in p.stderr and needle in p.stderr, p.stderr


def test_g213_bom_api_dependency_list_as_string_names_the_field(tmp_path: Path) -> None:
    src = tmp_path / "b.json"
    src.write_text(json.dumps({"BuildRecordID": 1, "ComponentName": "S", "ComponentVersion": "1",
                               "UpstreamOrbitDependencies": "Comp"}), encoding="utf-8")
    p = _run("build_bom_api_to_cdx.py", "--in", str(src), "--out", str(tmp_path / "o.json"))
    assert p.returncode == 2 and "'UpstreamOrbitDependencies' must be an array" in p.stderr, p.stderr


@pytest.mark.parametrize("payload", [{"foo": 1}, [1], [{"repo": ["x"]}], {"checkouts": "x"}, [{"paths": "a"}]],
                         ids=["unknown-shape", "non-object", "repo-list", "checkouts-str", "paths-str"])
def test_g213_lfs_git_checkouts_wrong_types_are_exit2(tmp_path: Path, payload) -> None:
    repo = tmp_path / "r"
    repo.mkdir()
    (repo / "a.dll").write_bytes(PE)
    src = tmp_path / "c.json"
    src.write_text(json.dumps(payload), encoding="utf-8")
    out = tmp_path / "o.json"
    p = _run("scan_lfs_and_staging.py", "--repo-root", str(repo), "--git-checkouts-json", str(src), "--out", str(out))
    assert p.returncode == 2 and "INPUT_UNREADABLE" in p.stderr and "--git-checkouts-json" in p.stderr, p.stderr
    assert not out.exists()


def test_g213_lfs_unusable_node_modules_package_json_is_counted(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setattr(sls, "_find_git", lambda: None)
    repo = tmp_path / "r"
    for name, text in (("good", '{"name": "good", "version": "1.0.0"}'), ("badname", '{"name": ["x"]}'),
                       ("broken", "{nope")):
        (repo / "node_modules" / name).mkdir(parents=True)
        (repo / "node_modules" / name / "package.json").write_text(text, encoding="utf-8")
    (repo / "x.dll").write_bytes(PE)
    rc = sls.main(["--repo-root", str(repo), "--out", str(tmp_path / "o.json")])
    cap = capsys.readouterr()
    assert rc == 0
    assert "LFS_NODE_MODULES_UNUSABLE: 2" in cap.err, cap.err
    names = [c["name"] for c in json.loads((tmp_path / "o.json").read_text(encoding="utf-8"))["components"]]
    assert "good" in names and "['x']" not in names


def test_g213_one_purl_encoding_in_all_generators(tmp_path: Path, monkeypatch) -> None:
    assert sgc.purl_encode("My Plugin") == "My%20Plugin"
    assert sgc.purl_encode("1.0+meta") == "1.0%2Bmeta"
    assert sgc.purl_encode("a/b@c#d?e[f]") == "a%2Fb%40c%23d%3Fe%5Bf%5D"
    assert sgc.purl_encode("2:3.0~rc1") == "2:3.0~rc1"
    # Unreal
    info = unreal_project_to_cdx.read_project(_ue(tmp_path, {"EngineAssociation": "5.3",
                                                              "Plugins": [{"Name": "My Plugin", "Enabled": True}]}))
    refs = {c["purl"] for c in unreal_project_to_cdx.to_cyclonedx(info)["components"]}
    assert "pkg:generic/unreal-plugin/My%20Plugin@5.3" in refs, refs
    # Conan
    assert conan_graph_to_cdx._build_conan_purl("my lib", "1.0+meta") == "pkg:conan/my%20lib@1.0%2Bmeta"
    # RPM (s21 CR-E10: Hersteller bleibt ein Namensraum-Segment, distro ist ein Qualifier; beide kodiert)
    _v, purl = rpm_list_to_cdx._build_package_purl("rpm", "my distro/9", "lib foo/bar", "1.0 beta", "1#2", "x86_64",
                                                   vendor="my vendor/x")
    assert purl == "pkg:rpm/my%20vendor%2Fx/lib%20foo%2Fbar@1.0%20beta-1%232?arch=x86_64&distro=my%20distro%2F9", purl
    # BOM-API
    assert build_bom_api_to_cdx._build_purl("Prod X", "My Comp", "2.0+b") == "pkg:generic/Prod%20X/My%20Comp@2.0%2Bb"
    # LFS-/Staging-Scan
    monkeypatch.setattr(sls, "_find_git", lambda: None)
    st = tmp_path / "st"
    st.mkdir()
    (st / "my tool+x-1.2.dll").write_bytes(PE)
    bom = sls.scan_to_cdx(staging_dirs=[st])
    assert bom["components"][0]["purl"] == "pkg:generic/my%20tool%2Bx@1.2", bom["components"][0]["purl"]


def test_g213_no_generator_builds_purls_or_license_ids_by_hand() -> None:
    """Frage 4: die Regel steht an einer Stelle (sbom_generator_common); kein Erzeuger kodiert selbst."""
    mine = ["scan_lfs_and_staging.py", "detect_vendored_headers.py", "unreal_project_to_cdx.py",
            "conan_graph_to_cdx.py", "rpm_list_to_cdx.py", "build_bom_api_to_cdx.py"]
    hits = []
    for name in mine:
        text = (SCRIPTS_DIR / name).read_text(encoding="utf-8")
        for no, line in enumerate(text.splitlines(), 1):
            if re.search(r"\bquote\(|license_entry\(|_SPDX_TOKEN_RE|f\"pkg:[a-z]+/\{", line):
                hits.append(f"{name}:{no}: {line.strip()}")
    assert hits == [], hits
    assert len(mine) == 6


# --------------------------------------------------------------------------------- licenses (SPDX data)


def test_g213_spdx_data_matches_its_provenance() -> None:
    prov = json.loads((sgc.SPDX_DATA_DIR / "PROVENANCE.json").read_text(encoding="utf-8"))
    assert set(prov["files"]) == {"licenses.json", "exceptions.json", "cyclonedx16_unknown_license_ids.json"}
    for name, meta in prov["files"].items():
        data = (sgc.SPDX_DATA_DIR / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == meta["sha256"], name
        if "git_blob_sha1" in meta:
            blob = hashlib.sha1(b"blob %d\x00" % len(data) + data).hexdigest()
            assert blob == meta["git_blob_sha1"], name
    lic = json.loads((sgc.SPDX_DATA_DIR / "licenses.json").read_text(encoding="utf-8"))
    assert lic["licenseListVersion"] == "3.29.0" and len(lic["licenses"]) == 740


@pytest.mark.parametrize(("text", "expected"), [
    ("MIT", {"license": {"id": "MIT"}}),
    ("mit", {"license": {"id": "MIT"}}),
    ("Apache2", {"license": {"name": "Apache2"}}),
    ("Expat", {"license": {"name": "Expat"}}),
    ("GPLv2+ AND LicenseRef-acme", {"license": {"name": "GPLv2+ AND LicenseRef-acme"}}),
    ("(MIT AND", {"license": {"name": "(MIT AND"}}),
    ("MIT and Apache-2.0", {"license": {"name": "MIT and Apache-2.0"}}),
    ("LicenseRef-acme", {"expression": "LicenseRef-acme"}),
    ("Apache-2.0+", {"expression": "Apache-2.0+"}),
    ("mit OR gpl-2.0-only WITH classpath-exception-2.0", {"expression": "MIT OR GPL-2.0-only WITH Classpath-exception-2.0"}),
    ("(MIT OR Apache-2.0) AND BSD-3-Clause", {"expression": "(MIT OR Apache-2.0) AND BSD-3-Clause"}),
    ("FSL-1.1-MIT", {"expression": "FSL-1.1-MIT"}),  # SPDX 3.29, dem CycloneDX-1.6-Schema unbekannt
    ("MIT WITH MIT", {"license": {"name": "MIT WITH MIT"}}),
])
def test_g213_license_choice(text: str, expected: dict) -> None:
    assert sgc.license_choice(text) == expected


def test_g213_generators_write_non_spdx_licenses_as_name() -> None:
    assert rpm_list_to_cdx._format_licenses("Apache2") == [{"license": {"name": "Apache2"}}]
    assert rpm_list_to_cdx._format_licenses("Expat") == [{"license": {"name": "Expat"}}]
    assert rpm_list_to_cdx._format_licenses("GPLv2+ AND MIT") == [{"expression": "GPL-2.0-or-later AND MIT"}]
    # Mutation M25: ein ungueltiger Ausdruck bleibt woertlich als Name (nicht halb uebersetzt)
    assert rpm_list_to_cdx._format_licenses("GPLv2+ AND Bogus") == [{"license": {"name": "GPLv2+ AND Bogus"}}]
    assert rpm_list_to_cdx._format_licenses("MIT OR GPL-2.0-only WITH Classpath-exception-2.0") == [
        {"expression": "MIT OR GPL-2.0-only WITH Classpath-exception-2.0"}]
    assert build_bom_api_to_cdx._format_licenses("Apache2") == [{"license": {"name": "Apache2"}}]
    assert build_bom_api_to_cdx._format_licenses([{"license": {"id": "Apache2"}}]) == [{"license": {"name": "Apache2"}}]
    assert conan_graph_to_cdx._format_licenses(["Apache2", "MIT"]) == [{"license": {"name": "Apache2"}},
                                                                      {"license": {"id": "MIT"}}]
    assert conan_graph_to_cdx._format_licenses(["MIT", "Zlib"]) == [{"expression": "MIT AND Zlib"}]
    assert sls._format_licenses("Apache2") == [{"license": {"name": "Apache2"}}]


@needs_cli
def test_g213_bom_api_case_of_the_reviewer_validates(tmp_path: Path) -> None:
    api = {"BuildRecordID": 1, "ComponentName": "Suite " + chr(0xC4), "ComponentVersion": "1.0", "BuildNumber": "7",
           "UpstreamOrbitDependencies": [{"ProductLongName": "P", "ComponentLongName": "Comp <x>&\"y\"",
                                          "ComponentVersion": "", "BuildNumber": "", "PackageNumber": "",
                                          "Type": "Orbit", "License": "Apache2"}]}
    src = tmp_path / "m.json"
    src.write_text(json.dumps(api), encoding="utf-8")
    out = tmp_path / "o.json"
    p = _run("build_bom_api_to_cdx.py", "--in", str(src), "--out", str(out))
    assert p.returncode == 0, p.stderr
    v = _validate(out)
    assert v.returncode == 0, v.stdout + v.stderr


@needs_cli
def test_g213_every_spdx_id_through_license_choice_validates_and_the_canary_fails(tmp_path: Path) -> None:
    lic = json.loads((sgc.SPDX_DATA_DIR / "licenses.json").read_text(encoding="utf-8"))
    ids = [x["licenseId"] for x in lic["licenses"]]
    good = tmp_path / "good.json"
    good.write_text(json.dumps(_bom_with_licenses([sgc.license_choice(i) for i in ids])), encoding="utf-8")
    v = _validate(good)
    assert v.returncode == 0, v.stdout[-2000:]
    unknown = json.loads((sgc.SPDX_DATA_DIR / "cyclonedx16_unknown_license_ids.json").read_text(encoding="utf-8"))["ids"]
    assert unknown, "the derived list is what keeps the SBOM valid"
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(_bom_with_licenses([{"license": {"id": unknown[0]}}])), encoding="utf-8")
    assert _validate(bad).returncode != 0, "canary: the validator rejects an id CycloneDX 1.6 does not know"
    bad2 = tmp_path / "bad2.json"
    bad2.write_text(json.dumps(_bom_with_licenses([{"license": {"id": "Apache2"}}])), encoding="utf-8")
    assert _validate(bad2).returncode != 0


# ============================================================================================ G2-hygiene-14

_ALL_OFF = {
    "conan_graph_to_cdx.py": {"available": False, "path": None, "conan_exe": None, "conan_major": 0},
    "cdxgen": {"available": False, "path": None},
    "dotnet-cyclonedx": {"available": False, "path": None, "dotnet_exe": None},
    "cyclonedx-npm": {"available": False, "path": None, "via_npx": False},
    "cyclonedx-py": {"available": False, "path": None, "version": ""},
    "cyclonedx-gomod": {"available": False, "path": None},
    "cargo-cyclonedx": {"available": False, "path": None, "cargo_exe": None},
    "syft": {"available": False, "path": None},
    "unreal_project_to_cdx.py": {"available": True, "path": str(SCRIPTS_DIR / "unreal_project_to_cdx.py")},
}


def _dispatch_dirs(tmp_path: Path, uproject: str | None = None) -> tuple[Path, Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("requests==2.32.0\n", encoding="utf-8")
    if uproject is not None:
        (repo / "Game.uproject").write_text(uproject, encoding="utf-8")
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / ".syft.yaml").write_text("exclude: []\n", encoding="utf-8")
    return repo, cfg, tmp_path / "parts"


def _args(repo: Path, cfg: Path, parts: Path, *extra: str) -> list[str]:
    return ["--repo-root", str(repo), "--config-dir", str(cfg), "--out-dir", str(parts), *extra]


def test_g214_nothing_completed_is_exit2_also_with_allow_partial(tmp_path, monkeypatch, capsys) -> None:
    repo, cfg, parts = _dispatch_dirs(tmp_path)
    monkeypatch.setattr(gss, "_probe_generator_availability", lambda conan_graph=None: copy.deepcopy(_ALL_OFF))
    rc = gss.main(_args(repo, cfg, parts, "--allow-partial"))
    cap = capsys.readouterr()
    assert "DISPATCH_RESULT: 0 of 2 job(s) completed" in cap.out, cap.out
    assert rc == 2 and FATAL in cap.err and "0 of 2 subsystem SBOM job(s) produced a part" in cap.err, (rc, cap.err)


def test_g214_kit_generator_exit2_stays_exit2(tmp_path, monkeypatch, capsys) -> None:
    repo, cfg, parts = _dispatch_dirs(tmp_path, uproject="[]")
    off = copy.deepcopy(_ALL_OFF)
    monkeypatch.setattr(gss, "_probe_generator_availability", lambda conan_graph=None: off)
    rc = gss.main(_args(repo, cfg, parts, "--allow-partial"))
    cap = capsys.readouterr()
    summary = json.loads((parts / "dispatch_summary.json").read_text(encoding="utf-8"))
    job = next(j for j in summary["jobs"] if j["ecosystem"] == "unreal")
    assert job["status"] == "failed" and job["attempts"][-1]["returncode"] == 2, job
    assert rc == 2 and "kit generator(s) exited 2" in cap.err and "unreal (unreal_project_to_cdx.py)" in cap.err, cap.err


def test_g214_external_tool_exit2_is_a_failure_not_nothing_verified(tmp_path, monkeypatch, capsys) -> None:
    """syft & Co. haben eigene Exit-Codes: ihr rc 2 bleibt 'failed' (rc 1), solange anderes erledigt wurde."""
    good = json.dumps({"EngineAssociation": "5.3", "Plugins": [{"Name": "P", "Enabled": True}]})
    repo, cfg, parts = _dispatch_dirs(tmp_path, uproject=good)
    avail = copy.deepcopy(_ALL_OFF)
    avail["syft"] = {"available": True, "path": "syft"}
    monkeypatch.setattr(gss, "_probe_generator_availability", lambda conan_graph=None: avail)
    real = gss._execute_command

    def fake(cmd: list[str], cwd: Path) -> dict:
        if any("unreal_project_to_cdx.py" in str(c) for c in cmd):
            return real(cmd, cwd)
        return {"returncode": 2, "stdout_tail": "", "stderr_tail": "syft: exit 2"}

    monkeypatch.setattr(gss, "_execute_command", fake)
    rc = gss.main(_args(repo, cfg, parts, "--allow-syft-fallback"))
    cap = capsys.readouterr()
    assert "DISPATCH_RESULT: 1 of" in cap.out, cap.out
    assert rc == 1 and "job(s) failed" in cap.err and FATAL not in cap.err, (rc, cap.err)
