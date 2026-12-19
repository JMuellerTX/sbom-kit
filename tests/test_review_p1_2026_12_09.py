"""Review of 09.12.2026, P1 findings on the merge of the field-run copy.

P1-2: the static readers read files the repository points to (gradle.properties, pom.xml, ...) - a link out of the
repository put a secret from the user's home into version and purl. Now every read goes through one helper
(recipe_static_to_cdx.read_declaration_bytes): no link is followed, nothing outside the repository root is read, only
regular files, size checked before reading; a property value enters a version only when it looks like a version.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import recipe_static_to_cdx as rs  # noqa: E402

SECRET = "S3CRET" + "-TOKEN-4711"


def _symlink(link: Path, target: Path) -> None:
    try:
        os.symlink(os.path.relpath(target, link.parent), link)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"SKIP_NO_SYMLINK: symbolic links cannot be created here ({exc}); the link case is NOT tested")


def _run(kind: str, repo: Path, tmp_path: Path, *files: Path) -> tuple[subprocess.CompletedProcess, str]:
    out = tmp_path / f"{kind}.cdx.json"
    report = tmp_path / f"{kind}.report.json"
    cmd = [sys.executable, str(SCRIPTS_DIR / "recipe_static_to_cdx.py"), "--kind", kind, "--repo-root", str(repo),
           "--out", str(out), "--report", str(report)]
    for f in files:
        cmd += ["--file", str(f)]
    if not files:
        cmd += ["--target-dir", str(repo)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    text = (out.read_text(encoding="utf-8") if out.is_file() else "") + (
        report.read_text(encoding="utf-8") if report.is_file() else "")
    return proc, text


def test_p1_2_gradle_properties_link_out_of_the_repository_is_not_read(tmp_path: Path) -> None:
    home = tmp_path / "fake_home" / ".gradle"
    home.mkdir(parents=True)
    (home / "gradle.properties").write_text(f"repoPassword={SECRET}\n", encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "build.gradle").write_text('dependencies {\n    implementation "com.example:lib:${repoPassword}"\n}\n',
                                       encoding="utf-8")
    _symlink(repo / "gradle.properties", home / "gradle.properties")
    proc, text = _run("gradle", repo, tmp_path)
    assert SECRET not in text + proc.stdout + proc.stderr
    assert "STATIC_READ_REFUSED: gradle.properties: not read: link" in proc.stdout, proc.stdout + proc.stderr


def test_p1_2_property_value_that_is_no_version_never_enters_version_or_purl(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "gradle.properties").write_text(f"repoPassword={SECRET}\nlibVersion=1.2.3\n", encoding="utf-8")
    (repo / "build.gradle").write_text(
        'dependencies {\n    implementation "com.example:lib:${repoPassword}"\n'
        '    implementation "com.example:other:${libVersion}"\n}\n', encoding="utf-8")
    proc, text = _run("gradle", repo, tmp_path)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert SECRET not in text
    part = json.loads((tmp_path / "gradle.cdx.json").read_text(encoding="utf-8"))
    by_name = {c["name"]: c for c in part["components"]}
    assert by_name["other"]["version"] == "1.2.3"
    assert SECRET not in json.dumps(by_name["lib"])
    report = json.loads((tmp_path / "gradle.report.json").read_text(encoding="utf-8"))
    assert sum(f.get("property_values_refused", 0) for f in report["files"]) == 1, report


def test_p1_2_maven_property_value_that_is_no_version_is_refused(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pom.xml").write_text(
        "<project><properties><tok>" + SECRET + "</tok><v>2.0.1</v></properties><dependencies>"
        "<dependency><groupId>com.example</groupId><artifactId>a</artifactId><version>${tok}</version></dependency>"
        "<dependency><groupId>com.example</groupId><artifactId>b</artifactId><version>${v}</version></dependency>"
        "</dependencies></project>", encoding="utf-8")
    proc, text = _run("maven", repo, tmp_path, repo / "pom.xml")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert SECRET not in text
    part = json.loads((tmp_path / "maven.cdx.json").read_text(encoding="utf-8"))
    assert {c["name"]: c["version"] for c in part["components"]}["b"] == "2.0.1"


def test_p1_2_pom_link_out_of_the_repository_is_not_read(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "pom.xml").write_text("<project><dependencies><dependency><groupId>g</groupId><artifactId>"
                                     + "leaked</artifactId><version>1.0</version></dependency></dependencies>"
                                     "</project>", encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    _symlink(repo / "pom.xml", outside / "pom.xml")
    proc, text = _run("maven", repo, tmp_path, repo / "pom.xml")
    assert "leaked" not in text
    assert "STATIC_READ_REFUSED: pom.xml: not read: link" in proc.stdout, proc.stdout + proc.stderr


def test_p1_2_file_outside_the_repository_is_refused_without_a_link(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text(SECRET, encoding="utf-8")
    rs.set_containment_root(repo)
    try:
        data, why = rs.read_declaration_bytes(repo / ".." / "secret.txt")
        assert data is None and why == "not read: outside the repository"
        assert rs._REFUSED_READS and rs._REFUSED_READS[-1][1] == why
        inside = repo / "ok.txt"
        inside.write_text("x", encoding="utf-8")
        assert rs.read_declaration_bytes(inside) == (b"x", "")
    finally:
        rs.set_containment_root(None)


def test_p1_2_size_is_checked_before_reading(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    big = tmp_path / "big.txt"
    big.write_bytes(b"x" * 64)

    def no_open(*_a, **_k):
        raise AssertionError("opened a file that is larger than the limit")

    monkeypatch.setattr(rs, "open", no_open, raising=False)
    data, why = rs.read_declaration_bytes(big, max_bytes=10)
    assert data is None and "more than 10" in why


def test_p1_2_special_file_is_never_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """POSIX branch by stand-in: a character device (like /dev/zero) is refused before any read."""
    dev = tmp_path / "zero"
    dev.write_bytes(b"")
    real_stat = os.stat

    def fake_stat(p, *a, **k):
        st = real_stat(p, *a, **k)
        if Path(p) == dev.resolve():
            return os.stat_result((stat.S_IFCHR | 0o666,) + tuple(st)[1:])
        return st

    def no_open(*_a, **_k):
        raise AssertionError("opened a device")

    monkeypatch.setattr(rs.os, "stat", fake_stat)
    monkeypatch.setattr(rs, "open", no_open, raising=False)
    data, why = rs.read_declaration_bytes(dev)
    assert data is None and why == "not read: not a regular file"


# ---------------------------------------------------------------------------------------------------------------------
# P1-3: a wrapper Makefile (no compile signal) or a Dockerfile without FROM planned a job whose static reader read
# nothing -> tool_unavailable -> dispatcher exit 1 in manifest mode, where the base (376b34b) ended with 0.
# ---------------------------------------------------------------------------------------------------------------------

BASE_SCRIPTS = os.environ.get("SBOMKIT_TEST_BASE_SCRIPTS", "")  # optional: scripts of the base for the same-as-base run


def _dispatch(scripts: Path, repo: Path, tmp_path: Path, tag: str, *extra: str) -> tuple[int, dict, str]:
    cfg = tmp_path / f"cfg_{tag}"
    cfg.mkdir()
    out = tmp_path / f"parts_{tag}"
    import test_reviewfix_integration as ri  # noqa: PLC0415  (the kit tests' Syft stand-in, on PATH)

    (tmp_path / f"tools_{tag}").mkdir()
    env = {k: v for k, v in ri._env(ri._fake_syft(tmp_path / f"tools_{tag}")).items()
           if not k.upper().startswith("SBOMKIT_")}
    p = subprocess.run([sys.executable, str(scripts / "generate_subsystem_sboms.py"), "--repo-root", str(repo),
                        "--config-dir", str(cfg), "--out-dir", str(out), "--allow-syft-fallback", *extra], capture_output=True, text=True, timeout=600,
                       env=env)
    summ = out / "dispatch_summary.json"
    data = json.loads(summ.read_text(encoding="utf-8")) if summ.is_file() else {}
    return p.returncode, data, p.stdout + p.stderr


def _wrapper_repo(root: Path) -> Path:
    root.mkdir(parents=True)
    (root / "Makefile").write_text("build:\n\tdotnet build app.csproj\n", encoding="utf-8")
    (root / "packages.config").write_text('<?xml version="1.0"?><packages><package id="Newtonsoft.Json" '
                                          'version="13.0.3" /></packages>', encoding="utf-8")
    (root / "app.csproj").write_text("<Project></Project>", encoding="utf-8")
    (root / "Dockerfile").write_text("ARG BASE\n", encoding="utf-8")  # no FROM: nothing to read
    return root


def test_p1_3_wrapper_makefile_and_dockerfile_without_from_plan_no_job(tmp_path: Path) -> None:
    repo = _wrapper_repo(tmp_path / "repo")
    rc, data, out = _dispatch(SCRIPTS_DIR, repo, tmp_path, "branch")
    ecos = sorted({j.get("ecosystem") for j in data.get("jobs", [])})
    assert "cpp_make" not in ecos and "docker" not in ecos, (ecos, out[-2000:])
    assert rc == 0, out[-3000:]
    # auto mode (the readers stand in there): still no job without compile signal / FROM
    rc_a, data_a, out_a = _dispatch(SCRIPTS_DIR, repo, tmp_path, "branch_auto", "--auto-static-readers")
    ecos_a = sorted({j.get("ecosystem") for j in data_a.get("jobs", [])})
    assert "cpp_make" not in ecos_a and "docker" not in ecos_a and rc_a == 0, (ecos_a, out_a[-2000:])
    if BASE_SCRIPTS:
        base_rc, _, base_out = _dispatch(Path(BASE_SCRIPTS), repo, tmp_path, "base")
        assert rc == base_rc, (rc, base_rc, base_out[-2000:])


def test_p1_3_compiling_makefile_without_libraries_is_nothing_to_declare(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Makefile").write_text("app: main.o\n\t$(CC) -o app main.o\nmain.o: main.c\n\t$(CC) -c main.c\n",
                                   encoding="utf-8")
    (repo / "main.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
    (repo / "packages.config").write_text('<?xml version="1.0"?><packages><package id="Newtonsoft.Json" '
                                          'version="13.0.3" /></packages>', encoding="utf-8")
    # P2-1: the Makefile reader stands in only in auto mode (the pipelines pass --auto-static-readers there)
    rc, data, out = _dispatch(SCRIPTS_DIR, repo, tmp_path, "c", "--auto-static-readers")
    make_jobs = [j for j in data.get("jobs", []) if j.get("ecosystem") == "cpp_make"]
    assert make_jobs and all(j.get("status") == "nothing_to_declare" for j in make_jobs), (make_jobs, out[-2000:])
    assert "STATIC_NOTHING_TO_DECLARE: cpp_make '.'" in out, out[-2000:]
    assert rc == 0, out[-3000:]


def test_p1_3_only_a_job_with_nothing_to_declare_is_still_nothing_verified(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Makefile").write_text("app: main.o\n\t$(CC) -o app main.o\n", encoding="utf-8")
    rc, data, out = _dispatch(SCRIPTS_DIR, repo, tmp_path, "only", "--auto-static-readers")
    assert rc == 2 and "FATAL_NOTHING_VERIFIED" in out, out[-2000:]
