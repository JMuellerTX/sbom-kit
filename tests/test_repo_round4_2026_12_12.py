"""Repo round 4 (12.12.2026): findings of the read-only review of the round with the dist package.

P1-1: software that a Dockerfile RUN/ADD instruction installs or fetches was neither read nor named - a Dockerfile
with twenty packages installed by apt-get, pip, npm -g and a download piped into a shell gave one component (the base
image) and no word about the rest. Now every install/fetch is named (DOCKER_RUN_INSTALLS_NOT_IN_SBOM, report field
run_installs, ci_analysis install_commands and direct_downloads); no component is made of a command, and a Dockerfile
with installs but no readable base image is no "nothing to declare".

All test data is synthetic.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
KIT_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = KIT_ROOT / "scripts"
for _p in (SCRIPTS_DIR, TESTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import analyze_ci_build  # noqa: E402
import recipe_static_to_cdx as rs  # noqa: E402
import test_review_p1_2026_12_09 as rp1  # noqa: E402  (the dispatcher run with the kit tests' Syft stand-in)

BS = chr(92)  # a backslash, never written inside a string literal (line continuation of the Dockerfile)

DOCKERFILE = "\n".join([
    "# syntax=docker/dockerfile:1",
    "ARG TOOL_VERSION=2.1.0",
    "FROM debian:12-slim AS base",
    "ARG TOOL_VERSION",
    "RUN apt-get update " + BS,
    "    && apt-get install -y --no-install-recommends curl git unzip " + BS,
    "        ca-certificates " + BS,
    "    # a comment line inside the continuation",
    "    && curl -fsSL https://example.invalid/setup_${SETUP_NAME} | /bin/bash - " + BS,
    "    && npm install -g acme-cli@${TOOL_VERSION} other-tool " + BS,
    "    && wget https://example.invalid/schema.json",
    'RUN pip install --no-cache-dir sphinx "git+https://example.invalid/acme/lib.git@v1" -r requirements.txt',
    "RUN echo done 2>&1 && npm ci && npm install",
    'RUN ["/bin/sh", "-c", "apk add --no-cache bash"]',
    "ADD https://example.invalid/tool.tar.gz /opt/",
    "RUN <<EOT",
    "python3 -m pip install requests==2.31.0",
    "EOT",
    "FROM base",
    "",
])


def _docker_repo(root: Path, text: str = DOCKERFILE) -> Path:
    root.mkdir(parents=True)
    (root / "Dockerfile").write_text(text, encoding="utf-8")
    return root


def test_r4_p1_1_dockerfile_installs_are_read_as_written_and_named(tmp_path: Path) -> None:
    repo = _docker_repo(tmp_path / "repo")
    rep = rs.read_dockerfile(repo / "Dockerfile", "Dockerfile")
    assert rep["status"] == "read" and rep["run_instructions"] == 5, rep
    got = [(e["line"], e["instruction"], e["tool"], e["packages"]) for e in rep["run_installs"]]
    assert got == [
        (5, "RUN", "apt-get install", ["curl", "git", "unzip", "ca-certificates"]),
        (5, "RUN", "curl | sh", ["https://example.invalid/setup_${SETUP_NAME}"]),  # no ARG default: as written
        (5, "RUN", "npm install -g", ["acme-cli@2.1.0", "other-tool"]),  # global ARG default, re-declared in the stage
        (5, "RUN", "wget", ["https://example.invalid/schema.json"]),
        (12, "RUN", "pip install", ["sphinx", "git+https://example.invalid/acme/lib.git@v1", "-r requirements.txt"]),
        (14, "RUN", "apk add", ["bash"]),
        (15, "ADD", "ADD", ["https://example.invalid/tool.tar.gz"]),
        (16, "RUN", "pip install", ["requests==2.31.0"]),
    ], got
    # 'npm ci' / 'npm install' without packages install what package.json declares: no entry; 2>&1 is no separator
    assert not any(e["line"] == 13 for e in rep["run_installs"]), rep["run_installs"]
    # the base image stays the only thing read into components (the second FROM names the stage)
    assert [(i["image"], i["version"]) for i in rep["images"]] == [("debian", "12-slim")], rep["images"]
    line = rs.docker_run_installs_line(rep)
    assert line.startswith("DOCKER_RUN_INSTALLS_NOT_IN_SBOM: Dockerfile: 4 of 5 RUN instruction(s) install or fetch "
                           "software and 1 ADD instruction(s) download from a URL (8 command(s)): "
                           "Dockerfile:5 apt-get install curl, git, unzip, ca-certificates; "
                           "Dockerfile:5 curl | sh https://example.invalid/setup_${SETUP_NAME}; "), line
    assert "not resolved and not in the SBOM" in line and "declared_components" in line, line


def test_r4_p1_1_no_install_no_line_and_unterminated_heredoc_loses_no_instruction(tmp_path: Path) -> None:
    repo = _docker_repo(tmp_path / "repo", "FROM alpine:3.20\nRUN echo '<<EOF' && make\nFROM debian:12\n")
    rep = rs.read_dockerfile(repo / "Dockerfile", "Dockerfile")
    assert rep["run_installs"] == [] and rs.docker_run_installs_line(rep) is None, rep
    assert [i["image"] for i in rep["images"]] == ["alpine", "debian"], rep
    open_doc = _docker_repo(tmp_path / "repo2", "FROM alpine:3.20\nRUN cat <<EOF\napk add zlib\nFROM debian:12\n")
    rep2 = rs.read_dockerfile(open_doc / "Dockerfile", "Dockerfile")
    assert [i["image"] for i in rep2["images"]] == ["alpine", "debian"], rep2
    # a global ARG the stage does not declare again is empty for RUN (Docker): kept as written, never its default
    scoped = _docker_repo(tmp_path / "repo3", "ARG V=1.0\nFROM alpine:3.20\nRUN npm install -g x@${V}\n")
    rep3 = rs.read_dockerfile(scoped / "Dockerfile", "Dockerfile")
    assert rep3["run_installs"][0]["packages"] == ["x@${V}"], rep3


def test_r4_p1_1_static_reader_names_installs_and_makes_no_component_of_them(tmp_path: Path) -> None:
    repo = _docker_repo(tmp_path / "repo")
    out, report = tmp_path / "docker.cdx.json", tmp_path / "docker.report.json"
    proc = subprocess.run([sys.executable, str(SCRIPTS_DIR / "recipe_static_to_cdx.py"), "--kind", "docker",
                           "--repo-root", str(repo), "--file", str(repo / "Dockerfile"), "--out", str(out),
                           "--report", str(report)], capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "DOCKER_RUN_INSTALLS_NOT_IN_SBOM: Dockerfile: 4 of 5 RUN instruction(s)" in proc.stdout, proc.stdout
    part = json.loads(out.read_text(encoding="utf-8"))
    assert [c["name"] for c in part["components"]] == ["debian"], part["components"]
    data = json.loads(report.read_text(encoding="utf-8"))
    assert data["run_installs"] == 8 and len(data["files"][0]["run_installs"]) == 8, data


def test_r4_p1_1_dockerfile_with_installs_but_no_base_image_is_not_nothing_to_declare(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Dockerfile").write_text("FROM scratch\nRUN apt-get install -y libfoo1\n", encoding="utf-8")
    (repo / "packages.config").write_text('<?xml version="1.0"?><packages><package id="Newtonsoft.Json" '
                                          'version="13.0.3" /></packages>', encoding="utf-8")
    rc, data, out = rp1._dispatch(SCRIPTS_DIR, repo, tmp_path, "docker", "--auto-static-readers")
    jobs = [j for j in data.get("jobs", []) if j.get("ecosystem") == "docker"]
    assert len(jobs) == 1, (data.get("jobs"), out[-2000:])
    job = jobs[0]
    assert job["status"] == "tool_unavailable", (job, out[-2000:])
    assert job["static_open"] == ["Dockerfile: 1 install command(s) in RUN/ADD (DOCKER_RUN_INSTALLS_NOT_IN_SBOM)"], job
    assert "but 1 item(s) it names are not in the part" in job["unavailable_reason"], job
    assert "STATIC_NOTHING_TO_DECLARE" not in out, out[-2000:]
    # review of round 4 (P2-3), delta review (P2-B): without the analysis' list (--ci-analysis) the dispatcher prints
    # the reader's line itself - once (with the list it leaves out the files the analysis named, see P2-B below)
    assert out.replace("(DOCKER_RUN_INSTALLS_NOT_IN_SBOM)", "").count("DOCKER_RUN_INSTALLS_NOT_IN_SBOM") == 1, out[-2000:]
    assert any(ln.startswith("DOCKER_RUN_INSTALLS_NOT_IN_SBOM: Dockerfile: 1 of 1 RUN instruction(s)")
               for ln in job["static_read"]["lines"]), job["static_read"]
    assert "ECOSYSTEM_NOT_RESOLVED: docker:" in out and "named what it could not put into a part in 1 root(s)" in out


def test_r4_p1_1_analysis_records_dockerfile_installs_in_direct_downloads(tmp_path: Path) -> None:
    repo = _docker_repo(tmp_path / "repo")
    (repo / "docker").mkdir()
    (repo / "docker" / "worker.Dockerfile").write_text("FROM alpine:3.20\nRUN apk add --no-cache zlib\n",
                                                        encoding="utf-8")
    analysis = analyze_ci_build.analyze_repo(repo)
    review = analysis["install_commands"]
    assert review["dockerfiles"] == 2 and review["dockerfiles_read"] == 2 and review["run_instructions"] == 6, review
    assert len(review["entries"]) == 9 and review["unreadable"] == [], review
    assert "Dockerfile:5 curl | sh" in analysis["direct_downloads"], analysis["direct_downloads"]
    assert "docker/worker.Dockerfile:2 apk add" in analysis["direct_downloads"], analysis["direct_downloads"]
    # no containment root is left behind for later reads in the same process
    assert rs._CONTAINMENT_ROOT == []


# ---------------------------------------------------------------------------------------------------------------------
# P1-2: a Makefile that takes its link line from an included file was "nothing to declare". include / -include /
# sinclude are followed (relative to the Makefile's folder - make's working directory -, inside the repository, once
# each, depth limit); what cannot be followed is named and blocks "nothing to declare".
# ---------------------------------------------------------------------------------------------------------------------

def _make_repo(root: Path) -> Path:
    """core/src/Makefile includes ../config.mk; config.mk links libraries on a continued line and includes ../../VERSION
    (relative to core/src, make's working directory: the repository's VERSION)."""
    (root / "core" / "src").mkdir(parents=True)
    (root / "VERSION").write_text("APP_VERSION := 1.2.3\n", encoding="utf-8")
    (root / "core" / "config.mk").write_text("\n".join([
        "-include ../../VERSION",
        "APP_LIBS := -lm",
        "",
        "APP_LIBS := $(APP_LIBS) -L../lib " + BS,
        "\t-lacmeproto -lssl -lpthread " + BS,
        "\t-lwebsockets",
        "",
    ]), encoding="utf-8")
    (root / "core" / "src" / "Makefile").write_text(
        "include ../config.mk\n\napp: main.o\n\t$(CC) -o app main.o $(APP_LIBS)\n", encoding="utf-8")
    (root / "core" / "src" / "main.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
    return root


def _read_make(repo: Path, rel: str) -> dict:
    rs.set_containment_root(repo)
    try:
        return rs.read_makefile(repo / rel, rel)
    finally:
        rs.set_containment_root(None)


def test_r4_p1_2_included_link_line_is_read_with_its_own_location(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "repo")
    rep = _read_make(repo, "core/src/Makefile")
    got = [(lib["name"], lib["file"], lib["line"]) for lib in rep["libraries"]]
    assert got == [("acmeproto", "core/config.mk", 4), ("ssl", "core/config.mk", 4),
                   ("websockets", "core/config.mk", 4)], got   # -lm and -lpthread are system libraries
    assert [(i["target"], i["status"]) for i in rep["includes"]] == [("core/config.mk", "read"), ("VERSION", "read")]
    assert rep["unreadable"] == [], rep
    comps = rs.make_components([rep])
    loc = {c["name"]: c["evidence"]["occurrences"][0]["location"] for c in comps}
    assert loc == {"acmeproto": "core/config.mk", "ssl": "core/config.mk", "websockets": "core/config.mk"}, loc
    line = rs.make_report_line(rep)
    assert line == ("MAKE_DECLARED_STATIC: core/src/Makefile: 3 library reference(s) read statically "
                    "(includes followed: 2 of 2)"), line


def test_r4_p1_2_include_that_cannot_be_followed_is_named_and_blocks_nothing_to_declare(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "sub").mkdir(parents=True)
    (tmp_path / "outside.mk").write_text("LIBS = -lsecretlib\n", encoding="utf-8")
    (repo / "sub" / "Makefile").write_text("\n".join([
        "include missing.mk",
        "include ../../outside.mk",
        "include $(UNSET_DIR)/rules.mk",
        "CFG := more.mk",
        "include $(CFG)",
        "app: main.o",
        "\t$(CC) -o app main.o",
        "",
    ]), encoding="utf-8")
    (repo / "sub" / "more.mk").write_text("include Makefile\n", encoding="utf-8")  # a cycle ends here
    rep = _read_make(repo, "sub/Makefile")
    bad = [(b["line"], b["text"], b["why"]) for b in rep["unreadable"]]
    assert bad == [(1, "include missing.mk", "file not found"),
                   (2, "include ../../outside.mk", "not read: outside the repository"),
                   (3, "include $(UNSET_DIR)/rules.mk", "unresolved make variable")], bad
    assert [(i["target"], i["status"]) for i in rep["includes"] if i["status"] in ("read", "already read")] == [
        ("sub/more.mk", "read"), ("sub/Makefile", "already read")], rep["includes"]
    assert "secretlib" not in json.dumps(rep), rep
    assert rs.make_report_line(rep).endswith(
        "; 3 not followed: line 1 include missing.mk (file not found); line 2 include ../../outside.mk (not read: "
        "outside the repository); line 3 include $(UNSET_DIR)/rules.mk (unresolved make variable)"), rep
    # the dispatcher: read, nothing in the part, but open includes - no "nothing to declare"
    (repo / "sub" / "main.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
    (repo / "packages.config").write_text('<?xml version="1.0"?><packages><package id="Newtonsoft.Json" '
                                          'version="13.0.3" /></packages>', encoding="utf-8")
    rc, data, out = rp1._dispatch(SCRIPTS_DIR, repo, tmp_path, "make_open", "--auto-static-readers")
    jobs = [j for j in data.get("jobs", []) if j.get("ecosystem") == "cpp_make"]
    assert len(jobs) == 1 and jobs[0]["status"] == "tool_unavailable", (jobs, out[-3000:])
    assert len(jobs[0]["static_open"]) == 3 and "STATIC_NOTHING_TO_DECLARE" not in out, (jobs, out[-3000:])


def test_r4_p1_2_generated_dependency_files_do_not_block_nothing_to_declare(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Makefile").write_text("\n".join([
        "OBJS := main.o util.o",
        "DEPS := $(OBJS:.o=.d)",
        "app: $(OBJS)",
        "\t$(CC) -o app $(OBJS)",
        "-include $(DEPS)",
        "-include $(OBJS:.o=.d)",
        "sinclude main.d",
        "",
    ]), encoding="utf-8")
    (repo / "main.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
    rep = _read_make(repo, "Makefile")
    assert rep["unreadable"] == [] and [i["status"] for i in rep["includes"]] == ["dependency files"] * 3, rep
    assert rs.make_report_line(rep).endswith("(includes followed: 0 of 0; 3 optional include(s) of generated "
                                             "dependency files not read)"), rep
    (repo / "packages.config").write_text('<?xml version="1.0"?><packages><package id="Newtonsoft.Json" '
                                          'version="13.0.3" /></packages>', encoding="utf-8")
    rc, data, out = rp1._dispatch(SCRIPTS_DIR, repo, tmp_path, "make_dep", "--auto-static-readers")
    jobs = [j for j in data.get("jobs", []) if j.get("ecosystem") == "cpp_make"]
    assert jobs and all(j["status"] == "nothing_to_declare" for j in jobs), (jobs, out[-3000:])


def test_r4_p1_2_dispatcher_completes_the_part_from_the_included_file(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "repo")
    rc, data, out = rp1._dispatch(SCRIPTS_DIR, repo, tmp_path, "make_inc", "--auto-static-readers")
    jobs = [j for j in data.get("jobs", []) if j.get("ecosystem") == "cpp_make"]
    assert len(jobs) == 1 and jobs[0]["status"] == "completed" and jobs[0]["component_count"] == 3, (jobs, out[-3000:])
    assert "STATIC_NOTHING_TO_DECLARE" not in out, out[-3000:]
    assert "MAKE_DECLARED_STATIC: core/src/Makefile: 3 library reference(s) read statically (includes followed: 2 of 2)" \
        in out, out[-3000:]


def test_r4_p1_2_include_depth_is_bounded(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Makefile").write_text("include l1.mk\n", encoding="utf-8")
    for i in range(1, rs.MAKE_INCLUDE_DEPTH_MAX + 2):
        (repo / f"l{i}.mk").write_text(f"include l{i + 1}.mk\nLIBS += -llevel{i}\n", encoding="utf-8")
    rep = _read_make(repo, "Makefile")
    assert [b["why"] for b in rep["unreadable"]] == [
        f"include depth limit {rs.MAKE_INCLUDE_DEPTH_MAX}; in l{rs.MAKE_INCLUDE_DEPTH_MAX}.mk"], rep["unreadable"]
    assert len(rep["libraries"]) == rs.MAKE_INCLUDE_DEPTH_MAX, rep["libraries"]


# ---------------------------------------------------------------------------------------------------------------------
# P1-3: in a "code" repository scripts whose language no package manifest covers, and installs in shell scripts, were
# not named. SCRIPT_SOURCES_OUTSIDE_MANIFEST_ROOTS (N of M script files, by extension, .go without go.mod counts) and
# SCRIPT_INSTALLS_NOT_IN_SBOM (the command reader of P1-1 on .sh/.ps1/.bat files).
# ---------------------------------------------------------------------------------------------------------------------

def _guide_repo(root: Path) -> Path:
    """A developer guide: a TypeScript sample with package.json, Python samples and a Go file without manifests, one
    Python tool with its own requirements.txt, a start script that installs packages."""
    for d in ("samples/ts-events", "samples/py-devices", "samples/py-events", "samples/go-events", "tools/report",
              "startup"):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / "README.md").write_text("# Guide\n", encoding="utf-8")
    (root / "samples/ts-events/package.json").write_text('{"name": "ts-events", "dependencies": {"left-pad": "1.3.0"}}',
                                                         encoding="utf-8")
    (root / "samples/ts-events/index.ts").write_text("import pad from 'left-pad';\n", encoding="utf-8")
    (root / "samples/py-devices/devices.py").write_text("import requests\nimport jwt\n", encoding="utf-8")
    (root / "samples/py-events/events.py").write_text("import requests\n", encoding="utf-8")
    (root / "samples/go-events/hello.go").write_text('package main\nimport "fmt"\nfunc main() { fmt.Println() }\n',
                                                     encoding="utf-8")
    (root / "tools/report/requirements.txt").write_text("jinja2==3.1.4\n", encoding="utf-8")
    (root / "tools/report/sub").mkdir()
    (root / "tools/report/sub/render.py").write_text("import jinja2\n", encoding="utf-8")
    (root / "startup/startup.sh").write_text("\n".join([
        "#!/bin/sh",
        "# npm install commented-out-pkg@9",
        "npm install --prefix /data acme-flow-node@1.2.3 " + BS,
        "    acme-dashboard@0.9.0 && pip install paho-mqtt",
        "exec flow-server",
        "",
    ]), encoding="utf-8")
    (root / "startup/clean.sh").write_text("#!/bin/sh\nrm -rf /tmp/x\n", encoding="utf-8")
    # cmd ignores the whole REM line, also what follows a '&' (the command reader alone would split there)
    (root / "startup/setup.bat").write_bytes(b"REM pip install not-this & pip install nor-this\r\n"
                                             b"pip install winpkg==1.0\r\n")
    (root / "startup/setup.ps1").write_text("choco install -y " + chr(96) + "\n    acme-tool\n", encoding="utf-8")
    return root


def test_r4_p1_3_scripts_outside_manifest_roots_are_counted_in_a_code_repository(
        tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = _guide_repo(tmp_path / "repo")
    analysis = analyze_ci_build.analyze_repo(repo)
    assert analysis["repo_kind"] == "code", analysis["repo_kind"]   # a .go file is compiled-language source
    assert "script_sources_without_manifest" not in analysis
    rec = analysis["script_sources_outside_manifest_roots"]
    assert (rec["files"], rec["script_files"]) == (3, 5), rec      # index.ts and tools/report/sub/render.py covered
    assert rec["by_extension"] == {".go": 1, ".py": 2}, rec
    assert rec["examples"] == ["samples/go-events/hello.go", "samples/py-devices/devices.py",
                               "samples/py-events/events.py"], rec
    assert rec["manifest_dirs"] == {"javascript": 1, "python": 1}, rec
    assert analyze_ci_build.main(["--repo-root", str(repo), "--out-json", str(tmp_path / "a.json")]) == 0
    text = capsys.readouterr()
    lines = [ln for ln in (text.out + text.err).splitlines()
             if ln.startswith("SCRIPT_SOURCES_OUTSIDE_MANIFEST_ROOTS: ")]
    assert lines == ["SCRIPT_SOURCES_OUTSIDE_MANIFEST_ROOTS: 3 of 5 script file(s) seen have no package manifest of "
                     "their language in their folder or above (.go: 1, .py: 2; e.g. samples/go-events/hello.go, "
                     "samples/py-devices/devices.py, samples/py-events/events.py) - counted by extension only, imports "
                     "are not read: the packages these files may import are not in the SBOM; declare them in a "
                     "manifest (declared_components) or add a package manifest the kit reads next to them"], lines


def test_r4_p1_3_shell_script_installs_are_named(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = _guide_repo(tmp_path / "repo")
    analysis = analyze_ci_build.analyze_repo(repo)
    review = analysis["install_commands"]
    assert (review["scripts"], review["scripts_read"]) == (4, 4), review
    got = [(e["file"], e["line"], e["tool"], e["packages"]) for e in review["entries"]]
    assert got == [
        ("startup/setup.bat", 2, "pip install", ["winpkg==1.0"]),
        ("startup/setup.ps1", 1, "choco install", ["acme-tool"]),
        ("startup/startup.sh", 3, "npm install", ["acme-flow-node@1.2.3", "acme-dashboard@0.9.0"]),
        ("startup/startup.sh", 3, "pip install", ["paho-mqtt"]),
    ], got
    assert "startup/startup.sh:3 npm install" in analysis["direct_downloads"], analysis["direct_downloads"]
    assert analyze_ci_build.main(["--repo-root", str(repo), "--out-json", str(tmp_path / "a.json")]) == 0
    text = capsys.readouterr()
    line = next(ln for ln in (text.out + text.err).splitlines() if ln.startswith("SCRIPT_INSTALLS_NOT_IN_SBOM: "))
    assert line.startswith("SCRIPT_INSTALLS_NOT_IN_SBOM: 3 of 4 script file(s) seen install or fetch software "
                           "(4 command(s)): startup/setup.bat:2 pip install winpkg==1.0; "), line
    assert "not resolved and not in the SBOM" in line, line


def test_r4_p1_3_the_git_filter_is_asked_once_per_file_in_a_code_repository(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _guide_repo(tmp_path / "repo")
    calls: list[str] = []

    def fake_filter(_root: Path):
        return (lambda rel: calls.append(rel) or rel in ("samples/py-events/events.py", "startup/clean.sh")), "compared"
    monkeypatch.setattr(analyze_ci_build, "_git_ignored_filter", fake_filter)
    analysis = analyze_ci_build.analyze_repo(repo)
    assert sorted(calls) == sorted(set(calls)) and len(calls) == analysis["repository_files_seen"], calls
    rec = analysis["script_sources_outside_manifest_roots"]
    assert (rec["files"], rec["script_files"], rec["git_ignored_scripts_not_counted"]) == (2, 4, 1), rec
    assert analysis["install_commands"]["scripts"] == 3, analysis["install_commands"]


# ---------------------------------------------------------------------------------------------------------------------
# P2-1: mosquitto and uthash headers are detected; third-party notice files are named (never read)
# ---------------------------------------------------------------------------------------------------------------------

def test_r4_p2_1_mosquitto_and_uthash_headers_and_notice_files(tmp_path: Path,
                                                               capsys: pytest.CaptureFixture[str]) -> None:
    import detect_vendored_headers as dvh  # noqa: PLC0415

    repo = tmp_path / "repo"
    (repo / "mq" / "lib").mkdir(parents=True)
    (repo / "mq" / "src").mkdir(parents=True)
    (repo / "mq" / "lib" / "mosquitto.h").write_text(
        "#define LIBMOSQUITTO_MAJOR 1\n#define LIBMOSQUITTO_MINOR 3\n#define LIBMOSQUITTO_REVISION 5\n",
        encoding="utf-8")
    (repo / "mq" / "src" / "uthash.h").write_text("#define UTHASH_VERSION 1.9.8\n", encoding="utf-8")
    (repo / "LICENSE-third-party").write_text("acme-json 2.0 (MIT)\n", encoding="utf-8")
    (repo / "docs").mkdir()
    (repo / "docs" / "THIRD-PARTY-NOTICES.txt").write_text("x\n", encoding="utf-8")
    (repo / "notice_board.md").write_text("not a notice file\n", encoding="utf-8")
    result = dvh.scan_vendored_headers(repo)
    got = sorted((d["library"], d["version"], d["license"]) for d in result["detections"])
    assert got == [("mosquitto", "1.3.5", "NOASSERTION"), ("uthash", "1.9.8", "NOASSERTION")], got
    assert result["third_party_notices"] == ["LICENSE-third-party", "docs/THIRD-PARTY-NOTICES.txt"], result
    line = dvh.third_party_notices_line(result)
    assert line.startswith("THIRD_PARTY_NOTICES_NOT_READ: 2 of 5 file(s) checked are named like a third-party notice "
                           "(LICENSE-third-party, docs/THIRD-PARTY-NOTICES.txt): the kit does not read them"), line
    cdx = dvh.to_cyclonedx(result)
    assert all(c["licenses"] == [{"license": {"name": "NOASSERTION"}}] for c in cdx["components"]), cdx["components"]
    assert dvh.third_party_notices_line({"third_party_notices": []}) is None
    assert dvh.main(["--repo-root", str(repo), "--out-json", str(tmp_path / "vh.json")]) == 0
    assert line in capsys.readouterr().out


# ---------------------------------------------------------------------------------------------------------------------
# P2-3: extras, optional dependencies and development groups of Python manifests are read with their scope
# ---------------------------------------------------------------------------------------------------------------------

def test_r4_p2_3_python_optional_and_development_dependencies_are_read_with_scope(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "a").mkdir(parents=True)
    (repo / "b").mkdir()
    (repo / "c").mkdir()
    (repo / "a" / "setup.py").write_text(
        "from setuptools import setup\nsetup(name='a', install_requires=['requests>=2'], "
        "extras_require={'yaml': ['pyyaml==6.0.1'], 'all': ['requests', 'rich']})\n", encoding="utf-8")
    (repo / "b" / "setup.cfg").write_text(
        "[metadata]\nname = b\n[options]\ninstall_requires =\n    click\n[options.extras_require]\n"
        "color =\n    colorama==0.4.6\n", encoding="utf-8")
    (repo / "c" / "pyproject.toml").write_text("\n".join([
        "[project]",
        'name = "c"',
        'dependencies = ["attrs"]',
        "[project.optional-dependencies]",
        'docs = ["sphinx==7.0.0", "attrs"]',
        "[dependency-groups]",
        'test = ["pytest==8.0.0", {include-group = "lint"}]',
        "[tool.poetry.dependencies]",
        'python = "^3.9"',
        'toml = {version = "^0.10", optional = true}',
        "[tool.poetry.dev-dependencies]",
        'black = "24.1.0"',
        "[tool.poetry.group.lint.dependencies]",
        'ruff = "0.3.0"',
        "",
    ]), encoding="utf-8")
    res = rs.scan_static_python_manifests(repo)
    scope = {c["name"]: c.get("scope") for c in res["components"]}
    assert scope == {"requests": "required", "pyyaml": "optional", "rich": "optional", "click": "required",
                     "colorama": "optional", "attrs": "required", "sphinx": "optional", "pytest": "excluded",
                     "toml": "optional", "black": "excluded", "ruff": "excluded"}, scope
    bad = [b for r in res["reports"] for b in r.get("unreadable") or []]
    assert [b["kind"] for b in bad] == ["pyproject.dependency-groups[test]"], bad


def test_r4_p2_3_strongest_scope_wins_across_occurrences() -> None:
    comps = rs.python_components([
        {"file": "x/setup.py", "dependencies": [
            {"name": "lib", "version": "unknown", "declared_spec": "", "kind": "tests_require", "line": 1,
             "scope": "excluded"},
            {"name": "lib", "version": "unknown", "declared_spec": "", "kind": "extras_require[x]", "line": 1,
             "scope": "optional"},
            {"name": "other", "version": "unknown", "declared_spec": "", "kind": "extras_require[x]", "line": 1,
             "scope": "optional"},
            {"name": "other", "version": "unknown", "declared_spec": "", "kind": "install_requires", "line": 1,
             "scope": "required"},
            {"name": "other", "version": "unknown", "declared_spec": "", "kind": "tests_require", "line": 1,
             "scope": "excluded"},
        ]}])
    assert {c["name"]: c.get("scope") for c in comps} == {"lib": "optional", "other": "required"}, comps


# ---------------------------------------------------------------------------------------------------------------------
# P2-4: base images of builder stages are no runtime image (scope excluded, sbomkit:docker:stage=builder)
# ---------------------------------------------------------------------------------------------------------------------

def test_r4_p2_4_builder_stages_are_excluded_and_marked(tmp_path: Path) -> None:
    repo = _docker_repo(tmp_path / "repo", "\n".join([
        "FROM golang:1.22 AS build",
        "RUN go build -o /app .",
        "FROM node:20 AS assets",
        "FROM debian:12-slim AS base",
        "FROM base AS final",
        "COPY --from=build /app /app",
        "",
    ]))
    rep = rs.read_dockerfile(repo / "Dockerfile", "Dockerfile")
    assert [(i["image"], i["stage"]) for i in rep["images"]] == [
        ("golang", "builder"), ("node", "builder"), ("debian", "runtime")], rep["images"]
    comps = {c["name"]: c for c in rs.docker_components([rep])}
    assert comps["golang"]["scope"] == "excluded" and comps["node"]["scope"] == "excluded"
    assert {"name": "sbomkit:docker:stage", "value": "builder"} in comps["golang"]["properties"]
    assert "scope" not in comps["debian"] and not any(p["name"] == "sbomkit:docker:stage"
                                                      for p in comps["debian"]["properties"]), comps["debian"]
    # the same image as builder and as runtime base: required (no scope), the mark goes
    both = _docker_repo(tmp_path / "repo2", "FROM alpine:3.20 AS tools\nFROM alpine:3.20\n")
    rep2 = rs.read_dockerfile(both / "Dockerfile", "Dockerfile")
    comp = rs.docker_components([rep2])[0]
    assert "scope" not in comp and not any(p["name"] == "sbomkit:docker:stage" for p in comp["properties"]), comp
    # one FROM: the runtime image, as before
    single = _docker_repo(tmp_path / "repo3", "FROM alpine:3.20\n")
    assert rs.read_dockerfile(single / "Dockerfile", "Dockerfile")["images"][0]["stage"] == "runtime"
    # the reader's line counts the builder stages
    rc, summary = rs.run("docker", [repo / "Dockerfile"], repo, tmp_path / "part.json", None)
    assert rc == 0 and summary["lines"][0] == (
        "DOCKER_DECLARED_STATIC: Dockerfile: 3 base image(s) read statically (2 of them in builder stage(s): scope "
        "excluded, sbomkit:docker:stage=builder)"), summary["lines"]


# ---------------------------------------------------------------------------------------------------------------------
# P2-7: 'unknown' and 'UNKNOWN' are one version for the merge key (a duplicate component before)
# ---------------------------------------------------------------------------------------------------------------------

def test_r4_p2_7_unknown_version_spellings_merge_into_one_component() -> None:
    import merge_sboms as ms  # noqa: PLC0415

    def part(version: str, name: str) -> dict:
        return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "metadata": {"component": {"type": "application", "name": name, "bom-ref": f"root-{name}"}},
                "components": [{"type": "library", "bom-ref": f"junit-{name}", "name": "junit",
                                "group": "junit", "version": version, "purl": "pkg:maven/junit/junit"},
                               {"type": "library", "bom-ref": f"rc-{name}", "name": "lib",
                                "version": "1.0-RC1" if name == "a" else "1.0-rc1", "purl": "pkg:generic/lib"}],
                "dependencies": []}
    merged = ms.merge_cyclonedx_boms([part("unknown", "a"), part("UNKNOWN", "b")], product_name="prod",
                                     product_version="1")
    junit = [c for c in merged["components"] if c.get("name") == "junit"]
    assert len(junit) == 1, junit
    assert len([c for c in merged["components"] if c.get("name") == "lib"]) == 2, merged["components"]
    # only the spelling of 'unknown' is folded: other versions keep their case (the key is unchanged for them)
    assert ms._component_key({"purl": "pkg:generic/lib", "version": "1.0-RC1"}) != \
        ms._component_key({"purl": "pkg:generic/lib", "version": "1.0-rc1"})
    assert ms._component_key({"purl": "pkg:maven/junit/junit", "version": "UNKNOWN"}) == \
        ms._component_key({"purl": "pkg:maven/junit/junit", "version": "unknown"})


# ---------------------------------------------------------------------------------------------------------------------
# P2-2 / P3-7: git-ignored scripts are "not tracked by git", not "not part of the repository"; those in folders the
# scans keep (GIT_IGNORED_DIR_KEPT) are counted apart and named. A git-ignored file without a script extension is
# never counted as a script. NOTHING_VERIFIED_NEXT_STEPS says when --allow-empty is the wrong way.
# ---------------------------------------------------------------------------------------------------------------------

def test_r4_p2_2_git_ignored_scripts_in_kept_folders_are_named(tmp_path: Path,
                                                                capsys: pytest.CaptureFixture[str]) -> None:
    import test_repo_round3_2026_12_11 as r3  # noqa: PLC0415  (git helpers)

    repo = tmp_path / "repo"
    (repo / "tools").mkdir(parents=True)
    (repo / "README.md").write_text("# Handbook\n", encoding="utf-8")
    (repo / "tools" / "build_site.py").write_text("import os\n", encoding="utf-8")
    (repo / ".gitignore").write_text("site/\nscratch/\nnotes.txt\n", encoding="utf-8")
    (repo / "site" / "js").mkdir(parents=True)
    (repo / "site" / "index.html").write_text("<p>x</p>\n", encoding="utf-8")
    (repo / "site" / "app.js").write_text("console.log(1)\n", encoding="utf-8")
    (repo / "site" / "js" / "search.js").write_text("console.log(2)\n", encoding="utf-8")
    (repo / "scratch").mkdir()
    (repo / "scratch" / "try.py").write_text("import requests\n", encoding="utf-8")
    (repo / "notes.txt").write_text("not a script\n", encoding="utf-8")   # P3-7: ignored, no script extension
    r3._git_repo(repo)
    out = tmp_path / "out"
    assert analyze_ci_build.main(["--repo-root", str(repo), "--out-json", str(out / "a.json"),
                                  "--out-manifest", str(out / "m.json")]) == 0
    text = capsys.readouterr()
    analysis = json.loads((out / "a.json").read_text(encoding="utf-8"))
    rec = analysis["script_sources_without_manifest"]
    assert rec["git_ignored_scripts_not_counted"] == 3, rec          # notes.txt is no script
    assert rec["git_ignored_scripts_by_dir"] == {"scratch": 1, "site": 2, "site/js": 1}, rec
    kept = {e["dir"]: e["action"] for e in analysis["git_ignored_dirs"]["dirs"]}
    assert kept.get("site") == "kept", analysis["git_ignored_dirs"]
    # review of round 4, P3(1): counted is every git-ignored script outside an excluded folder (here: site/)
    assert rec["git_ignored_scripts_in_kept_dirs"] == {"count": 2, "dirs": ["site"], "elsewhere": 0}, rec
    line = next(ln for ln in (text.out + text.err).splitlines() if ln.startswith("SCRIPT_SOURCES_WITHOUT_MANIFEST: "))
    assert line.endswith("; 3 git-ignored script file(s) not counted (not tracked by git; the non-code check skips "
                         "them as well) - 2 of them stay in the scans (not in a git-ignored folder the scans exclude; "
                         "in folder(s) the scans keep, GIT_IGNORED_DIR_KEPT: site): if they are shipped, these scripts "
                         "are part of the product and their imports are not in the SBOM"), line
    assert "not part of the repository" not in line, line


def test_r4_review_p3_1_git_ignored_scripts_outside_excluded_folders_are_all_counted(
        tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Review of round 4, P3(1): a git-ignored script FILE and a git-ignored folder below the top two levels stay in
    the scans as well (E3 excludes only folders of the top two levels) - counted with the kept folders, never only
    those. A script in an excluded folder (scratch/) is not counted."""
    import test_repo_round3_2026_12_11 as r3  # noqa: PLC0415  (git helpers)

    repo = tmp_path / "repo"
    (repo / "tools").mkdir(parents=True)
    (repo / "README.md").write_text("# Handbook\n", encoding="utf-8")
    (repo / "tools" / "build_site.py").write_text("import os\n", encoding="utf-8")
    (repo / ".gitignore").write_text("site/\nscratch/\ntools/gen_*.py\nweb/static/built/\n", encoding="utf-8")
    (repo / "site").mkdir()
    (repo / "site" / "index.html").write_text("<p>x</p>\n", encoding="utf-8")
    (repo / "site" / "app.js").write_text("console.log(1)\n", encoding="utf-8")
    (repo / "scratch").mkdir()
    (repo / "scratch" / "try.py").write_text("import requests\n", encoding="utf-8")
    (repo / "tools" / "gen_local.py").write_text("import yaml\n", encoding="utf-8")
    (repo / "web" / "static" / "built").mkdir(parents=True)
    (repo / "web" / "static" / "page.html").write_text("<p>y</p>\n", encoding="utf-8")
    (repo / "web" / "static" / "built" / "lib.js").write_text("var a = 1;\n", encoding="utf-8")
    r3._git_repo(repo)
    out = tmp_path / "out"
    assert analyze_ci_build.main(["--repo-root", str(repo), "--out-json", str(out / "a.json"),
                                  "--out-manifest", str(out / "m.json")]) == 0
    text = capsys.readouterr()
    analysis = json.loads((out / "a.json").read_text(encoding="utf-8"))
    rec = analysis["script_sources_without_manifest"]
    actions = {e["dir"]: e["action"] for e in analysis["git_ignored_dirs"]["dirs"]}
    assert actions == {"scratch": "excluded", "site": "kept"}, analysis["git_ignored_dirs"]
    assert rec["git_ignored_scripts_not_counted"] == 4, rec
    assert rec["git_ignored_scripts_in_kept_dirs"] == {"count": 3, "dirs": ["site"], "elsewhere": 2}, rec
    line = next(ln for ln in (text.out + text.err).splitlines() if ln.startswith("SCRIPT_SOURCES_WITHOUT_MANIFEST: "))
    assert ("- 3 of them stay in the scans (not in a git-ignored folder the scans exclude; in folder(s) the scans "
            "keep, GIT_IGNORED_DIR_KEPT: site; 2 elsewhere: a git-ignored file or a folder the review does not "
            "list)") in line, line
    # E3 switched off (status not_checked, nothing excluded): every git-ignored script stays in the scans
    off = {"status": "not_checked", "dirs": [], "excluded": []}
    assert analyze_ci_build.git_ignored_scripts_in_kept_dirs(rec, off) == {"count": 4, "dirs": [], "elsewhere": 4}
    # without a review (no auto manifest) nothing is claimed, and the record says why
    none = analyze_ci_build.git_ignored_scripts_in_kept_dirs(rec, None)
    assert none["count"] == 0 and "no review of the git-ignored folders" in none["not_checked"], none


def test_r4_p2_2_next_steps_say_when_allow_empty_is_wrong() -> None:
    import generate_subsystem_sboms as gss  # noqa: PLC0415

    line = gss.nothing_verified_next_steps([], {}, None)
    assert "(2) accept an SBOM without components: --allow-empty / -AllowEmpty (CI: SBOMKIT_ALLOW_EMPTY=1) - only for " \
           "a repository that ships no software" in line, line
    for name in ("SCRIPT_SOURCES_WITHOUT_MANIFEST", "SCRIPT_SOURCES_OUTSIDE_MANIFEST_ROOTS",
                 "SCRIPT_INSTALLS_NOT_IN_SBOM", "DOCKER_RUN_INSTALLS_NOT_IN_SBOM"):
        assert name in line, (name, line)


# ---------------------------------------------------------------------------------------------------------------------
# P3-1: SBOM_STATICALLY_READ names the sources the components come from (it named a fixed list)
# ---------------------------------------------------------------------------------------------------------------------

def test_r4_p3_1_statically_read_note_names_the_real_sources() -> None:
    import enrich_sbom  # noqa: PLC0415
    import test_pilot_k1_k3_k4_k6 as k  # noqa: PLC0415

    def comp(name: str, source: str) -> dict:
        return {"type": "library", "name": name, "version": "1", "bom-ref": f"pkg:generic/{name}@1",
                "purl": f"pkg:generic/{name}@1",
                "properties": [{"name": "sbomkit:source", "value": source}]}
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"component": {"type": "application", "name": "alpha", "bom-ref": "root"}},
           "components": [comp("a", "python-static"), comp("b", "python-static"), comp("c", "docker-static"),
                          comp("d", "java-maven-static")], "dependencies": []}
    notes: list[str] = []
    enrich_sbom.enrich_cyclonedx(bom, k._manifest(name="alpha", version_source="VERSION"), version_override="1.0.0",
                                 notes=notes)
    line = next(n for n in notes if n.startswith("SBOM_STATICALLY_READ: "))
    assert line.startswith("SBOM_STATICALLY_READ: 4 component(s) read statically from a dependency declaration "
                           "(sbomkit:source: docker-static 1, java-maven-static 1, python-static 2): "), line
    assert "conan-recipe-static / cmake-static / nuget-static" not in line, line


# ---------------------------------------------------------------------------------------------------------------------
# P3-2: DISPATCH_RESULT counts every job (nothing_to_declare was missing: "3 of 6 + empty 1" left 2 jobs unnamed)
# ---------------------------------------------------------------------------------------------------------------------

def test_r4_p3_2_dispatch_result_counts_nothing_to_declare(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Makefile").write_text("app: main.o\n\t$(CC) -o app main.o\n", encoding="utf-8")
    (repo / "main.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
    (repo / "packages.config").write_text('<?xml version="1.0"?><packages><package id="Newtonsoft.Json" '
                                          'version="13.0.3" /></packages>', encoding="utf-8")
    rc, data, out = rp1._dispatch(SCRIPTS_DIR, repo, tmp_path, "p32", "--auto-static-readers")
    jobs = data.get("jobs", [])
    line = next(ln for ln in out.splitlines() if ln.startswith("DISPATCH_RESULT: "))
    statuses = sorted(j["status"] for j in jobs)
    assert "nothing_to_declare" in statuses, (statuses, out[-2000:])
    n_ntd = statuses.count("nothing_to_declare")
    assert line.endswith(f" nothing_to_declare={n_ntd}"), line


# ---------------------------------------------------------------------------------------------------------------------
# P3-3: after the audit's exit 2 bash ends with the same closing line as PowerShell
# ---------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("runner", ["bash", "pwsh"])
def test_r4_p3_3_audit_exit_2_ends_with_the_same_line_in_both_shells(tmp_path: Path, runner: str) -> None:
    import test_phase1b_k2_non_code_2026_12_09 as p1b  # noqa: PLC0415
    import test_reviewfix_integration as ri  # noqa: PLC0415

    exe = ri._need(runner)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("# Plug-in\n", encoding="utf-8")
    (repo / "plugin.py").write_text("from hostapp.common import Base\n", encoding="utf-8")
    p = p1b._pipe(runner, exe, repo, tmp_path / "out", auto=True, enable=False)
    text = p.stdout + p.stderr
    assert p.returncode == 2, p1b._o(p)
    assert "FATAL_NOTHING_VERIFIED: 0 of 0 CI/build file(s) audited" in text, p1b._o(p)
    assert text.rstrip().splitlines()[-1] == ("FATAL_NOTHING_VERIFIED: audit_build_findings.py exited with code 2 "
                                              "(nothing verified); pipeline stops with exit 2."), p1b._o(p)
    # delta review of round 4, P3(2): the audit's own FATAL line stays on stderr exactly once (bash: tee while it runs)
    assert p.stderr.count("FATAL_NOTHING_VERIFIED: 0 of 0 CI/build file(s) audited") == 1, p1b._o(p)
    assert "FATAL_NOTHING_VERIFIED: 0 of 0 CI/build file(s) audited" not in p.stdout, p1b._o(p)


# ---------------------------------------------------------------------------------------------------------------------
# P3-4: -luuid is libuuid (a library of its own) unless the Makefile links Windows system libraries
# ---------------------------------------------------------------------------------------------------------------------

def test_r4_p3_4_uuid_is_a_library_except_next_to_windows_libraries(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "linux").mkdir(parents=True)
    (repo / "win").mkdir()
    (repo / "linux" / "Makefile").write_text("LDLIBS = -luuid -lpthread\n", encoding="utf-8")
    (repo / "win" / "Makefile").write_text("LDLIBS = -lws2_32 -luuid -lole32\n", encoding="utf-8")
    assert [lib["name"] for lib in _read_make(repo, "linux/Makefile")["libraries"]] == ["uuid"]
    assert _read_make(repo, "win/Makefile")["libraries"] == []


# ---------------------------------------------------------------------------------------------------------------------
# Review of round 4, P2-1: linear time on hostile input; a logical line over LOGICAL_LINE_MAX is named, never skipped
# silently. The budget is generous (the machine may be busy) but far below the quadratic times measured before
# (a 150 KB line of ')' took 21 s in the Dockerfile reader, a 150 KB '-include $(X):=:=...' 59 s in the Makefile reader).
# ---------------------------------------------------------------------------------------------------------------------

_BUDGET_S = 30.0


def test_r4_review_p2_1_hostile_lines_are_read_in_linear_time(tmp_path: Path) -> None:
    import time

    repo = tmp_path / "repo"
    repo.mkdir()
    near = 60_000  # just below the bound: every line is really read
    (repo / "Dockerfile").write_text("FROM alpine:3.20\n" + "\n".join(["RUN echo " + ")" * near] * 30) + "\n",
                                     encoding="utf-8")
    start = time.perf_counter()
    rep = rs.read_dockerfile(repo / "Dockerfile", "Dockerfile")
    docker_s = time.perf_counter() - start
    assert rep["run_instructions"] == 30 and rep["unreadable"] == [], rep["unreadable"][:1]
    (repo / "Makefile").write_text("\n".join(["-include $(X)" + ":=" * (near // 2)] * 10) + "\n", encoding="utf-8")
    start = time.perf_counter()
    mk = _read_make(repo, "Makefile")
    make_s = time.perf_counter() - start
    assert len(mk["unreadable"]) == 10 and mk["unreadable"][0]["why"] == "unresolved make variable", mk["unreadable"][:1]
    assert docker_s < _BUDGET_S and make_s < _BUDGET_S, (docker_s, make_s)


def test_r4_review_p2_1_too_long_logical_lines_are_named_and_block_nothing_to_declare(tmp_path: Path) -> None:
    long_tail = "x" * (rs.LOGICAL_LINE_MAX + 10)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Dockerfile").write_text("FROM scratch\nRUN apt-get install " + long_tail + "\n", encoding="utf-8")
    rep = rs.read_dockerfile(repo / "Dockerfile", "Dockerfile")
    assert [(b["kind"], b["line"], b["why"]) for b in rep["unreadable"]] == [
        ("RUN", 2, rs.LOGICAL_LINE_TOO_LONG)], rep["unreadable"]
    assert rep["run_instructions"] == 1 and rep["run_installs"] == [], rep
    (repo / "Makefile").write_text("LIBS = -lfoo " + long_tail + "\n", encoding="utf-8")
    mk = _read_make(repo, "Makefile")
    assert [(b["kind"], b["why"]) for b in mk["unreadable"]] == [("line", rs.LOGICAL_LINE_TOO_LONG)] \
        and mk["libraries"] == [], mk
    (repo / "run.sh").write_text("#!/bin/sh\npip install " + long_tail + "\npip install short-pkg\n", encoding="utf-8")
    review = analyze_ci_build.install_commands_review(repo, ["Dockerfile", "Makefile", "run.sh"])
    assert f"run.sh:2 ({rs.LOGICAL_LINE_TOO_LONG})" in review["unreadable"], review["unreadable"]
    assert [(e["file"], e["packages"]) for e in review["entries"] if e["instruction"] == "script"] == [
        ("run.sh", ["short-pkg"])], review["entries"]
    line = analyze_ci_build.script_installs_line(review)
    assert f"1 line(s) not read: run.sh:2 ({rs.LOGICAL_LINE_TOO_LONG})" in line, line
    # the dispatcher: an instruction too long to read is an open item, no "nothing to declare"
    from generate_subsystem_sboms import static_open_items  # noqa: PLC0415
    shown = rs._short("RUN apt-get install " + long_tail, 80)
    assert static_open_items({"files": [rep]}) == [f"Dockerfile: RUN line 2 {shown} ({rs.LOGICAL_LINE_TOO_LONG})"], rep


# ---------------------------------------------------------------------------------------------------------------------
# Review of round 4, P2-2: a -l library built in this repository is first-party - no component, named
# ---------------------------------------------------------------------------------------------------------------------

def _own_lib_repo(root: Path, *, archive: bool, target: bool) -> Path:
    """app/src/Makefile links -lownlib from -L$(LIBDIR) (=../../ownlib) next to a foreign -lzstd."""
    (root / "app" / "src").mkdir(parents=True)
    (root / "ownlib").mkdir()
    if archive:
        (root / "ownlib" / "libownlib.a").write_bytes(b"!<arch>\n")
    (root / "ownlib" / "makefile").write_text(
        ("all: libownlib.a\nlibownlib.a: a.o\n\tar rcs libownlib.a a.o\n" if target else "all:\n\t@true\n"),
        encoding="utf-8")
    (root / "app" / "src" / "Makefile").write_text(
        "LIBDIR = ../../ownlib\nLDLIBS = -L$(LIBDIR) -lownlib -lzstd\napp: main.o\n\t$(CC) -o app main.o $(LDLIBS)\n",
        encoding="utf-8")
    return root


def test_r4_review_p2_2_library_built_here_is_first_party(tmp_path: Path) -> None:
    repo = _own_lib_repo(tmp_path / "repo", archive=False, target=True)
    rep = _read_make(repo, "app/src/Makefile")
    own = {lib["name"]: lib.get("first_party") for lib in rep["libraries"]}
    want = "make target lib" + "ownlib.* in ownlib/makefile:2"
    assert own == {"ownlib": want, "zstd": None}, own
    assert [c["name"] for c in rs.make_components([rep])] == ["zstd"]
    assert rs.make_report_line(rep).endswith(
        f"; first-party library, built in this repository: 1 of 2 -l entries (ownlib: {want}) - no component"), rep
    assert rs.make_origin_warning(rep) is None and rs.make_built_here_warning(rep) is None
    assert "_library_dir_paths" not in rep and "_library_target_rules" not in rep, rep
    assert rep["library_dirs"] == ["ownlib"], rep


# Delta review of round 4, P1: a library FILE is no evidence; a target that builds third-party code keeps the component


def _components(rep: dict) -> dict[str, list[str]]:
    """{component name: values of sbomkit:make:built_in_repository}"""
    return {c["name"]: [p["value"] for p in c["properties"] if p["name"] == rs.MAKE_BUILT_IN_REPOSITORY_PROPERTY]
            for c in rs.make_components([rep])}


def test_r4_delta_p1_library_files_in_the_link_folder_are_no_evidence(tmp_path: Path) -> None:
    repo = _own_lib_repo(tmp_path / "repo", archive=True, target=False)          # ownlib/libownlib.a, no target
    (repo / "third_party" / "openssl" / "lib").mkdir(parents=True)
    for name in ("libssl.a", "libcrypto.a"):
        (repo / "third_party" / "openssl" / "lib" / name).write_bytes(b"!<arch>\n")
    (repo / "build").mkdir()
    (repo / "build" / "libcurl.so.4").write_bytes(b"\x7fELF")
    (repo / "svc").mkdir()
    (repo / "svc" / "Makefile").write_text(
        "LDLIBS = -L../third_party/openssl/lib -lssl -lcrypto -L../build -lcurl\napp: main.o\n"
        "\t$(CC) -o app main.o $(LDLIBS)\n", encoding="utf-8")
    for rel, names in (("app/src/Makefile", ["ownlib", "zstd"]), ("svc/Makefile", ["ssl", "crypto", "curl"])):
        rep = _read_make(repo, rel)
        assert [lib.get("first_party") for lib in rep["libraries"]] == [None] * len(names), rep["libraries"]
        assert _components(rep) == {n: [] for n in names}, rep
        assert "first-party" not in rs.make_report_line(rep), rep
        assert rs.make_built_here_warning(rep) is None and rs.make_origin_warning(rep) is None


def test_r4_delta_p1_a_target_that_builds_third_party_code_keeps_the_component(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "third_party" / "zlib").mkdir(parents=True)
    (repo / "third_party" / "zlib" / "Makefile").write_text("libz.a: adler32.o\n\tar rcs libz.a adler32.o\n",
                                                            encoding="utf-8")
    (repo / "libs" / "png").mkdir(parents=True)
    (repo / "libs" / "png" / "LICENSE").write_text("PNG Reference Library License\n", encoding="utf-8")
    (repo / "libs" / "png" / "Makefile").write_text("libpng.a: png.o\n\tar rcs libpng.a png.o\n", encoding="utf-8")
    (repo / "LICENSE").write_text("the repository's own license\n", encoding="utf-8")
    (repo / "Makefile").write_text("\n".join([
        "libwebsockets.a:",
        "\t$(MAKE) -C Vendor/libwebsockets && cp Vendor/libwebsockets/libwebsockets.a .",
        "libmqtt.so.1: mqtt.o",
        "\tcd ext/mqtt && $(MAKE)",
        "app: main.o",
        "\t$(CC) -o app main.o -L. -L third_party/zlib -L libs/png -lwebsockets -lz -lpng -lmqtt",
        "",
    ]), encoding="utf-8")
    (repo / "ext" / "mqtt").mkdir(parents=True)
    (repo / "ext" / "mqtt" / "COPYING.txt").write_text("EPL\n", encoding="utf-8")
    rep = _read_make(repo, "Makefile")
    assert [lib.get("first_party") for lib in rep["libraries"]] == [None] * 4, rep["libraries"]
    comps = _components(rep)
    assert sorted(comps) == ["mqtt", "png", "websockets", "z"], comps     # never 0 components, never first-party
    assert comps["websockets"] == ["make target libwebsockets.* in Makefile:1; may be third-party code: folder part "
                                   "'Vendor' in Vendor/libwebsockets"], comps
    assert comps["z"] == ["make target libz.* in third_party/zlib/Makefile:1; may be third-party code: folder part "
                          "'third_party' in third_party/zlib"], comps
    assert comps["png"] == ["make target libpng.* in libs/png/Makefile:1; may be third-party code: license file of "
                            "its own: libs/png/LICENSE"], comps
    assert comps["mqtt"] == ["make target libmqtt.* in Makefile:3; may be third-party code: license file of its "
                             "own: ext/mqtt/COPYING.txt"], comps
    warn = rs.make_built_here_warning(rep)
    assert warn is not None and warn.startswith(
        "WARNING: MAKE_LIBRARY_ORIGIN_UNDECIDED: Makefile: 4 of 4 -l entries kept as components although a make "
        "target in this repository builds them (websockets: make target"), warn
    assert warn.endswith("(property sbomkit:make:built_in_repository); if it is code of your own, exclude it in the "
                         "manifest (excluded_dependencies)"), warn
    # the dispatcher: the job has a part with components - no "nothing to declare"
    (repo / "main.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
    (repo / "packages.config").write_text('<?xml version="1.0"?><packages><package id="Newtonsoft.Json" '
                                          'version="13.0.3" /></packages>', encoding="utf-8")
    _rc, data, out = rp1._dispatch(SCRIPTS_DIR, repo, tmp_path, "make_tp", "--auto-static-readers")
    jobs = [j for j in data.get("jobs", []) if j.get("ecosystem") == "cpp_make"]
    assert len(jobs) == 1 and jobs[0]["status"] != "nothing_to_declare", (jobs, out[-3000:])
    assert "WARNING: MAKE_LIBRARY_ORIGIN_UNDECIDED: Makefile: 4 of 4 -l entries kept as components although a make " \
           "target" in out, out[-3000:]


def test_r4_delta_p1_own_library_with_a_license_only_at_the_root_stays_first_party(tmp_path: Path) -> None:
    """The layout of a broker-like repository: src/corelib/makefile builds libcorelib.a, src/app/src/Makefile takes
    its link line from ../config.mk (-L${CORELIB_DIR}); the root has LICENSE and LICENSE-third-party, the vendored
    src/app has a license of its own - none of them is in the folder of the target or above it below the root."""
    repo = tmp_path / "repo"
    (repo / "src" / "corelib").mkdir(parents=True)
    (repo / "src" / "app" / "src").mkdir(parents=True)
    (repo / "LICENSE").write_text("own\n", encoding="utf-8")
    (repo / "LICENSE-third-party").write_text("list\n", encoding="utf-8")
    (repo / "src" / "app" / "LICENSE.txt").write_text("vendored\n", encoding="utf-8")
    (repo / "src" / "corelib" / "makefile").write_text(
        "all: libcorelib.a\nlibcorelib.a: $(OBJS) $(USER_OBJS)\n\tar rcs libcorelib.a $(OBJS) $(USER_OBJS)\n",
        encoding="utf-8")
    (repo / "src" / "app" / "config.mk").write_text("CORELIB_DIR := ../../corelib\n"
                                                    "LIBS := -L${CORELIB_DIR} -lcorelib -lssl\n", encoding="utf-8")
    (repo / "src" / "app" / "src" / "Makefile").write_text(
        "include ../config.mk\napp: main.o\n\t$(CC) -o app main.o $(LIBS)\n", encoding="utf-8")
    rep = _read_make(repo, "src/app/src/Makefile")
    assert {lib["name"]: lib.get("first_party") for lib in rep["libraries"]} == {
        "corelib": "make target libcorelib.* in src/corelib/makefile:2", "ssl": None}, rep["libraries"]
    assert _components(rep) == {"ssl": []}, rep
    # the same layout with a license file in the library's own folder: a component again
    (repo / "src" / "corelib" / "COPYING").write_text("GPL\n", encoding="utf-8")
    rep2 = _read_make(repo, "src/app/src/Makefile")
    assert _components(rep2) == {"corelib": ["make target libcorelib.* in src/corelib/makefile:2; may be third-party "
                                             "code: license file of its own: src/corelib/COPYING"], "ssl": []}, rep2


def test_r4_review_p2_2_target_in_the_files_read_and_undecided_origin(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Makefile").write_text("libcore.a libcore.so.1: core.o\n\tar rcs libcore.a core.o\n"
                                   "app: main.o\n\t$(CC) -o app main.o -L. -lcore\n", encoding="utf-8")
    rep = _read_make(repo, "Makefile")
    assert [(lib["name"], lib.get("first_party")) for lib in rep["libraries"]] == [
        ("core", "make target libcore.* in Makefile:1")], rep["libraries"]
    assert rs._make_lib_targets("libcore.so.1: core.o") == ["core"]   # N4: a versioned shared library target
    # an -L directory that cannot be resolved: the library stays a component, with a WARNING
    (repo / "sub").mkdir()
    (repo / "sub" / "Makefile").write_text("LDLIBS = -L$(OUT_DIR) -lmystery\n", encoding="utf-8")
    rep2 = _read_make(repo, "sub/Makefile")
    assert [c["name"] for c in rs.make_components([rep2])] == ["mystery"]
    assert rs.make_origin_warning(rep2) == (
        "WARNING: MAKE_LIBRARY_ORIGIN_UNDECIDED: sub/Makefile: 1 of 1 -l entries kept as components although an -L "
        "directory could not be resolved ($(OUT_DIR)): mystery - one of them may be a library built in this "
        "repository"), rep2
    # an -L directory outside the repository is no evidence
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "libext.a").write_bytes(b"!<arch>\n")
    (repo / "ext").mkdir()
    (repo / "ext" / "Makefile").write_text("LDLIBS = -L../../outside -lext\n", encoding="utf-8")
    rep3 = _read_make(repo, "ext/Makefile")
    assert [c["name"] for c in rs.make_components([rep3])] == ["ext"] and rs.make_origin_warning(rep3) is None


def test_r4_review_p2_2_warning_reaches_the_reader_lines(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Makefile").write_text("LDLIBS = -L$(OUT_DIR) -lmystery\n", encoding="utf-8")
    rc, summary = rs.run("make", [repo / "Makefile"], repo, tmp_path / "part.json", None)
    assert rc == 0 and any(ln.startswith("WARNING: MAKE_LIBRARY_ORIGIN_UNDECIDED: Makefile: 1 of 1 -l entries")
                           for ln in summary["lines"]), summary["lines"]


# ---------------------------------------------------------------------------------------------------------------------
# Review of round 4, P2-3 / P3-6: the analysis prints DOCKER_RUN_INSTALLS_NOT_IN_SBOM for every Dockerfile it saw (also
# one no dispatcher job reads) - once; installs in builder stages are marked
# ---------------------------------------------------------------------------------------------------------------------

def test_r4_review_p2_3_analysis_names_every_dockerfile_once(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "repo"
    (repo / "ci").mkdir(parents=True)
    (repo / "Dockerfile").write_text("FROM golang:1.22 AS build\nRUN go install example.invalid/tool@v1\n"
                                     "FROM alpine:3.20\nRUN apk add --no-cache zlib\n", encoding="utf-8")
    (repo / "ci" / "build.Dockerfile").write_text("FROM debian:12\nRUN apt-get install -y make\n", encoding="utf-8")
    (repo / "ci" / "plain.Dockerfile").write_text("FROM debian:12\nRUN make\n", encoding="utf-8")
    assert analyze_ci_build.main(["--repo-root", str(repo), "--out-json", str(tmp_path / "a.json")]) == 0
    text = capsys.readouterr()
    lines = [ln for ln in (text.out + text.err).splitlines() if ln.startswith("DOCKER_RUN_INSTALLS_NOT_IN_SBOM: ")]
    assert [ln.split(":")[1].strip() for ln in lines] == ["Dockerfile", "ci/build.Dockerfile"], lines
    assert "Dockerfile:2 (builder stage) go install example.invalid/tool@v1; Dockerfile:4 apk add zlib" in lines[0], lines
    stages = [(e["line"], e["stage"]) for e in json.loads((tmp_path / "a.json").read_text(encoding="utf-8"))[
        "install_commands"]["entries"] if e["file"] == "Dockerfile"]
    assert stages == [(2, "builder"), (4, "runtime")], stages


# ---------------------------------------------------------------------------------------------------------------------
# Review of round 4, P2-4: tests for documented promises that had none (the reviewer's surviving mutants)
# ---------------------------------------------------------------------------------------------------------------------

def test_r4_review_p2_4_run_flags_are_dropped_before_reading(tmp_path: Path) -> None:
    repo = _docker_repo(tmp_path / "repo", "FROM python:3.12\n"
                        "RUN --mount=type=cache,target=/root/.cache --network=default pip install foo==1\n")
    rep = rs.read_dockerfile(repo / "Dockerfile", "Dockerfile")
    assert [(e["tool"], e["packages"]) for e in rep["run_installs"]] == [("pip install", ["foo==1"])], rep


def test_r4_review_p2_4_stage_arguments_do_not_reach_the_next_stage(tmp_path: Path) -> None:
    repo = _docker_repo(tmp_path / "repo", "FROM alpine:3.20 AS one\nARG V=2.0\nRUN apk add tool=${V}\n"
                        "FROM alpine:3.20\nRUN apk add tool=${V}\n")
    rep = rs.read_dockerfile(repo / "Dockerfile", "Dockerfile")
    assert [e["packages"] for e in rep["run_installs"]] == [["tool=2.0"], ["tool=${V}"]], rep["run_installs"]


def test_r4_review_p2_4_computed_extras_require_is_listed_as_not_readable(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "setup.py").write_text("from setuptools import setup\nimport extras\n"
                                   "setup(name='a', extras_require=extras.compute())\n", encoding="utf-8")
    res = rs.scan_static_python_manifests(repo)
    bad = [b for r in res["reports"] for b in r.get("unreadable") or []]
    assert [(b["kind"], b["why"]) for b in bad] == [("extras_require", "computed when setup.py runs (not executed)")], bad


def test_r4_review_p2_4_make_variable_reassigned_with_a_reference_is_unresolved(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.mk").write_text("LIBS = -lwrongly_followed\n", encoding="utf-8")
    (repo / "Makefile").write_text("CFG := a.mk\nCFG := $(UNSET_DIR)/a.mk\ninclude $(CFG)\n", encoding="utf-8")
    rep = _read_make(repo, "Makefile")
    assert rep["libraries"] == [] and [b["why"] for b in rep["unreadable"]] == ["unresolved make variable"], rep


def test_r4_review_p2_4_optional_in_a_development_group_stays_excluded(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text('[tool.poetry.group.dev.dependencies]\nmypy = {version = "1.0", optional = true}\n',
                                         encoding="utf-8")
    res = rs.scan_static_python_manifests(repo)
    assert {c["name"]: c.get("scope") for c in res["components"]} == {"mypy": "excluded"}, res["components"]


def test_r4_review_p2_4_empty_version_is_not_folded_into_unknown() -> None:
    import merge_sboms as ms  # noqa: PLC0415

    assert ms._component_key({"purl": "pkg:generic/x", "version": ""}) != \
        ms._component_key({"purl": "pkg:generic/x", "version": "unknown"})


# ---------------------------------------------------------------------------------------------------------------------
# Review of round 4, P2-5: the kit's lifecycle words ('before build', 'after build') were written unchanged into
# metadata.lifecycles[].phase - invalid CycloneDX 1.6 (cyclonedx-cli validate: "BOM is not valid"). One mapping for
# every writer; cisa:generationContext keeps the manifest value. The enum (design, pre-build, build, post-build,
# operations, discovery, decommission) is the CycloneDX 1.6 schema's; the kit ships no copy of that schema, so the
# constant sbom_common.CDX_LIFECYCLE_PHASES is checked against the fixed list of the specification here.
# ---------------------------------------------------------------------------------------------------------------------

_CDX16_PHASES = ("design", "pre-build", "build", "post-build", "operations", "discovery", "decommission")
_KIT_PHASES = {"before build": "pre-build", "build": "build", "after build": "post-build"}


def _lifecycles_of(bom: dict) -> list:
    return bom["metadata"]["lifecycles"]


def _ctx(bom: dict) -> str:
    return next(p["value"] for p in bom["metadata"].get("properties") or [] if p["name"] == "cisa:generationContext")


@pytest.mark.parametrize("kit_word", sorted(_KIT_PHASES))
def test_r4_review_p2_5_every_writer_maps_the_kit_lifecycle_to_the_cyclonedx_enum(tmp_path: Path, kit_word: str) -> None:
    import build_bom_api_to_cdx  # noqa: PLC0415
    import conan_graph_to_cdx  # noqa: PLC0415
    import detect_vendored_headers as dvh  # noqa: PLC0415
    import enrich_sbom  # noqa: PLC0415
    import sbom_common  # noqa: PLC0415
    import test_pilot_k1_k3_k4_k6 as k  # noqa: PLC0415

    assert sbom_common.CDX_LIFECYCLE_PHASES == _CDX16_PHASES
    want = [{"phase": _KIT_PHASES[kit_word]}]
    manifest = k._manifest(name="alpha", version_source="VERSION")
    manifest["product"]["lifecycle_phase"] = kit_word
    boms = {}
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"component": {"type": "application", "name": "alpha", "bom-ref": "root"}},
           "components": [], "dependencies": []}
    boms["enrich"] = enrich_sbom.enrich_cyclonedx(bom, manifest, version_override="1.0.0", notes=[])
    boms["vendored"] = dvh.to_cyclonedx({"detections": [], "repo_name": "alpha"}, manifest=manifest)
    graph = tmp_path / "conan2.json"
    graph.write_text(json.dumps({"graph": {"nodes": {"0": {"ref": "alpha/1.0", "context": "host", "dependencies": {}}}}}),
                     encoding="utf-8")
    boms["conan"] = conan_graph_to_cdx.convert_conan_graph(graph, manifest=manifest)
    export = tmp_path / "bom.json"
    export.write_text(json.dumps({"BuildRecordID": 1, "ComponentName": "alpha", "ComponentVersion": "1.0.0",
                                  "BuildNumber": "1", "UpstreamOrbitDependencies": []}), encoding="utf-8")
    boms["bom_api"] = build_bom_api_to_cdx.convert_bom_api_exports(input_paths=[export], manifest=manifest,
                                                                  product_name="alpha", product_version="1.0.0")
    for writer, out in boms.items():
        assert _lifecycles_of(out) == want, (writer, _lifecycles_of(out))
        assert all(lc["phase"] in _CDX16_PHASES for lc in _lifecycles_of(out)), writer
        assert _ctx(out) == kit_word, (writer, _ctx(out))   # the manifest value stays as written


def test_r4_review_p2_5_mapping_and_a_parts_invalid_phase() -> None:
    import enrich_sbom  # noqa: PLC0415
    import sbom_common  # noqa: PLC0415
    import test_pilot_k1_k3_k4_k6 as k  # noqa: PLC0415

    assert sbom_common.cdx_lifecycle("Before Build") == {"phase": "pre-build"}
    assert sbom_common.cdx_lifecycle("operations") == {"phase": "operations"}
    assert sbom_common.cdx_lifecycle("nightly") == {"name": "nightly"}   # the schema's named lifecycle
    assert sbom_common.cdx_lifecycle("  ") is None
    manifest = k._manifest(name="alpha", version_source="VERSION")
    manifest["product"].pop("lifecycle_phase", None)
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"component": {"type": "application", "name": "alpha", "bom-ref": "root"},
                        "lifecycles": [{"phase": "after build"}]}, "components": [], "dependencies": []}
    out = enrich_sbom.enrich_cyclonedx(bom, manifest, version_override="1.0.0", notes=[])
    assert out["metadata"]["lifecycles"] == [{"phase": "post-build"}], out["metadata"]["lifecycles"]


def test_r4_review_p2_5_live_cyclonedx_cli_accepts_the_mapped_phase(tmp_path: Path) -> None:
    import enrich_sbom  # noqa: PLC0415
    import test_pilot_k1_k3_k4_k6 as k  # noqa: PLC0415

    cli = os.environ.get("SBOMKIT_TEST_CYCLONEDX_CLI", "").strip()
    if not cli or not Path(cli).is_file():
        pytest.skip("SKIP_NO_CYCLONEDX_CLI: SBOMKIT_TEST_CYCLONEDX_CLI not set or no file; the live schema check was "
                    "NOT run")
    manifest = k._manifest(name="alpha", version_source="VERSION")
    manifest["product"]["lifecycle_phase"] = "before build"
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"component": {"type": "application", "name": "alpha", "bom-ref": "root"}},
           "components": [], "dependencies": []}
    out = tmp_path / "p.cdx.json"
    out.write_text(json.dumps(enrich_sbom.enrich_cyclonedx(bom, manifest, version_override="1.0.0", notes=[])),
                   encoding="utf-8")
    proc = subprocess.run([cli, "validate", "--input-file", str(out), "--input-format", "json", "--fail-on-errors"],
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stdout + proc.stderr


@pytest.mark.parametrize("runner", ["bash", "pwsh"])
def test_r4_review_p2_5_run_without_cyclonedx_cli_says_not_schema_validated(tmp_path: Path, runner: str) -> None:
    import shutil  # noqa: PLC0415

    import test_phase1b_k2_non_code_2026_12_09 as p1b  # noqa: PLC0415
    import test_reviewfix_integration as ri  # noqa: PLC0415

    if shutil.which("cyclonedx-cli") or shutil.which("cyclonedx"):
        pytest.skip("SKIP_CYCLONEDX_CLI_ON_PATH: cyclonedx-cli is on PATH; the 'not found' path was NOT tested")
    exe = ri._need(runner)
    repo = p1b._doc_repo(tmp_path / "repo")
    out = tmp_path / "out"
    p = p1b._pipe(runner, exe, repo, out, auto=True)
    text = p.stdout + p.stderr
    assert p.returncode == 0, p1b._o(p)
    assert text.count("WARNING: SBOM_NOT_SCHEMA_VALIDATED: cyclonedx-cli not found; product.cdx.json was not "
                      "validated against the CycloneDX 1.6 schema (run summary: schema_validation)") == 1, p1b._o(p)
    summary = json.loads((out / "sbom-run-summary.json").read_text(encoding="utf-8"))
    flat = summary.get("summary", summary)
    assert flat.get("schema_validation") == "not validated (cyclonedx-cli not found)", summary


# ---------------------------------------------------------------------------------------------------------------------
# Review of round 4, P3(3): a root the static reader read with named open items is not resolved for that reason, not
# for "no generator in the kit" (run summary ecosystems_not_resolved)
# ---------------------------------------------------------------------------------------------------------------------

def test_r4_review_p3_3_not_resolved_names_open_items_not_a_missing_generator(tmp_path: Path) -> None:
    import pipeline_helpers as ph  # noqa: PLC0415

    summary = tmp_path / "s.json"
    summary.write_text(json.dumps({"jobs": [], "ecosystems_not_resolved": [
        {"ecosystem": "docker", "roots": ["a", "b"], "missing": [], "static_open": ["a", "b"]},
        {"ecosystem": "cpp_make", "roots": ["m", "n"], "missing": [], "static_open": ["m"]},
        {"ecosystem": "cpp_cmake", "roots": ["c"], "missing": ["cdxgen"]},
        {"ecosystem": "other", "roots": ["r"], "missing": []}]}), encoding="utf-8")
    assert ph.dispatch_counts(summary)["ecosystems_not_resolved"] == (
        "docker (2 root(s); named open items: 2 of 2 root(s)); "
        "cpp_make (2 root(s); missing: no generator in the kit; named open items: 1 of 2 root(s)); "
        "cpp_cmake (1 root(s); missing: cdxgen); other (1 root(s); missing: no generator in the kit)")
    # the seam: the dispatcher's summary for a Dockerfile with an install in RUN
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Dockerfile").write_text("FROM scratch\nRUN apt-get install -y libfoo1\n", encoding="utf-8")
    (repo / "packages.config").write_text('<?xml version="1.0"?><packages><package id="Newtonsoft.Json" '
                                          'version="13.0.3" /></packages>', encoding="utf-8")
    _rc, data, out = rp1._dispatch(SCRIPTS_DIR, repo, tmp_path, "docker", "--auto-static-readers")
    real = tmp_path / "dispatch.json"
    real.write_text(json.dumps(data), encoding="utf-8")
    text = ph.dispatch_counts(real)["ecosystems_not_resolved"]
    assert "docker (1 root(s); " in text and "named open items: 1 of 1 root(s)" in text, (text, out[-2000:])
    assert "no generator in the kit" not in text, text


# ---------------------------------------------------------------------------------------------------------------------
# Review of round 4, P3(4): no supplier is asserted where the license is deliberately NOASSERTION (mosquitto, uthash)
# ---------------------------------------------------------------------------------------------------------------------

def test_r4_review_p3_4_no_supplier_where_the_license_is_not_asserted(tmp_path: Path) -> None:
    import detect_vendored_headers as dvh  # noqa: PLC0415

    repo = tmp_path / "repo"
    (repo / "mq").mkdir(parents=True)
    (repo / "mq" / "mosquitto.h").write_text(
        "#define LIBMOSQUITTO_MAJOR 1\n#define LIBMOSQUITTO_MINOR 3\n#define LIBMOSQUITTO_REVISION 5\n",
        encoding="utf-8")
    (repo / "mq" / "uthash.h").write_text("#define UTHASH_VERSION 1.9.8\n", encoding="utf-8")
    result = dvh.scan_vendored_headers(repo)
    assert sorted((d["library"], d["supplier"]) for d in result["detections"]) == [
        ("mosquitto", "unknown provenance"), ("uthash", "unknown provenance")], result["detections"]
    cdx = dvh.to_cyclonedx(result)
    assert {c["name"]: c["supplier"]["name"] for c in cdx["components"]} == {
        "mosquitto": "unknown provenance", "uthash": "unknown provenance"}, cdx["components"]
    # the table: every library without an asserted license has no asserted supplier
    unasserted = [s.library for s in dvh._LIBRARY_SPECS if s.license_id == "NOASSERTION"]
    assert unasserted and all(s.supplier == "unknown provenance" for s in dvh._LIBRARY_SPECS
                              if s.license_id == "NOASSERTION"), unasserted


# ---------------------------------------------------------------------------------------------------------------------
# Review of round 4, P3(5): a glob in a make include never lists folders outside the repository; '$(wildcard ...)'
# is ONE open item (make functions are not evaluated)
# ---------------------------------------------------------------------------------------------------------------------

def test_r4_review_p3_5_make_include_glob_stays_in_the_repository(tmp_path: Path,
                                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    import glob as glob_mod  # noqa: PLC0415

    repo = tmp_path / "repo"
    (repo / "mk").mkdir(parents=True)
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "x.mk").write_text("LIBS = -lsecretlib\n", encoding="utf-8")
    (repo / "mk" / "net.mk").write_text("LDLIBS += -lacmenet\n", encoding="utf-8")
    (repo / "mk" / "sub").mkdir()
    (tmp_path / "top.mk").write_text("LIBS = -lsecretlib2\n", encoding="utf-8")
    (repo / "Makefile").write_text("\n".join([
        "include mk/*.mk",
        "include ../*/*.mk",
        "include $(wildcard mk/*.mk config/*.mk)",
        "-include /etc/*.mk",
        "include mk/*/../../../*.mk",   # '..' after a glob part leaves the repository as well
        "-include $(wildcard obj/*.d)",  # generated dependency files: counted, no open item
        "app: main.o",
        "\t$(CC) -o app main.o $(LDLIBS)",
        "",
    ]), encoding="utf-8")
    patterns: list[str] = []
    real_glob = glob_mod.glob

    def spy(pattern: str, *a: object, **kw: object) -> list[str]:
        patterns.append(pattern)
        return real_glob(pattern, *a, **kw)

    monkeypatch.setattr(glob_mod, "glob", spy)
    rep = _read_make(repo, "Makefile")
    assert [lib["name"] for lib in rep["libraries"]] == ["acmenet"], rep["libraries"]
    assert "secretlib" not in json.dumps(rep), rep
    bad = [(b["line"], b["text"], b["why"]) for b in rep["unreadable"]]
    assert bad == [(2, "include ../*/*.mk", "glob outside the repository (not expanded)"),
                   (3, "include $(wildcard mk/*.mk config/*.mk)", "make function 'wildcard' not evaluated"),
                   (4, "-include /etc/*.mk", "glob outside the repository (not expanded)"),
                   (5, "include mk/*/../../../*.mk", "glob outside the repository (not expanded)")], bad
    assert [(i["line"], i["status"]) for i in rep["includes"] if i["line"] == 6] == [(6, "dependency files")], rep
    # the make function stays one word; a blank inside $(...) / ${...} does not split it
    assert rs._make_words("a.mk $(wildcard $(D)/*.mk  y/*.mk) ${f g} b.mk") == [
        "a.mk", "$(wildcard $(D)/*.mk  y/*.mk)", "${f g}", "b.mk"]
    # only the glob inside the repository was expanded
    assert len(patterns) == 1 and patterns[0].replace(BS, "/").endswith("repo/mk/*.mk"), patterns


# ---------------------------------------------------------------------------------------------------------------------
# Delta review of round 4, P2-B: the dispatcher suppresses its DOCKER_RUN_INSTALLS_NOT_IN_SBOM line only for a Dockerfile
# the analysis provably named (install_commands.dockerfiles_named, passed as --ci-analysis) - a git-ignored Dockerfile
# the analysis leaves out keeps its line. P2-C: a RUN instruction too long to read is named in the Docker line.
# ---------------------------------------------------------------------------------------------------------------------

def _ignored_docker_repo(root: Path) -> Path:
    import test_repo_round3_2026_12_11 as r3  # noqa: PLC0415  (git helpers)

    (root / "svc").mkdir(parents=True)
    (root / ".gitignore").write_text("svc/Dockerfile\n", encoding="utf-8")
    (root / "Dockerfile").write_text("FROM alpine:3.20\nRUN apk add --no-cache zlib\n", encoding="utf-8")
    (root / "svc" / "Dockerfile").write_text("FROM debian:12\nRUN apt-get install -y curl\n", encoding="utf-8")
    (root / "packages.config").write_text('<?xml version="1.0"?><packages><package id="Newtonsoft.Json" '
                                          'version="13.0.3" /></packages>', encoding="utf-8")
    r3._git_repo(root)
    return root


def test_r4_delta_p2_b_git_ignored_dockerfile_keeps_the_dispatchers_line(tmp_path: Path,
                                                                         capsys: pytest.CaptureFixture[str]) -> None:
    import generate_subsystem_sboms as gss  # noqa: PLC0415

    repo = _ignored_docker_repo(tmp_path / "repo")
    analysis_json = tmp_path / "a.json"
    assert analyze_ci_build.main(["--repo-root", str(repo), "--out-json", str(analysis_json)]) == 0
    text = capsys.readouterr()
    printed = [ln for ln in (text.out + text.err).splitlines() if ln.startswith("DOCKER_RUN_INSTALLS_NOT_IN_SBOM: ")]
    assert [gss.docker_line_file(ln) for ln in printed] == ["Dockerfile"], printed     # svc/Dockerfile is git-ignored
    data = json.loads(analysis_json.read_text(encoding="utf-8"))
    assert data["install_commands"]["dockerfiles_named"] == ["Dockerfile"], data["install_commands"]
    assert gss.dockerfiles_named_by_analysis(str(analysis_json)) == frozenset({"Dockerfile"})
    assert gss.dockerfiles_named_by_analysis(None) == frozenset()
    assert gss.dockerfiles_named_by_analysis(str(tmp_path / "missing.json")) == frozenset()
    _rc, _data, out = rp1._dispatch(SCRIPTS_DIR, repo, tmp_path, "docker_ign", "--auto-static-readers",
                                    "--ci-analysis", str(analysis_json))
    lines = [ln for ln in out.splitlines() if ln.startswith("DOCKER_RUN_INSTALLS_NOT_IN_SBOM: ")]
    assert [gss.docker_line_file(ln) for ln in lines] == ["svc/Dockerfile"], out[-3000:]
    # without the analysis' list the dispatcher prints every line itself (manifest mode, an older analysis)
    _rc, _data, out2 = rp1._dispatch(SCRIPTS_DIR, repo, tmp_path, "docker_all", "--auto-static-readers")
    lines2 = sorted(gss.docker_line_file(ln) for ln in out2.splitlines()
                    if ln.startswith("DOCKER_RUN_INSTALLS_NOT_IN_SBOM: "))
    assert lines2 == ["Dockerfile", "svc/Dockerfile"], out2[-3000:]


@pytest.mark.parametrize("runner", ["bash", "pwsh"])
def test_r4_delta_p2_b_every_dockerfile_is_named_once_in_a_pipeline_run(tmp_path: Path, runner: str) -> None:
    import generate_subsystem_sboms as gss  # noqa: PLC0415
    import test_phase1b_k2_non_code_2026_12_09 as p1b  # noqa: PLC0415
    import test_reviewfix_integration as ri  # noqa: PLC0415

    exe = ri._need(runner)
    repo = _ignored_docker_repo(tmp_path / "repo")
    p = p1b._pipe(runner, exe, repo, tmp_path / "out", auto=True, enable=False)
    text = p.stdout + p.stderr
    named = sorted(gss.docker_line_file(ln) for ln in text.splitlines()
                   if ln.startswith("DOCKER_RUN_INSTALLS_NOT_IN_SBOM: "))
    assert named == ["Dockerfile", "svc/Dockerfile"], p1b._o(p)


def test_r4_delta_p2_c_a_run_instruction_too_long_to_read_is_named_without_a_job(
        tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "repo"
    (repo / "docs").mkdir(parents=True)
    long_run = "RUN echo " + "x" * (rs.LOGICAL_LINE_MAX + 10)
    (repo / "docs" / "Dockerfile").write_text("FROM alpine:3.20\n" + long_run + "\n", encoding="utf-8")
    analysis_json = tmp_path / "a.json"
    assert analyze_ci_build.main(["--repo-root", str(repo), "--out-json", str(analysis_json)]) == 0
    text = capsys.readouterr()
    review = json.loads(analysis_json.read_text(encoding="utf-8"))["install_commands"]
    assert review["unreadable"] == [f"docs/Dockerfile:2 RUN ({rs.LOGICAL_LINE_TOO_LONG})"], review
    assert review["entries"] == [] and review["dockerfiles_named"] == ["docs/Dockerfile"], review
    lines = [ln for ln in (text.out + text.err).splitlines() if ln.startswith("DOCKER_RUN_INSTALLS_NOT_IN_SBOM: ")]
    assert len(lines) == 1 and "(0 command(s)): none read - " in lines[0], lines
    assert lines[0].endswith(f"; 1 RUN/ADD instruction(s) not read: line 2 ({rs.LOGICAL_LINE_TOO_LONG})"), lines
    # the scripts' line does not count the Dockerfile's instruction as a script line
    assert analyze_ci_build.script_installs_line(review) is None



# ---------------------------------------------------------------------------------------------------------------------
# Delta review of round 4, P2-D: every lifecycle writer is bound to the CycloneDX enum - also scan_lfs_and_staging,
# ingest_upstream_sboms (its own SBOM and the merge with a base SBOM without lifecycles) and rpm_list_to_cdx (fixed
# "build"; bound so that a later change is noticed)
# ---------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("kit_word", sorted(_KIT_PHASES))
def test_r4_delta_p2_d_scan_and_ingest_map_the_kit_lifecycle_to_the_enum(tmp_path: Path, kit_word: str) -> None:
    import ingest_upstream_sboms as ius  # noqa: PLC0415
    import scan_lfs_and_staging as sls  # noqa: PLC0415
    import test_pilot_k1_k3_k4_k6 as k  # noqa: PLC0415

    want = [{"phase": _KIT_PHASES[kit_word]}]
    manifest = k._manifest(name="alpha", version_source="VERSION")
    manifest["product"]["lifecycle_phase"] = kit_word
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("# alpha\n", encoding="utf-8")
    staging = tmp_path / "staging"
    staging.mkdir()
    boms = {"scan_lfs": sls.scan_to_cdx(repo_root=repo, manifest=manifest, product_name="alpha",
                                        product_version="1.0.0")}
    boms["ingest"], _stats = ius.ingest_packages([staging], manifest=manifest, product_name="alpha",
                                                 product_version="1.0.0")
    base = tmp_path / "base.cdx.json"
    base.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                                "metadata": {"component": {"type": "application", "name": "alpha",
                                                           "bom-ref": "root"}},
                                "components": [], "dependencies": []}), encoding="utf-8")
    boms["ingest_base"], _stats2 = ius.ingest_packages([staging], base_sbom_path=base, manifest=manifest,
                                                       product_name="alpha", product_version="1.0.0")
    for writer, out in boms.items():
        assert _lifecycles_of(out) == want, (writer, _lifecycles_of(out))
        assert all(lc["phase"] in _CDX16_PHASES for lc in _lifecycles_of(out)), writer
        assert _ctx(out) == kit_word, (writer, _ctx(out))   # the manifest value stays as written


def test_r4_delta_p2_d_rpm_list_writes_a_valid_phase(tmp_path: Path) -> None:
    import rpm_list_to_cdx  # noqa: PLC0415

    csv_file = tmp_path / "rpms.csv"
    csv_file.write_text("name,version,release,arch\nzlib,1.2.11,31.el8,x86_64\n", encoding="utf-8")
    bom = rpm_list_to_cdx.convert_package_csv(csv_file)
    assert _lifecycles_of(bom) == [{"phase": "build"}], _lifecycles_of(bom)
    assert all(lc["phase"] in _CDX16_PHASES for lc in _lifecycles_of(bom))


# ---------------------------------------------------------------------------------------------------------------------
# Delta review of round 4, P3: N9 - a git-ignored folder the kit's defaults already exclude (action 'default') is
# subtracted like an excluded one; N10 - a glob with a drive letter and no separator after it ('D:') is never resolved
# against the working directory (which may lie inside the repository)
# ---------------------------------------------------------------------------------------------------------------------

def test_r4_delta_p3_n9_default_excluded_folder_is_subtracted(tmp_path: Path) -> None:
    import test_repo_round3_2026_12_11 as r3  # noqa: PLC0415  (git helpers)

    repo = tmp_path / "repo"
    (repo / "tools").mkdir(parents=True)
    (repo / "README.md").write_text("# Handbook\n", encoding="utf-8")
    (repo / "tools" / "build_site.py").write_text("import os\n", encoding="utf-8")
    (repo / ".gitignore").write_text("dist/\nscratch/\n", encoding="utf-8")
    (repo / "dist").mkdir()
    (repo / "dist" / "bundle.js").write_text("var a = 1;\n", encoding="utf-8")
    (repo / "scratch").mkdir()
    (repo / "scratch" / "try.py").write_text("import requests\n", encoding="utf-8")
    r3._git_repo(repo)
    out = tmp_path / "out"
    assert analyze_ci_build.main(["--repo-root", str(repo), "--out-json", str(out / "a.json"),
                                  "--out-manifest", str(out / "m.json")]) == 0
    analysis = json.loads((out / "a.json").read_text(encoding="utf-8"))
    actions = {e["dir"]: e["action"] for e in analysis["git_ignored_dirs"]["dirs"]}
    assert actions == {"dist": "default", "scratch": "excluded"}, analysis["git_ignored_dirs"]
    rec = analysis["script_sources_without_manifest"]
    assert rec["git_ignored_scripts_not_counted"] == 2, rec
    assert rec["git_ignored_scripts_in_kept_dirs"] == {"count": 0, "dirs": [], "elsewhere": 0}, rec


def test_r4_delta_p3_n10_drive_letter_glob_is_not_resolved_against_the_working_directory(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if os.name != "nt":
        pytest.skip("SKIP_NOT_WINDOWS: a drive letter exists only on Windows; the rule was NOT tested here")
    import glob as glob_mod  # noqa: PLC0415

    repo = tmp_path / "repo"
    repo.mkdir()
    drive = str(repo.resolve())[:2]                       # e.g. 'C:'
    (repo / "Makefile").write_text(f"include {drive}/*.mk\napp: main.o\n\t$(CC) -o app main.o\n", encoding="utf-8")
    monkeypatch.chdir(repo)                               # 'D:' alone would mean this folder
    patterns: list[str] = []
    real_glob = glob_mod.glob
    monkeypatch.setattr(glob_mod, "glob", lambda p, *a, **kw: patterns.append(p) or real_glob(p, *a, **kw))
    rep = _read_make(repo, "Makefile")
    assert [(b["text"], b["why"]) for b in rep["unreadable"]] == [
        (f"include {drive}/*.mk", "glob outside the repository (not expanded)")], rep
    assert patterns == [], patterns


# ---------------------------------------------------------------------------------------------------------------------
# Final review of round 4: A1a license files at the paths of prerequisites/recipe, A1b git submodules, A1c libraries of
# detect_vendored_headers' table are never first-party; Q2-Q4 bound (license above the folder, no repository root,
# a rule that leaves the repository)
# ---------------------------------------------------------------------------------------------------------------------

def _why(rep: dict, name: str) -> tuple[object, object]:
    lib = next(lib for lib in rep["libraries"] if lib["name"] == name)
    return lib.get("first_party"), lib.get("built_in_repository")


def test_r4_delta_p1_final_a1a_central_build_folder_building_a_licensed_folder(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "build").mkdir(parents=True)
    (repo / "libs" / "foo").mkdir(parents=True)
    (repo / "libs" / "zlib").mkdir(parents=True)
    (repo / "libs" / "foo" / "LICENSE").write_text("BSD\n", encoding="utf-8")
    (repo / "libs" / "zlib" / "LICENSE").write_text("zlib\n", encoding="utf-8")
    (repo / "build" / "Makefile").write_text("\n".join([
        "libfoo.a: ../libs/foo/foo.o",
        "\t$(AR) rcs $@ $^",
        "libz.a: ../libs/zlib/adler32.o",
        "\t$(AR) rcs $@ $^",
        "app: main.o",
        "\t$(CC) -o app main.o -L. -lfoo -lz",
        "",
    ]), encoding="utf-8")
    rep = _read_make(repo, "build/Makefile")
    assert _why(rep, "foo") == (None, "make target libfoo.* in build/Makefile:1; may be third-party code: license "
                                      "file of its own: libs/foo/LICENSE"), rep["libraries"]
    assert _why(rep, "z")[0] is None and "libs/zlib/LICENSE" in _why(rep, "z")[1], rep["libraries"]
    assert sorted(_components(rep)) == ["foo", "z"]
    # the same central build folder over a source folder WITHOUT a license of its own: first-party
    (repo / "libs" / "foo" / "LICENSE").unlink()
    rep2 = _read_make(repo, "build/Makefile")
    assert _why(rep2, "foo") == ("make target libfoo.* in build/Makefile:1", None), rep2["libraries"]


def test_r4_delta_p1_final_a1b_a_git_submodule_is_somebody_elses_code(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "ext" / "lib").mkdir(parents=True)
    (repo / "Makefile").write_text("libbar.a:\n\t$(MAKE) -C ext/lib\nlibcore.a: core.o\n\t$(AR) rcs $@ $^\n"
                                   "app: main.o\n\t$(CC) -o app main.o -L. -lbar -lcore\n", encoding="utf-8")
    rep0 = _read_make(repo, "Makefile")                                    # no .gitmodules: both built here
    assert [_why(rep0, n)[0] is not None for n in ("bar", "core")] == [True, True], rep0["libraries"]
    (repo / ".gitmodules").write_text('[submodule "ext/lib"]\n\tpath = ext/lib\n\turl = https://example.invalid/l\n',
                                      encoding="utf-8")
    rep = _read_make(repo, "Makefile")
    assert _why(rep, "bar") == (None, "make target libbar.* in Makefile:1; may be third-party code: under the git "
                                      "submodule 'ext/lib' (.gitmodules)"), rep["libraries"]
    assert _why(rep, "core")[0] == "make target libcore.* in Makefile:3", rep["libraries"]
    assert rs.make_built_here_warning(rep).startswith("WARNING: MAKE_LIBRARY_ORIGIN_UNDECIDED: Makefile: 1 of 2")
    # a broken .gitmodules (a section without a path): the submodules are unknown - nothing counts as first-party
    (repo / ".gitmodules").write_text('[submodule "ext/lib"]\n\turl = https://example.invalid/l\n', encoding="utf-8")
    rep2 = _read_make(repo, "Makefile")
    assert [_why(rep2, n)[0] for n in ("bar", "core")] == [None, None], rep2["libraries"]
    assert "submodule paths unknown" in _why(rep2, "core")[1], rep2["libraries"]


def test_r4_delta_p1_final_a1c_a_library_of_the_vendored_header_table_is_never_first_party(tmp_path: Path) -> None:
    import detect_vendored_headers as dvh  # noqa: PLC0415

    # the mapping -l<name> <-> table (one source: the table's link_names)
    assert {n: dvh.known_library_for_link_name(n) for n in ("z", "SSL", "crypto", "curl", "websockets", "mosquitto",
                                                            "png16", "bz2", "sqlite3", "dxlbroker", "uthash")} == {
        "z": "zlib", "SSL": "openssl", "crypto": "openssl", "curl": "libcurl", "websockets": "libwebsockets",
        "mosquitto": "mosquitto", "png16": "libpng", "bz2": "bzip2", "sqlite3": "sqlite", "dxlbroker": None,
        "uthash": None}
    assert all(spec.link_names or spec.library == "uthash" for spec in dvh._LIBRARY_SPECS)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Makefile").write_text("\n".join([
        "libz.a: adler32.o", "\t$(AR) rcs $@ $^",
        "libmosquitto.so.1: mosquitto.o", "\t$(CC) -shared -o $@ $^",
        "libwebsockets.a: lws.o", "\t$(AR) rcs $@ $^",
        "libcore.a: core.o", "\t$(AR) rcs $@ $^",
        "app: main.o", "\t$(CC) -o app main.o -L. -lz -lmosquitto -lwebsockets -lcore", "",
    ]), encoding="utf-8")
    rep = _read_make(repo, "Makefile")
    got = {lib["name"]: (lib.get("first_party") is not None, lib.get("built_in_repository")) for lib in rep["libraries"]}
    assert got["core"] == (True, None), got
    for name, lib in (("z", "zlib"), ("mosquitto", "mosquitto"), ("websockets", "libwebsockets")):
        assert got[name] == (False, f"make target lib{name}.* in Makefile:{ {'z': 1, 'mosquitto': 3, 'websockets': 5}[name] }; "
                                    f"may be third-party code: known third-party library {lib} "
                                    "(detect_vendored_headers.py table)"), got
    assert sorted(_components(rep)) == ["mosquitto", "websockets", "z"]
    # the header table detects libwebsockets as well (lws_config.h, LWS_LIBRARY_VERSION)
    (repo / "lws").mkdir()
    (repo / "lws" / "lws_config.h").write_text('#define LWS_LIBRARY_VERSION "4.3.2"\n', encoding="utf-8")
    found = [(d["library"], d["version"], d["supplier"]) for d in dvh.scan_vendored_headers(repo)["detections"]]
    assert found == [("libwebsockets", "4.3.2", "unknown provenance")], found


def test_r4_delta_p1_final_q2_q4_license_above_no_root_and_a_rule_leaving_the_repository(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "ext" / "mqtt" / "src").mkdir(parents=True)
    (repo / "ext" / "mqtt" / "LICENSE").write_text("EPL\n", encoding="utf-8")          # ABOVE the Makefile's folder
    (repo / "ext" / "mqtt" / "src" / "Makefile").write_text(
        "libmq.a: mq.o\n\t$(AR) rcs $@ $^\napp: main.o\n\t$(CC) -o app main.o -L. -lmq\n", encoding="utf-8")
    rep = _read_make(repo, "ext/mqtt/src/Makefile")
    assert _why(rep, "mq") == (None, "make target libmq.* in ext/mqtt/src/Makefile:1; may be third-party code: "
                                     "license file of its own: ext/mqtt/LICENSE"), rep["libraries"]   # Q2
    # Q3: without a repository root nothing is first-party (license files cannot be checked)
    (repo / "Makefile").write_text("libcore.a: core.o\n\t$(AR) rcs $@ $^\napp: main.o\n\t$(CC) -o app main.o -L. -lcore\n",
                                   encoding="utf-8")
    rs.set_containment_root(None)
    rep3 = rs.read_makefile(repo / "Makefile", "Makefile")
    assert _why(rep3, "core") == (None, "make target libcore.* in Makefile:1; may be third-party code: repository "
                                        "root not known (license files not checked)"), rep3["libraries"]
    # Q4: a rule that enters a folder outside the repository builds somebody else's code
    (tmp_path / "outside").mkdir()
    (repo / "sub").mkdir()
    (repo / "sub" / "Makefile").write_text("libext2.a:\n\tcd ../../outside && $(MAKE)\napp: main.o\n"
                                           "\t$(CC) -o app main.o -L. -lext2\n", encoding="utf-8")
    rep4 = _read_make(repo, "sub/Makefile")
    assert _why(rep4, "ext2") == (None, "make target libext2.* in sub/Makefile:1; may be third-party code: its rule "
                                        "enters a folder outside the repository (../../outside)"), rep4["libraries"]


def test_r4_final_p3_an_analysis_of_another_run_suppresses_no_dockerfile_line(tmp_path: Path) -> None:
    import generate_subsystem_sboms as gss  # noqa: PLC0415

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Dockerfile").write_text("FROM alpine:3.20\nRUN apk add --no-cache zlib\n", encoding="utf-8")
    analysis = tmp_path / "a.json"
    assert analyze_ci_build.main(["--repo-root", str(repo), "--out-json", str(analysis), "--run-id", "run-1"]) == 0
    assert json.loads(analysis.read_text(encoding="utf-8"))["run_id"] == "run-1"
    assert gss.dockerfiles_named_by_analysis(str(analysis), "run-1") == frozenset({"Dockerfile"})
    assert gss.dockerfiles_named_by_analysis(str(analysis), "run-2") == frozenset()    # an earlier run's analysis
    assert gss.dockerfiles_named_by_analysis(str(analysis)) == frozenset()             # the dispatcher has no ID
    plain = tmp_path / "b.json"                                                         # neither side has an ID
    assert analyze_ci_build.main(["--repo-root", str(repo), "--out-json", str(plain)]) == 0
    assert "run_id" not in json.loads(plain.read_text(encoding="utf-8"))
    assert gss.dockerfiles_named_by_analysis(str(plain)) == frozenset({"Dockerfile"})
    assert gss.dockerfiles_named_by_analysis(str(plain), "run-2") == frozenset()
