"""Nachtrag des Hauptchats nach der Jenkins-Abnahme vom 30.11.2026 (Befunde B1 und B3).

B1: testbed/jenkins/agent-linux/Dockerfile kopierte nur bootstrap_tools.py und sbom_common.py; sbom_common importiert
    inzwischen sbom_generator_common -> das Agent-Image liess sich nicht mehr bauen.
B3: merge_sboms.py schrieb den Namen einer zusammengelegten Teilwurzel woertlich ins Liefer-SBOM; Syft benennt die
    Verzeichniswurzel mit dem absoluten Scanpfad (Agent-Arbeitsverzeichnis, Jobname).
"""
from __future__ import annotations

import ast
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = KIT_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import merge_sboms  # noqa: E402

mrg = importlib.import_module("test_reviewfix_merge")

AGENT_DOCKERFILE = KIT_ROOT / "testbed" / "jenkins" / "agent-linux" / "Dockerfile"
COLLAPSED = "sbomkit:merge:collapsed_part_roots"


# ---------------------------------------------------------------------------------------------------------------
# B1: die COPY-Liste des Agent-Images deckt alle lokalen Importe des Bootstrap-Skripts (auch die in Funktionen)
# ---------------------------------------------------------------------------------------------------------------


def _local_imports(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        names: list[str] = []
        if isinstance(node, ast.Import):
            names = [alias.name.split(".")[0] for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names = [node.module.split(".")[0]]
        for name in names:
            if (SCRIPTS_DIR / f"{name}.py").is_file():
                found.add(f"{name}.py")
    return found


def _import_closure(start: str) -> set[str]:
    seen: set[str] = set()
    todo = [start]
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        todo.extend(sorted(_local_imports(SCRIPTS_DIR / name)))
    return seen


def _copied_scripts() -> tuple[set[str], str]:
    """Die nach /opt/sbomkit-bootstrap/ kopierten scripts/*.py und das Skript, das der RUN-Schritt dort startet."""
    text = AGENT_DOCKERFILE.read_text(encoding="utf-8").replace("\\\n", " ")
    copied: set[str] = set()
    for line in text.splitlines():
        parts = line.split()
        if parts[:1] == ["COPY"] and parts[-1].rstrip("/") == "/opt/sbomkit-bootstrap":
            copied.update(Path(src).name for src in parts[1:-1] if src.startswith("scripts/") and src.endswith(".py"))
    started = re.search(r"python3 /opt/sbomkit-bootstrap/(\w+\.py)", text)
    assert started, "the image no longer runs a kit script from /opt/sbomkit-bootstrap"
    return copied, started.group(1)


def test_b1_agent_image_copies_every_local_module_of_the_script_it_runs() -> None:
    copied, started = _copied_scripts()
    needed = _import_closure(started)
    assert started in copied
    assert needed - copied == set(), f"the image lacks {sorted(needed - copied)} (ModuleNotFoundError while building)"


def test_b1_closure_sees_imports_inside_functions_and_transitive_ones() -> None:
    """Kanarienvogel fuer die Messung selbst: bootstrap_tools importiert discover_environment erst in einer Funktion,
    sbom_generator_common haengt nur ueber sbom_common daran."""
    needed = _import_closure("bootstrap_tools.py")
    assert {"bootstrap_tools.py", "sbom_common.py"} <= needed
    assert "discover_environment.py" in needed, "an import inside a function was not seen"
    assert "sbom_generator_common.py" in _local_imports(SCRIPTS_DIR / "sbom_common.py")
    assert "sbom_generator_common.py" in needed, "a transitive import was not seen"


def test_b1_copied_scripts_exist_in_the_kit() -> None:
    copied, _ = _copied_scripts()
    assert copied and all((SCRIPTS_DIR / name).is_file() for name in copied), sorted(copied)


# ---------------------------------------------------------------------------------------------------------------
# B3: kein absoluter Scanpfad im Liefer-SBOM
# ---------------------------------------------------------------------------------------------------------------

_LIB = {"bom-ref": "pkg:npm/a@1", "type": "library", "name": "a", "version": "1", "purl": "pkg:npm/a@1"}


def _merge_with_root_name(tmp_path: Path, name: str) -> dict:
    tmp_path.mkdir(parents=True, exist_ok=True)
    root ={"bom-ref": "dir-root", "type": "file", "name": name, "version": "0.0.0"}
    part = mrg._part(root, [dict(_LIB)], [{"ref": "dir-root", "dependsOn": ["pkg:npm/a@1"]}])
    rc, merged = mrg._merge_cli(tmp_path, [part], "--product-name", "RealApp", "--product-version", "5.0")
    assert rc == 0 and merged is not None
    return merged


@pytest.mark.parametrize(
    ("name", "kept"),
    [
        pytest.param("/home/jenkins/agent/workspace/01-build-sim-teamcity/src", "src", id="posix"),
        pytest.param("/home/jenkins/agent/workspace/01-build-sim-teamcity/src/", "src", id="posix-trailing-slash"),
        pytest.param("D:\\jenkins\\workspace\\secret-job\\src", "src", id="windows-backslash"),
        pytest.param("d:/jenkins/workspace/secret-job/src", "src", id="windows-slash"),
        pytest.param("\\\\buildhost\\share\\secret-job\\src", "src", id="unc"),
        pytest.param("/", "(root)", id="posix-root"),
        pytest.param("C:\\", "(root)", id="drive-root"),
    ],
)
def test_b3_absolute_scan_path_of_a_folded_part_root_is_not_delivered(tmp_path: Path, name: str, kept: str) -> None:
    merged = _merge_with_root_name(tmp_path, name)
    props = {p["name"]: p["value"] for p in merged["metadata"]["properties"]}
    assert json.loads(props[COLLAPSED]) == [{"name": kept, "version": "0.0.0", "reason": "placeholder"}]
    text = json.dumps(merged, ensure_ascii=False)
    for leak in ("jenkins", "secret-job", "buildhost", "workspace"):
        assert leak not in text, f"{leak!r} from the agent path is in the delivered SBOM"
    assert merge_sboms.COLLAPSED_PART_ROOTS_PROPERTY == COLLAPSED


@pytest.mark.parametrize("name", ["subsystem", "conan-root", "rhel-9-rpm-packages", "frontend/app", "sub\\dir", "c", "a:b"])
def test_b3_names_that_are_no_absolute_path_stay_as_they_are(tmp_path: Path, name: str) -> None:
    """Fehlalarm-Waechter: nur absolute Pfade werden gekuerzt (ein relativer Pfad verraet den Agenten nicht)."""
    merged = _merge_with_root_name(tmp_path, name)
    props = {p["name"]: p["value"] for p in merged["metadata"]["properties"]}
    assert json.loads(props[COLLAPSED]) == [{"name": name, "version": "0.0.0", "reason": "placeholder"}]


def test_b3_two_runs_on_different_agents_give_the_same_property(tmp_path: Path) -> None:
    first = _merge_with_root_name(tmp_path / "a", "/home/jenkins/agent/workspace/job-1/src")
    second = _merge_with_root_name(tmp_path / "b", "D:\\agents\\w7\\job-1\\src")
    pick = lambda bom: {p["name"]: p["value"] for p in bom["metadata"]["properties"]}[COLLAPSED]  # noqa: E731
    assert pick(first) == pick(second)


# ---------------------------------------------------------------------------------------------------------------
# N1 (Jenkins-Nachlauf 30.11.2026): ein noch belegter neutraler Arbeitsordner bricht den Lauf nicht ab
# ---------------------------------------------------------------------------------------------------------------
# Unter vcvars startet cl.exe VCTIP.EXE mit dem Sonden-Ordner als Arbeitsverzeichnis. tempfile.TemporaryDirectory
# scheiterte dann beim Aufraeumen (PermissionError) -> Traceback, rc 1 in der Erkennung; in der npx-Sonde wurde
# derselbe Fehler als "failed to start" gelesen (ein vorhandener Erzeuger galt als fehlend).


@pytest.fixture()
def holder():
    """Startet Kindprozesse, die einen Ordner als Arbeitsverzeichnis halten; raeumt sie und die Ordner am Ende ab."""
    children: list = []
    dirs: list = []

    def start(path: str) -> None:
        child = subprocess.Popen([sys.executable, "-I", "-c", "import sys,time; print('up', flush=True); time.sleep(60)"],
                                 cwd=path, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
        assert child.stdout.readline().strip() == b"up"
        children.append(child)
        dirs.append(path)

    yield start
    for child in children:
        child.kill()
        child.wait(timeout=30)
        child.stdout.close()
    for path in dirs:
        shutil.rmtree(path, ignore_errors=True)
        assert not os.path.exists(path), f"test left {path} behind"


def _needs_windows() -> None:
    if os.name != "nt":
        pytest.skip("SKIP_NOT_WINDOWS: only Windows refuses to remove another process's working directory")


def test_n1_canary_a_held_working_directory_makes_temporarydirectory_fail(holder) -> None:
    """Kanarienvogel fuer die Nachstellung selbst: ohne ihn waeren die folgenden Tests auch gegen den alten Code gruen.

    Python 3.11+ endet mit PermissionError (OSError); Python 3.9.13/3.10.11 enden mit RecursionError, weil der
    onerror-Handler von TemporaryDirectory sich ohne Ende neu aufruft (gemessen auf der Bau-VM, 30.11.2026). Beides
    ist der Abbruch, den neutral_work_dir verhindert."""
    _needs_windows()
    with pytest.raises((OSError, RecursionError)):
        with tempfile.TemporaryDirectory(prefix="sbomkit-canary-") as path:
            holder(path)


def test_n1_neutral_work_dir_survives_a_held_directory_and_removes_a_free_one(holder) -> None:
    import sbom_common

    with sbom_common.neutral_work_dir("sbomkit-t-") as free:
        assert os.path.isdir(free) and os.listdir(free) == []
        Path(free, "left-by-a-tool.txt").write_text("x", encoding="utf-8")
    assert not os.path.exists(free), "a directory nobody holds must be removed, with its content"
    _needs_windows()
    with sbom_common.neutral_work_dir("sbomkit-t-") as held:
        holder(held)
    assert os.path.isdir(held)  # still held; the fixture removes it after killing the child


def test_n1_neutral_work_dir_passes_an_error_of_the_body_on() -> None:
    import sbom_common

    with pytest.raises(KeyError):
        with sbom_common.neutral_work_dir("sbomkit-t-") as path:
            raise KeyError("body")
    assert not os.path.exists(path)


def test_n1_tool_probe_does_not_fail_when_a_probed_tool_leaves_a_process_in_its_directory(holder, monkeypatch) -> None:
    _needs_windows()
    import discover_environment as de

    seen: list = []

    def fake_probe(name, args, repo_root, cwd):
        if not seen:
            holder(cwd)
        seen.append(cwd)
        return {"available": False, "path": None, "version": None, "exit_code": None}

    monkeypatch.setattr(de, "_probe_single_tool", fake_probe)
    result = de.probe_tools(None)
    assert len(result) == len(de.TOOL_PROBE_ARGS) == len(seen) and len(set(seen)) == 1


def test_n1_npx_probe_counts_an_available_generator_although_its_directory_stays_held(holder, monkeypatch) -> None:
    _needs_windows()
    import generate_subsystem_sboms as gen

    def fake_run(cmd, **kwargs):
        holder(kwargs["cwd"])
        return subprocess.CompletedProcess(cmd, 0, stdout="4.0.2\n", stderr="")

    monkeypatch.setattr(gen.subprocess, "run", fake_run)
    assert gen._probe_npx_cyclonedx_npm("npx.cmd") == (True, "npx probe ok: 4.0.2")


def test_n1_no_kit_script_uses_temporarydirectory() -> None:
    """Quell-Waechter: jede weitere Stelle haette denselben Fehler (ignore_cleanup_errors gibt es erst ab 3.10)."""
    hits = []
    files = sorted(SCRIPTS_DIR.glob("*.py"))
    for path in files:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, (ast.Attribute, ast.Name)) and getattr(node, "attr", getattr(node, "id", "")) == "TemporaryDirectory":
                hits.append(f"{path.name}:{node.lineno}")
    assert len(files) >= 30, len(files)
    assert hits == [], hits
