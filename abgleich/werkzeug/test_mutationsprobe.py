"""CR-T18 (s21 Paket 6b): mutationsprobe.py wertet nur einen wirklich roten Test als gefangen.

Die Probe laeuft gegen einen kleinen Kit-Nachbau in tmp_path (mp.KIT wird umgelenkt), nie gegen den echten Baum.
"""
import hashlib
import importlib.util
import sys
from pathlib import Path

import pytest

HIER = Path(__file__).resolve().parent


def _probe_module():
    spec = importlib.util.spec_from_file_location("mutationsprobe_unter_test", HIER / "mutationsprobe.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def kit(tmp_path, monkeypatch):
    root = tmp_path / "kit"
    (root / "tests").mkdir(parents=True)
    (root / "mod.py").write_text("def f():\n    return 1\n\n\ndef g():\n    return 7\n", encoding="utf-8")
    (root / "tests" / "test_mod.py").write_text(
        "import pathlib\nimport sys\n\nsys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))\n"
        "import mod  # noqa: E402\n\n\ndef test_f():\n    assert mod.f() == 1\n", encoding="utf-8")
    (root / "tests" / "test_leer.py").write_text("# keine Tests\n", encoding="utf-8")
    mp = _probe_module()
    monkeypatch.setattr(mp, "KIT", root)
    return root, mp


def _run(mp, monkeypatch, capsys, target, test, old, new):
    before = hashlib.sha256(target.read_bytes()).hexdigest()
    monkeypatch.setattr(sys, "argv", ["mutationsprobe.py", str(target), test, old, new])
    rc = mp.main()
    out = capsys.readouterr().out
    assert hashlib.sha256(target.read_bytes()).hexdigest() == before, "target not restored"
    assert "gleich=True" in out, out
    return rc, out


def test_caught_mutation_is_red_and_exit_0(kit, monkeypatch, capsys):
    root, mp = kit
    rc, out = _run(mp, monkeypatch, capsys, root / "mod.py", "tests/test_mod.py::test_f", "return 1", "return 2")
    assert out.startswith("ROT (gut) rc=1"), out
    assert rc == 0


def test_surviving_mutation_is_green_and_exit_1(kit, monkeypatch, capsys):
    root, mp = kit
    rc, out = _run(mp, monkeypatch, capsys, root / "mod.py", "tests/test_mod.py::test_f", "return 7", "return 8")
    assert out.startswith("GRUEN") and "rc=0" in out, out
    assert rc == 1


@pytest.mark.parametrize("test_id, pytest_rc", [
    ("tests/test_mod.py::test_tippfehler", 4),  # Tippfehler in der Test-ID: nichts gelaufen
    ("tests/test_leer.py", 5),  # keine Tests gesammelt
])
def test_test_that_never_ran_is_invalid_not_red(kit, monkeypatch, capsys, test_id, pytest_rc):
    """Vorher: 'ok = rc != 0' -> rc 4/5 galt als 'ROT (gut)', die Probe meldete Erfolg (Exit 0)."""
    root, mp = kit
    rc, out = _run(mp, monkeypatch, capsys, root / "mod.py", test_id, "return 1", "return 2")
    assert out.startswith("UNGUELTIG") and f"rc={pytest_rc}" in out, out
    assert "ROT" not in out
    assert rc == 1


def test_mutation_that_breaks_collection_is_invalid(kit, monkeypatch, capsys):
    root, mp = kit
    rc, out = _run(mp, monkeypatch, capsys, root / "mod.py", "tests/test_mod.py::test_f", "def f():", "def f(:")
    # pytest: Sammelfehler = rc 2, mit Test-ID und Sammelfehler rc 4; beides ist kein roter Test
    assert out.startswith("UNGUELTIG") and ("rc=2" in out or "rc=4" in out), out
    assert rc == 1


def test_kit_root_is_where_the_script_lies():
    """Kein fest eingetragener Live-Pfad mehr: die Probe laeuft im Kit, zu dem diese Kopie gehoert."""
    mp = _probe_module()
    assert mp.KIT == HIER.parents[1]
    assert (mp.KIT / "abgleich" / "werkzeug" / "mutationsprobe.py").is_file()
