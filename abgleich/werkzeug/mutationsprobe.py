"""Mutation probe (findings.md 3.29): backup -> mutate -> test must go red -> restore -> sha256 equal.

Usage: mutationsprobe.py <target> <test-nodeid> <old> <new> [<old> <new> ...]  (one mutation per pair)
Never uses git. Prints one line per mutation.

Verdict per mutation (CR-T18): only pytest rc 1 with at least one failed test is "ROT (gut)"; rc 0 is
"GRUEN (Waechter blind!)"; every other rc (2 interrupted/collection error, 3 internal error, 4 usage error such
as a typo in the test id, 5 no tests collected) is "UNGUELTIG": the test never ran, which proves nothing.
Exit code: 0 every mutation red and the target restored (sha256 equal), 1 otherwise.
"""
import hashlib
import re
import shutil
import subprocess
import sys
from pathlib import Path

# CR-T18: the kit this copy belongs to (abgleich/werkzeug/ -> kit root), never a fixed path to the live tree
KIT = Path(__file__).resolve().parents[2]

_FAILED = re.compile(r"\b(\d+) failed\b")


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def verdict(rc: int, output: str) -> tuple[bool, str]:
    """(caught, label) of one pytest run: caught only with rc 1 and at least one failed test."""
    if rc == 1 and any(int(n) > 0 for n in _FAILED.findall(output)):
        return True, "ROT (gut)"
    if rc == 0:
        return False, "GRUEN (Wächter blind!)"
    return False, "UNGUELTIG (Test nicht gelaufen, kein Beleg)"


def main() -> int:
    target = Path(sys.argv[1])
    test = sys.argv[2]
    pairs = list(zip(sys.argv[3::2], sys.argv[4::2]))
    before = sha(target)
    backup = target.with_name(target.name + ".mutbak")
    shutil.copy2(target, backup)
    bad = 0
    try:
        for old, new in pairs:
            # bytes in, bytes out: no newline translation (a CRLF'd .sh would go red for the wrong reason)
            text = backup.read_bytes().decode("utf-8")
            assert text.count(old) == 1, f"mutation anchor not unique/absent: {old!r} ({text.count(old)})"
            target.write_bytes(text.replace(old, new).encode("utf-8"))
            proc = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", test],
                                  cwd=KIT, capture_output=True, text=True)
            shutil.copy2(backup, target)
            ok, label = verdict(proc.returncode, proc.stdout)
            bad += not ok
            print(f"{label} rc={proc.returncode} mutation={old[:60]!r}")
    finally:
        shutil.copy2(backup, target)
        backup.unlink()
    after = sha(target)
    print(f"sha256 vorher={before[:16]} nachher={after[:16]} gleich={before == after}")
    return 1 if bad or before != after else 0


if __name__ == "__main__":
    sys.exit(main())
