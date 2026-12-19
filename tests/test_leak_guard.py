"""Leak guard: versioned kit files carry no project, company, host or person names and no machine paths.

The kit is meant to be dropped into many projects. Names from the projects it was tried on must never end up in
its code, tests, docs or examples; a test that needs an example builds a synthetic one.

Two independent checks:

* **Name list** (never in the repository, so this file names nothing it forbids):
  ``SBOMKIT_LEAK_NAMES_FILE`` = path of a text file, one name per line, ``#`` starts a comment;
  ``SBOMKIT_LEAK_NAMES`` = names separated by ``;``. Both may be set; the lists are joined.
  Without either the name check is NOT run: it is skipped with ``LEAK_GUARD_NAMES_NOT_CHECKED`` and never
  counts as passed. A configured file that is missing or holds no name is a configuration error (red), and a
  list file inside the work tree must be git-ignored (red otherwise: the list itself would leak).
  A name matches case-insensitively where it is not part of a longer word (letters and digits around it).
* **Built-in generic patterns**, always run: user-profile paths (``<drive>:\\Users\\<name>``, ``/home/<name>``,
  ``/Users/<name>``) unless the name is a placeholder, and private addresses (IPv4 RFC 1918, IPv6 RFC 4193
  unique local). The documentation networks (RFC 5737, RFC 3849) are allowed.

Files checked: every file git tracks below the kit folder, plus the files git tracks at the top level of the
repository when the kit folder sits directly below it. Binary files are not read and are named in the summary
line ('N of M checked, skipped: ...'); UTF-16 (with or without BOM) and cp1252 files are decoded and checked. Without git or outside a git work tree nothing is checked: skipped, named.

Export check (review 09.12.2026, P2-7): with ``SBOMKIT_LEAK_GUARD_DIR`` set, every regular file below that directory
is checked instead (no git; links are not followed) - ``scripts/export_kit.py`` points it at the unpacked export.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import pytest

KIT_ROOT = Path(__file__).resolve().parent.parent
NAMES_FILE_ENV = "SBOMKIT_LEAK_NAMES_FILE"
NAMES_ENV = "SBOMKIT_LEAK_NAMES"
DIR_ENV = "SBOMKIT_LEAK_GUARD_DIR"
_BINARY_PROBE = 8192


class LeakGuardConfigError(Exception):
    """The name list is configured but unusable (missing file, no names)."""


# ---------------------------------------------------------------------------------------------------------------
# name list
# ---------------------------------------------------------------------------------------------------------------


def parse_names(text: str) -> List[str]:
    names: List[str] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line and line.casefold() not in {n.casefold() for n in names}:
            names.append(line)
    return names


def load_names(env: Mapping[str, str]) -> Tuple[List[str], List[str], Optional[Path]]:
    """(names, sources, list file). Empty names and no sources = nothing configured (caller skips)."""
    names: List[str] = []
    sources: List[str] = []
    list_file: Optional[Path] = None
    file_value = (env.get(NAMES_FILE_ENV) or "").strip()
    if file_value:
        list_file = Path(file_value)
        if not list_file.is_file():
            raise LeakGuardConfigError(f"{NAMES_FILE_ENV}={file_value!r} is not a file")
        from_file = parse_names(list_file.read_text(encoding="utf-8-sig", errors="strict"))
        if not from_file:
            raise LeakGuardConfigError(f"{NAMES_FILE_ENV}={file_value!r} holds no name (empty list checks nothing)")
        names.extend(from_file)
        sources.append(f"{NAMES_FILE_ENV} ({len(from_file)} names)")
    inline_value = env.get(NAMES_ENV)
    if inline_value is not None and inline_value.strip():
        inline = parse_names("\n".join(inline_value.split(";")))
        if not inline:
            raise LeakGuardConfigError(f"{NAMES_ENV} is set but holds no name")
        names.extend(n for n in inline if n.casefold() not in {m.casefold() for m in names})
        sources.append(f"{NAMES_ENV} ({len(inline)} names)")
    return names, sources, list_file


_CAMEL_SPLIT_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")


def _name_regex(name: str) -> str:
    """A listed name and its spellings: a path separator also matches its escaped (\\\\) and '/' forms; a name of
    several words ('acme-widget', 'AcmeWidget') also matches them joined by '-', '_', '.', a space or nothing
    (review 09.12.2026, P2-5). Case is ignored; word boundaries are checked in name_hits."""
    if re.search(r"[\\/]", name):
        return r"(?:\\\\|\\|/)".join(re.escape(part) for part in re.split(r"[\\/]", name))
    words = [w for part in re.split(r"[-_.\s]+", name) if part for w in (_CAMEL_SPLIT_RE.findall(part) or [part])]
    if len(words) <= 1:
        return re.escape(name)
    return r"[-_.\s]?".join(re.escape(w) for w in words)


def name_pattern(names: Sequence[str]) -> "re.Pattern[str]":
    alternatives = "|".join(_name_regex(n) for n in sorted(names, key=len, reverse=True))
    return re.compile(rf"(?:{alternatives})", re.IGNORECASE)


def _starts_a_word(line: str, i: int) -> bool:
    """A name starts at a word start: no letter/digit before it, or a CamelCase boundary (lower/digit -> Upper)."""
    if i == 0 or not line[i - 1].isalnum():
        return True
    return line[i].isupper() and (line[i - 1].islower() or line[i - 1].isdigit())


def _ends_a_word(line: str, j: int) -> bool:
    """A name ends at a word end: no letter/digit after it, or the next CamelCase word starts (lower -> Upper)."""
    if j >= len(line) or not line[j].isalnum():
        return True
    return line[j].isupper() and line[j - 1].islower()


# ---------------------------------------------------------------------------------------------------------------
# generic patterns
# ---------------------------------------------------------------------------------------------------------------

# placeholder account names that never identify a person or a machine
PLACEHOLDER_USERS = frozenset({
    "someone", "user", "username", "name", "me", "you", "x", "example", "public", "default", "default user",
    "all users", "runneradmin", "runner", "jenkins", "ci", "build", "builder", "agent", "shared", "nobody",
})

_SEP = r"(?:\\\\|\\|/)+"
_WIN_USER = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:" + _SEP + r"Users" + _SEP + r"([^\\/\s\"'`<>|*?:;,()\[\]{}]+)",
                       re.IGNORECASE)
# review 09.12.2026 (P2-5): also behind a file URL ('path+file:///home/<user>' - the form cargo-cyclonedx writes)
_HOME = re.compile(r"(?:(?<=file://)|(?<![\w.%:/~-]))/home/([A-Za-z_][A-Za-z0-9_.-]*)")
_MAC_USER = re.compile(r"(?:(?<=file://)|(?<![\w.%:/~-]))/Users/([A-Za-z0-9_][A-Za-z0-9_.-]*)")
_IPV4 = re.compile(r"(?<![\w.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\w-]|\.\d)")
_ULA = re.compile(r"(?<![\w:])(f[cd][0-9a-f]{2}:[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){1,6})(?![\w:])", re.IGNORECASE)


def _placeholder(user: str) -> bool:
    folded = user.strip().strip(".").casefold()
    return not folded or folded in PLACEHOLDER_USERS or user[:1] in "%$<{" or set(user) <= {"."}


def private_ipv4(octets: Sequence[int]) -> bool:
    a, b = octets[0], octets[1]
    return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)


def generic_hits(text: str) -> List[Tuple[int, str, str]]:
    """[(line number, class, matched text)] for user-profile paths and private addresses."""
    hits: List[Tuple[int, str, str]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for rx, label in ((_WIN_USER, "USER_PROFILE_PATH"), (_HOME, "USER_PROFILE_PATH"),
                          (_MAC_USER, "USER_PROFILE_PATH")):
            for m in rx.finditer(line):
                if not _placeholder(m.group(1)):
                    hits.append((lineno, label, m.group(0)))
        for m in _IPV4.finditer(line):
            octets = [int(g) for g in m.groups()]
            if all(o <= 255 for o in octets) and private_ipv4(octets):
                hits.append((lineno, "PRIVATE_IPV4", m.group(0)))
        for m in _ULA.finditer(line):
            if m.group(1).count(":") >= 2:
                hits.append((lineno, "PRIVATE_IPV6_ULA", m.group(1)))
    return hits


def name_hits(text: str, pattern: "re.Pattern[str]") -> List[Tuple[int, str, str]]:
    """Listed names at word boundaries (also CamelCase boundaries: 'MyAcmeWidgetFixture'); never in the middle of a
    word ('ProcessStartInfo' holds no listed 'SST'-like name)."""
    hits: List[Tuple[int, str, str]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        pos = 0
        while pos <= len(line):
            m = pattern.search(line, pos)
            if not m:
                break
            if m.end() > m.start() and _starts_a_word(line, m.start()) and _ends_a_word(line, m.end()):
                hits.append((lineno, "NAME", m.group(0)))
                pos = m.end()
            else:
                pos = m.start() + 1
    return hits


# ---------------------------------------------------------------------------------------------------------------
# versioned files
# ---------------------------------------------------------------------------------------------------------------


def _git() -> Optional[str]:
    return shutil.which("git")


def _git_out(args: Sequence[str], cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run([_git() or "git", *args], cwd=str(cwd), capture_output=True, timeout=120, check=False)


def versioned_files() -> Tuple[Path, List[Path]]:
    """(work-tree top, files to check); skips (named) without git or outside a work tree.

    With SBOMKIT_LEAK_GUARD_DIR: (that directory, every regular file below it) - the check of an export."""
    plain = os.environ.get(DIR_ENV, "")
    if plain:
        root = Path(plain).resolve()
        assert root.is_dir(), f"LEAK_GUARD_CONFIG_ERROR: {DIR_ENV}={plain!r} is no directory"
        found: List[Path] = []
        for cur, dirs, names in os.walk(root, followlinks=False):
            dirs[:] = sorted(d for d in dirs if not os.path.islink(os.path.join(cur, d)))
            for name in sorted(names):
                path = Path(cur) / name
                if path.is_file() and not path.is_symlink():
                    found.append(path)
        return root, found
    if _git() is None:
        pytest.skip("LEAK_GUARD_NOT_CHECKED: git not on PATH; versioned files cannot be listed")
    top = _git_out(["rev-parse", "--show-toplevel"], KIT_ROOT)
    if top.returncode != 0:
        pytest.skip("LEAK_GUARD_NOT_CHECKED: the kit is not inside a git work tree; nothing is versioned here")
    top_dir = Path(top.stdout.decode("utf-8", "replace").strip()).resolve()
    listed = _git_out(["ls-files", "-z"], top_dir)
    assert listed.returncode == 0, listed.stderr.decode("utf-8", "replace")
    kit_rel = KIT_ROOT.resolve().relative_to(top_dir).as_posix() if KIT_ROOT.resolve() != top_dir else ""
    kit_directly_below = KIT_ROOT.resolve().parent == top_dir
    files: List[Path] = []
    for rel in listed.stdout.decode("utf-8", "replace").split("\0"):
        if not rel:
            continue
        inside_kit = not kit_rel or rel == kit_rel or rel.startswith(kit_rel + "/")
        top_level = "/" not in rel
        if inside_kit or (kit_directly_below and top_level):
            path = top_dir / rel
            if path.is_file():
                files.append(path)
    return top_dir, files


def decode_text(data: bytes) -> Optional[str]:
    """Text of a file or None for a binary file (review 09.12.2026, P2-5): UTF-16 with BOM, UTF-16 without BOM
    (every other byte NUL), UTF-8, else cp1252 - a name in a UTF-16 or cp1252 file is found as well."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace")
    probe = data[:_BINARY_PROBE]
    if b"\0" in probe:
        even, odd = probe[0::2], probe[1::2]
        if len(probe) >= 4 and odd.count(0) >= 0.9 * len(odd) and even.count(0) == 0:
            return data.decode("utf-16-le", "replace")
        if len(probe) >= 4 and even.count(0) >= 0.9 * len(even) and odd.count(0) == 0:
            return data.decode("utf-16-be", "replace")
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


SKIPPED_BINARY: List[str] = []   # names of the files the last scan() did not read (shown in the summary line)


def scan(files: Iterable[Path], check) -> Tuple[Dict[str, List[Tuple[int, str, str]]], int, int]:
    """({file: hits}, text files read, binary files not read); the binary files are listed in SKIPPED_BINARY."""
    found: Dict[str, List[Tuple[int, str, str]]] = {}
    read = binary = 0
    SKIPPED_BINARY.clear()
    for path in files:
        text = decode_text(path.read_bytes())
        if text is None:
            binary += 1
            SKIPPED_BINARY.append(path.name)
            continue
        read += 1
        hits = check(text)
        if hits:
            found[str(path)] = hits
    return found, read, binary


def _skipped_note() -> str:
    return ("skipped (binary): " + ", ".join(sorted(SKIPPED_BINARY))) if SKIPPED_BINARY else "skipped: none"


def _report(found: Mapping[str, List[Tuple[int, str, str]]], top: Path) -> str:
    lines = []
    for file, hits in sorted(found.items()):
        rel = Path(file).relative_to(top).as_posix()
        lines.extend(f"{rel}:{lineno}: {label}: {text}" for lineno, label, text in hits)
    return "\n".join(lines)


# ---------------------------------------------------------------------------------------------------------------
# the guard
# ---------------------------------------------------------------------------------------------------------------


def test_leak_guard_names_in_versioned_files(capsys) -> None:
    try:
        names, sources, list_file = load_names(os.environ)
    except LeakGuardConfigError as exc:
        pytest.fail(f"LEAK_GUARD_CONFIG_ERROR: {exc}")
    if not names:
        pytest.skip(f"LEAK_GUARD_NAMES_NOT_CHECKED: neither {NAMES_FILE_ENV} nor {NAMES_ENV} is set; "
                    "project/company/host names were NOT checked (not passed)")
    top, files = versioned_files()
    assert files, f"LEAK_GUARD: 0 versioned files found under {KIT_ROOT} - nothing checked is never green"
    if list_file is not None:
        _assert_list_file_not_versioned(list_file, top)
    pattern = name_pattern(names)
    found, read, binary = scan(files, lambda t: name_hits(t, pattern))
    with capsys.disabled():
        print(f"\nLEAK_GUARD_NAMES: {read} of {len(files)} versioned files checked, {_skipped_note()}; "
              f"{len(names)} names from {', '.join(sources)}; files with hits: {len(found)}")
    assert read > 0, "LEAK_GUARD_NAMES: no text file read - nothing checked is never green"
    assert not found, "LEAK_GUARD_NAMES: names from the list in versioned files:\n" + _report(found, top)


def _assert_list_file_not_versioned(list_file: Path, top: Path) -> None:
    resolved = list_file.resolve()
    try:
        rel = resolved.relative_to(top).as_posix()
    except ValueError:
        return  # outside the work tree: git cannot version it
    tracked = _git_out(["ls-files", "--error-unmatch", "--", rel], top)
    assert tracked.returncode != 0, f"LEAK_GUARD_CONFIG_ERROR: the name list {rel} is versioned - it leaks itself"
    ignored = _git_out(["check-ignore", "-q", "--", rel], top)
    assert ignored.returncode == 0, (f"LEAK_GUARD_CONFIG_ERROR: the name list {rel} lies in the work tree and is not "
                                     "git-ignored; one 'git add' would version it")


def test_leak_guard_generic_patterns_in_versioned_files(capsys) -> None:
    top, files = versioned_files()
    assert files, f"LEAK_GUARD: 0 versioned files found under {KIT_ROOT} - nothing checked is never green"
    found, read, binary = scan(files, generic_hits)
    with capsys.disabled():
        print(f"\nLEAK_GUARD_GENERIC: {read} of {len(files)} versioned files checked, {_skipped_note()}; "
              f"files with hits: {len(found)}")
    assert read > 0, "LEAK_GUARD_GENERIC: no text file read - nothing checked is never green"
    assert not found, ("LEAK_GUARD_GENERIC: user-profile paths or private addresses in versioned files "
                       "(use a placeholder user or an RFC 5737 / RFC 3849 documentation address):\n"
                       + _report(found, top))


# ---------------------------------------------------------------------------------------------------------------
# the guard's own parts (synthetic names only; forbidden examples are assembled at run time)
# ---------------------------------------------------------------------------------------------------------------

_SYNTH = "zq" + "xv-demo"  # stands for any listed name


def test_name_list_loading_and_errors(tmp_path: Path) -> None:
    assert load_names({}) == ([], [], None)
    assert load_names({NAMES_ENV: "  "}) == ([], [], None)
    f = tmp_path / "names.txt"
    f.write_text("# comment only\n\n", encoding="utf-8")
    with pytest.raises(LeakGuardConfigError, match="holds no name"):
        load_names({NAMES_FILE_ENV: str(f)})
    with pytest.raises(LeakGuardConfigError, match="is not a file"):
        load_names({NAMES_FILE_ENV: str(tmp_path / "missing.txt")})
    with pytest.raises(LeakGuardConfigError, match="holds no name"):
        load_names({NAMES_ENV: ";;"})
    f.write_text(f"{_SYNTH}  # trailing comment\nOther-Name\n{_SYNTH.upper()}\n", encoding="utf-8")
    names, sources, list_file = load_names({NAMES_FILE_ENV: str(f), NAMES_ENV: f"third;{_SYNTH}"})
    assert names == [_SYNTH, "Other-Name", "third"] and list_file == f and len(sources) == 2


def test_name_matching_whole_word_case_insensitive() -> None:
    pat = name_pattern([_SYNTH, "abc"])
    text = f"ok\nsee {_SYNTH.upper()}/x and _{_SYNTH}_like\nabcdef xabc abc-1\n"
    assert [(n, h) for n, _, h in name_hits(text, pat)] == [(2, _SYNTH.upper()), (2, _SYNTH), (3, "abc")]
    path_pat = name_pattern(["Q:" + "\\" + _SYNTH])
    seps = ("\\", "\\\\", "/")
    text = "\n".join("see Q:" + sep + _SYNTH + sep + "x" for sep in seps)
    assert [h for _, _, h in name_hits(text, path_pat)] == ["Q:" + sep + _SYNTH for sep in seps]
    assert name_hits("Q:" + _SYNTH, path_pat) == []


@pytest.mark.parametrize("text, expected", [
    ("C:" + "\\Users\\" + "jdoe" + "\\repo", ["USER_PROFILE_PATH"]),
    ("path+file:///C:" + "/Users/" + "jdoe" + "/ws#1.0", ["USER_PROFILE_PATH"]),
    ("c:" + "\\\\Users\\\\" + "jdoe", ["USER_PROFILE_PATH"]),
    ("/ho" + "me/" + "jdoe/.cache", ["USER_PROFILE_PATH"]),
    ("cd /Us" + "ers/" + "jdoe/src", ["USER_PROFILE_PATH"]),
    ("C:/Users/someone/ws and C:\\Users\\<user>\\x and C:/Users/... and %USERPROFILE%", []),
    ("/home/jenkins/agent /home/ci/job /home/x %2Fhome%2Fci", []),
    ("C:/Users/%USERNAME%/x $HOME/Users/x", []),
    ("1" + "92.168.1.20 and 1" + "0.1.2.3 and 172" + ".20.0.5", ["PRIVATE_IPV4"] * 3),
    ("192.0.2.10 198.51.100.7 203.0.113.9 8.8.8.8 172.32.0.1 10.0.19041.1 v10.0.0.1x", []),
    ("f" + "d12:3456:789a::1 and 2001:db8::1", ["PRIVATE_IPV6_ULA"]),
    ("fd00 fc00: deadbeef", []),
])
def test_generic_patterns(text: str, expected: List[str]) -> None:
    assert [label for _, label, _ in generic_hits(text)] == expected, generic_hits(text)


def test_guard_goes_red_on_a_planted_leak(tmp_path: Path) -> None:
    """The scan wiring itself: a planted name and a planted address in a text file are found; binaries counted."""
    good = tmp_path / "a.md"
    good.write_text("clean text\n", encoding="utf-8")
    bad = tmp_path / "b.py"
    bad.write_text(f"x = '{_SYNTH}'\nhost = '1" + "92.168.0.9'\n", encoding="utf-8")
    blob = tmp_path / "c.bin"
    blob.write_bytes(b"\0" + _SYNTH.encode())
    found, read, binary = scan([good, bad, blob], lambda t: name_hits(t, name_pattern([_SYNTH])) + generic_hits(t))
    assert (read, binary) == (2, 1)
    assert list(found) == [str(bad)] and [h[1] for h in found[str(bad)]] == ["NAME", "PRIVATE_IPV4"]


def test_list_file_inside_work_tree_must_be_ignored(tmp_path: Path) -> None:
    if _git() is None:
        pytest.skip("LEAK_GUARD_NOT_CHECKED: git not on PATH")
    repo = tmp_path / "r"
    repo.mkdir()
    assert _git_out(["init", "-q"], repo).returncode == 0
    (repo / ".gitignore").write_text("ignored.txt\n", encoding="utf-8")
    (repo / "ignored.txt").write_text(_SYNTH + "\n", encoding="utf-8")
    (repo / "plain.txt").write_text(_SYNTH + "\n", encoding="utf-8")
    top = Path(_git_out(["rev-parse", "--show-toplevel"], repo).stdout.decode().strip()).resolve()
    _assert_list_file_not_versioned(repo / "ignored.txt", top)
    _assert_list_file_not_versioned(tmp_path / "outside.txt", top)
    with pytest.raises(AssertionError, match="not git-ignored"):
        _assert_list_file_not_versioned(repo / "plain.txt", top)
    assert _git_out(["add", "-f", "ignored.txt"], repo).returncode == 0
    with pytest.raises(AssertionError, match="is versioned"):
        _assert_list_file_not_versioned(repo / "ignored.txt", top)


# ---------------------------------------------------------------------------------------------------------------
# agent instruction files (decision 8 of 09.12.2026): they hold session paths and working notes, never product content
# ---------------------------------------------------------------------------------------------------------------

AGENT_INSTRUCTION_FILES = frozenset({"gemini.md", "claude.md", "agents.md", "handover.md", "copilot-instructions.md",
                                     ".cursorrules", ".windsurfrules"})


def agent_instruction_files(rel_paths: Iterable[str]) -> List[str]:
    return sorted(r for r in rel_paths if r.rsplit("/", 1)[-1].casefold() in AGENT_INSTRUCTION_FILES)


def test_leak_guard_no_agent_instruction_file_is_versioned(capsys) -> None:
    top, files = versioned_files()
    assert files, f"LEAK_GUARD: 0 versioned files found under {KIT_ROOT} - nothing checked is never green"
    rels = [p.relative_to(top).as_posix() for p in files]
    found = agent_instruction_files(rels)
    with capsys.disabled():
        print(f"\nLEAK_GUARD_AGENT_FILES: {len(rels)} versioned file names checked; agent instruction files: {len(found)}")
    assert found == [], ("LEAK_GUARD_AGENT_FILES: agent instruction files are versioned (keep them local and "
                         f"git-ignored, decision 8 of 09.12.2026): {found}")


def test_agent_instruction_file_names() -> None:
    assert agent_instruction_files(["GEMINI.md", "a/b/Handover.md", "docs/README.md", "x/AGENTS.MD", "gemini.md.txt",
                                    ".github/copilot-instructions.md"]) == [
        ".github/copilot-instructions.md", "GEMINI.md", "a/b/Handover.md", "x/AGENTS.MD"]


# ---------------------------------------------------------------------------------------------------------------
# review 09.12.2026 (P2-5): forms the first version missed
# ---------------------------------------------------------------------------------------------------------------

_SYNTH2 = "Zqxv" + "Widget"   # a two-word synthetic name


@pytest.mark.parametrize("text", [
    "path+file:///ho" + "me/jdoe/ws/crate#1.0",
    "file:///Us" + "ers/jdoe/src",
])
def test_p2_5_user_paths_behind_a_file_url(text: str) -> None:
    assert [label for _, label, _ in generic_hits(text)] == ["USER_PROFILE_PATH"], generic_hits(text)


@pytest.mark.parametrize("text, hit", [
    (_SYNTH2, True),
    ("My" + _SYNTH2 + "Fixture", True),
    ("zqxv-widget", True), ("zqxv_widget", True), ("Zqxv Widget", True), ("zqxv.widget", True),
    ("zqxvwidget", True),
    ("xzqxvwidgetx", False),          # inside a lower-case word
    ("zqxvwidgets", False),           # longer word
])
def test_p2_5_name_spellings_and_camel_case_boundaries(text: str, hit: bool) -> None:
    assert bool(name_hits(text, name_pattern(["zqxv-widget"]))) is hit, text


def test_p2_5_no_hit_in_the_middle_of_a_word() -> None:
    """The two known false alarms: a short listed name inside a CamelCase word or a lower-case run."""
    assert name_hits("var psi = New-Object System.Diagnostics.ProcessStartInfo", name_pattern(["sst"])) == []
    pat = name_pattern(["Q" + "SST"])
    assert name_hits("qssta", pat) == [] and len(name_hits("QSST-dev", pat)) == 1
    # only the start decides here (the name ends the line): a lower-case run before it is no word start
    assert name_hits("processsst", name_pattern(["sst"])) == [] and name_hits("aqsst", pat) == []
    assert len(name_hits("abcQSST", pat)) == 1  # CamelCase boundary: a word start


def test_p2_5_utf16_and_cp1252_files_are_read(tmp_path: Path) -> None:
    files = []
    for enc, name in (("utf-16", "bom16.txt"), ("utf-16-le", "le16.txt"), ("utf-16-be", "be16.txt")):
        f = tmp_path / name
        f.write_bytes(("x = '" + _SYNTH2 + "'\n").encode(enc))
        files.append(f)
    cp = tmp_path / "cp.txt"
    cp.write_bytes(("caf" + chr(233) + " " + _SYNTH2 + "\n").encode("cp1252"))
    files.append(cp)
    blob = tmp_path / "blob.bin"
    blob.write_bytes(bytes(range(256)) * 4)
    files.append(blob)
    found, read, binary = scan(files, lambda t: name_hits(t, name_pattern([_SYNTH2])))
    assert (read, binary) == (4, 1) and SKIPPED_BINARY == ["blob.bin"]
    assert sorted(Path(f).name for f in found) == ["be16.txt", "bom16.txt", "cp.txt", "le16.txt"]
    assert _skipped_note() == "skipped (binary): blob.bin"


# ---------------------------------------------------------------------------------------------------------------
# P2-7: the kit is passed on only as an export (git archive) checked by this guard; the history keeps old names
# ---------------------------------------------------------------------------------------------------------------


def test_p2_7_directory_mode_lists_every_file_without_git(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "x.txt").write_text("hello", encoding="utf-8")
    (tmp_path / "y.md").write_text(_SYNTH, encoding="utf-8")
    monkeypatch.setenv(DIR_ENV, str(tmp_path))
    top, files = versioned_files()
    assert top == tmp_path.resolve()
    assert sorted(p.relative_to(top).as_posix() for p in files) == ["a/x.txt", "y.md"]
    found, read, _binary = scan(files, lambda t: name_hits(t, name_pattern([_SYNTH])))
    assert read == 2 and list(found) == [str(tmp_path.resolve() / "y.md")], found


def _export(args, env):
    return subprocess.run([sys.executable, str(KIT_ROOT / "scripts" / "export_kit.py"), *args], env=env,
                          capture_output=True, text=True, timeout=1800, encoding="utf-8", errors="replace")


def test_p2_7_export_without_name_list_is_refused(tmp_path: Path) -> None:
    env = {k: v for k, v in os.environ.items() if k not in (NAMES_FILE_ENV, NAMES_ENV, DIR_ENV)}
    proc = _export(["--out", str(tmp_path / "kit.zip")], env)
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "LEAK_GUARD_NAMES_NOT_CHECKED" in proc.stderr and not (tmp_path / "kit.zip").exists()


def test_p2_7_export_is_checked_and_a_planted_name_removes_it(tmp_path: Path) -> None:
    if _git() is None or _git_out(["rev-parse", "--show-toplevel"], KIT_ROOT).returncode != 0:
        pytest.skip("LEAK_GUARD_NOT_CHECKED: no git work tree; the export cannot be made")
    env = {k: v for k, v in os.environ.items() if k not in (NAMES_FILE_ENV, DIR_ENV)}
    # a name that is surely in the committed kit (its own README title word) must remove the export ...
    env[NAMES_ENV] = "CycloneDX"
    bad = _export(["--out", str(tmp_path / "bad.zip")], env)
    assert bad.returncode == 1, bad.stdout + bad.stderr
    assert "EXPORT_LEAK_GUARD_FAILED" in bad.stderr and not (tmp_path / "bad.zip").exists(), bad.stderr
    # ... and a synthetic name that is nowhere passes, with the file count named
    env[NAMES_ENV] = _SYNTH
    good = _export(["--out", str(tmp_path / "good.zip")], env)
    assert good.returncode == 0, good.stdout + good.stderr
    assert "EXPORT_LEAK_GUARD_PASSED: " in good.stdout and (tmp_path / "good.zip").is_file(), good.stdout
