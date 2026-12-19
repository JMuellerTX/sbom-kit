"""Content checks of the document formats the K2 check (non_code_check.py) allows (review 3 of 09.12.2026).

Every function gets the bytes (or the path) of one file and answers with a Problem or None:

* ``Problem(why, cls)`` - a finding (cls ``software`` unless stated), or ``Problem(why, not_checked=True)`` when the
  content could not be inspected completely (the K2 check is then incomplete, never green).

What is read (and what is a known limit) is documented in ENTSCHEIDUNGEN.md section 10 and the README (K2):

* OLE compound files (.doc/.xls/.ppt/.vsd): the directory is read; the main stream of the format must be there; a
  Windows Installer package (msi/msp/mst) is refused; macro and embedded-object storages (VBA, Macros, ObjectPool,
  MBD*, Ole10Native, ObjInfo) are findings that are never acceptable; in .xls the BoundSheet records (macro sheets,
  Excel 4.0 macros, VBA modules) and FILEPASS (encryption) are read; in .ppt the record tree of the 'PowerPoint
  Document' stream (embedded OLE objects, VBA, ActiveX, encryption); in .doc the encryption flag of the FIB.
* Fonts: sfnt table directory (TrueType/OpenType/collections), WOFF/WOFF2 length field, EOT size field; data after
  the font tables is a finding.
* Images: PNG must end with IEND, GIF with its trailer, WebP/BMP with their size fields; JPEG is walked to its end
  marker; data after the image end with an executable or archive signature is a finding.
* PDF: names are read with their #xx escapes resolved; JavaScript/JS/OpenAction/AA/Launch/EmbeddedFile(s)/RichMedia/
  GoToE/XFA/SubmitForm/ImportData are findings; compressed object streams (ObjStm) are unpacked (FlateDecode); one that
  cannot be unpacked is "not fully inspected"; data after the last %%EOF is a finding.
* HTML/SVG/XHTML: script elements (also with a namespace prefix), iframe/object/embed/frame/applet/base, every on*
  attribute, javascript:/vbscript: after entity and whitespace normalisation, external stylesheets/imports.
* RTF: embedded objects (\\object, \\objemb, \\objdata, ...).
* Zip documents: the zip must start at offset 0 (nothing in front), every member's first bytes are read (an executable
  or archive under an image name is a finding), external templates/OLE links in the relationships are findings.
"""

from __future__ import annotations

import binascii
import html
import json
import re
import struct
import zlib
from typing import Any, Callable, Dict, List, Optional, Tuple

import sbomkit_python  # noqa: F401  (the kit's Python version guard first)

CLASS_SOFTWARE = "software"


class Problem:
    __slots__ = ("why", "cls", "not_checked")

    def __init__(self, why: str, cls: str = CLASS_SOFTWARE, not_checked: bool = False) -> None:
        self.why = why
        self.cls = cls
        self.not_checked = not_checked

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Problem({self.why!r}, {self.cls!r}, not_checked={self.not_checked})"


# --- strong signatures of executables and archives (at least 5 fixed bytes; used inside other formats) -------------
_STRONG_SIG_RE = re.compile(
    rb"PE\x00\x00(?:\x4c\x01|\x64\x86|\x64\xaa|\xc4\x01)"      # PE header: i386, amd64, arm64, armnt
    rb"|\x7fELF[\x01\x02][\x01\x02]\x01"                        # ELF ident
    rb"|PK\x03\x04[\x0a\x14\x2d]\x00"                           # zip local header (version 1.0/2.0/4.5)
    rb"|PK\x05\x06\x00\x00\x00\x00"                             # zip end record (single disk)
    rb"|Rar!\x1a\x07|7z\xbc\xaf\x27\x1c|MSCF\x00\x00\x00\x00"
    rb"|\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1|\xfd7zXZ\x00"
    rb"|\xcf\xfa\xed\xfe[\x07\x0c]\x00\x00\x01|\xce\xfa\xed\xfe[\x07\x0c]\x00\x00\x00")


def strong_signature(data: bytes) -> str:
    """The first executable/archive signature in data, '' if none."""
    m = _STRONG_SIG_RE.search(data)
    if not m:
        return ""
    s = m.group(0)
    if s.startswith(b"PE"):
        return "PE executable header"
    if s.startswith(b"\x7fELF"):
        return "ELF header"
    if s.startswith(b"PK"):
        return "zip archive"
    if s.startswith(b"Rar!"):
        return "rar archive"
    if s.startswith(b"7z"):
        return "7z archive"
    if s.startswith(b"MSCF"):
        return "cab archive"
    if s.startswith(b"\xd0\xcf"):
        return "OLE compound file"
    if s.startswith(b"\xfd7z"):
        return "xz archive"
    return "Mach-O header"


# --- OLE compound files ------------------------------------------------------------------------------------------
_FREE, _END = 0xFFFFFFFF, 0xFFFFFFFE
# root CLSIDs {000C1084-...} msi, {000C1086-...} msp, {000C1082-...} mst (little-endian first group)
_MSI_CLSID_PREFIXES = (b"\x84\x10\x0c\x00", b"\x86\x10\x0c\x00", b"\x82\x10\x0c\x00")
_MSI_CLSID_TAIL = b"\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
OLE_MAIN_STREAMS: Dict[str, Tuple[str, ...]] = {
    ".doc": ("WordDocument",), ".dot": ("WordDocument",),
    ".xls": ("Workbook", "Book"), ".xlt": ("Workbook", "Book"),
    ".ppt": ("PowerPoint Document",), ".pot": ("PowerPoint Document",), ".pps": ("PowerPoint Document",),
    ".vsd": ("VisioDocument",),
}
# storages/streams of macros and embedded objects (compared case-insensitively; MBD* = embedded objects in .xls)
OLE_ACTIVE_NAMES = ("_vba_project_cur", "_vba_project", "vba", "macros", "objectpool", "\x01ole10native", "objinfo",
                    "vbaproject", "_xmlsignatures_macros")
OLE_ACTIVE_PREFIXES = ("mbd",)


class _Cfb:
    """A minimal reader of the compound file binary format (MS-CFB): directory and streams, loops guarded."""

    def __init__(self, data: bytes) -> None:
        if len(data) < 512 or not data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
            raise ValueError("no OLE header")
        self.data = data
        shift = struct.unpack_from("<H", data, 0x1E)[0]
        mini_shift = struct.unpack_from("<H", data, 0x20)[0]
        if shift not in (9, 12) or mini_shift != 6:
            raise ValueError("unexpected sector size")
        self.ss = 1 << shift
        self.cutoff = struct.unpack_from("<I", data, 0x38)[0]
        n_fat = struct.unpack_from("<I", data, 0x2C)[0]
        first_dir = struct.unpack_from("<I", data, 0x30)[0]
        first_minifat = struct.unpack_from("<I", data, 0x3C)[0]
        first_difat, n_difat = struct.unpack_from("<II", data, 0x44)
        # review 4, R1: the FAT can never have more sectors than the file, and no FAT sector is listed twice (a DIFAT
        # naming one sector a million times made a 274 KB file allocate 1.1 GiB)
        if n_fat > len(data) // self.ss + 1:
            raise ValueError("FAT larger than the file")
        fat_sectors: List[int] = []
        listed = set()

        def add(values) -> None:
            for s in values:
                if s in (_FREE, _END) or len(fat_sectors) >= n_fat:
                    continue
                if s in listed:
                    raise ValueError("FAT sector listed twice")
                listed.add(s)
                fat_sectors.append(s)

        add(struct.unpack_from("<109I", data, 0x4C))
        sid, seen = first_difat, set()
        while sid not in (_FREE, _END) and n_difat > 0 and len(fat_sectors) < n_fat:
            if sid in seen or len(seen) > 100000:
                raise ValueError("DIFAT loop")
            seen.add(sid)
            block = self._sector(sid)
            vals = struct.unpack_from(f"<{self.ss // 4}I", block)
            add(vals[:-1])
            sid = vals[-1]
            n_difat -= 1
        if len(fat_sectors) < n_fat:
            raise ValueError("FAT incomplete")
        fat: List[int] = []
        for s in fat_sectors:
            fat.extend(struct.unpack_from(f"<{self.ss // 4}I", self._sector(s)))
        self.fat = fat
        dir_bytes = self._chain_bytes(first_dir, self.fat, self._sector)
        self.entries = []
        for off in range(0, len(dir_bytes) - 127, 128):
            e = dir_bytes[off:off + 128]
            name_len = struct.unpack_from("<H", e, 64)[0]
            etype = e[66]
            if etype == 0:
                continue
            name = e[:max(0, min(name_len, 64) - 2)].decode("utf-16-le", "replace")
            start = struct.unpack_from("<I", e, 116)[0]
            size = struct.unpack_from("<Q", e, 120)[0]
            if self.ss == 512:
                size &= 0xFFFFFFFF
            self.entries.append({"name": name, "type": etype, "clsid": e[80:96], "start": start, "size": size})
        if not self.entries or self.entries[0]["type"] != 5:
            raise ValueError("no root entry")
        root = self.entries[0]
        self.mini_stream = self._chain_bytes(root["start"], self.fat, self._sector)[:root["size"]] \
            if root["start"] not in (_FREE, _END) else b""
        self.minifat: List[int] = []
        if first_minifat not in (_FREE, _END):
            mf = self._chain_bytes(first_minifat, self.fat, self._sector)
            self.minifat = list(struct.unpack_from(f"<{len(mf) // 4}I", mf))

    def _sector(self, sid: int) -> bytes:
        off = (sid + 1) * self.ss
        if sid >= 0xFFFFFFFA or off + self.ss > len(self.data) + self.ss:
            raise ValueError("sector out of range")
        block = self.data[off:off + self.ss]
        if len(block) < self.ss:
            block += b"\x00" * (self.ss - len(block))
        return block

    def _mini_sector(self, sid: int) -> bytes:
        off = sid * 64
        if off + 64 > len(self.mini_stream):
            raise ValueError("mini sector out of range")
        return self.mini_stream[off:off + 64]

    @staticmethod
    def _chain_bytes(start: int, table: List[int], read) -> bytes:
        out, sid, seen = [], start, set()
        while sid not in (_FREE, _END):
            if sid in seen or sid >= len(table) or len(seen) > 2_000_000:
                raise ValueError("broken sector chain")
            seen.add(sid)
            out.append(read(sid))
            sid = table[sid]
        return b"".join(out)

    def stream(self, entry: Dict) -> bytes:
        if entry["size"] < self.cutoff:
            data = self._chain_bytes(entry["start"], self.minifat, self._mini_sector)
        else:
            data = self._chain_bytes(entry["start"], self.fat, self._sector)
        if len(data) < entry["size"]:
            raise ValueError("stream shorter than recorded")
        return data[:entry["size"]]

    def find(self, name: str) -> Optional[Dict]:
        low = name.lower()
        return next((e for e in self.entries if e["type"] == 2 and e["name"].lower() == low), None)


def _biff_problem(stream: bytes) -> Optional[Problem]:
    """Excel BIFF5/8 workbook stream: macro sheets (Excel 4.0 macros), VBA modules, encryption."""
    pos, n = 0, len(stream)
    while pos + 4 <= n:
        rtype, rlen = struct.unpack_from("<HH", stream, pos)
        body = stream[pos + 4:pos + 4 + rlen]
        if len(body) < rlen:
            return Problem("Excel workbook stream not readable (record past the end)")
        if rtype == 0x002F:
            return Problem("encrypted Excel workbook (content not checkable)")
        if rtype == 0x0085 and rlen >= 6 and body[5] in (1, 6):
            return Problem("Excel workbook with " + ("an Excel 4.0 macro sheet" if body[5] == 1 else "a VBA module sheet"))
        pos += 4 + rlen
    return None


_PPT_ACTIVE = {0x1011: "embedded OLE object storage (ExOleObjStg)", 0x0FCC: "embedded OLE object (ExOleEmbed)",
               0x0FCE: "linked OLE object (ExOleLink)", 0x0FEE: "ActiveX control (ExControl)",
               0x03FF: "VBA project (VBAInfo)", 0x0400: "VBA project (VBAInfoAtom)",
               0x2F14: "encryption (CryptSession10Container)"}


def _ppt_problem(stream: bytes) -> Optional[Problem]:
    """PowerPoint 97-2003 record tree: embedded objects, VBA, ActiveX, encryption (MS-PPT record headers)."""
    stack = [(0, len(stream))]
    count = 0
    while stack:
        pos, end = stack.pop()
        while pos + 8 <= end:
            ver_inst, rtype, rlen = struct.unpack_from("<HHI", stream, pos)
            count += 1
            if count > 2_000_000 or pos + 8 + rlen > end:
                return Problem("PowerPoint document stream not readable (record past its container)")
            if rtype in _PPT_ACTIVE:
                return Problem(f"PowerPoint file with {_PPT_ACTIVE[rtype]}")
            if ver_inst & 0x000F == 0x000F:  # container: walk its children
                stack.append((pos + 8, pos + 8 + rlen))
            pos += 8 + rlen
    return None


def ole_problem(data: bytes, suffix: str) -> Optional[Problem]:
    """A legacy Office file of this extension without macros or embedded objects -> None (acceptable as class
    legacy_office by the caller); anything else -> a Problem of class software."""
    try:
        cfb = _Cfb(data)
    except (ValueError, struct.error, IndexError) as exc:
        return Problem(f"OLE compound file not readable ({exc})")
    root = cfb.entries[0]["clsid"]
    if root.startswith(_MSI_CLSID_PREFIXES) and root.endswith(_MSI_CLSID_TAIL):
        return Problem("Windows Installer package (msi/msp/mst), not a document")
    for e in cfb.entries[1:]:
        low = e["name"].lower()
        if low in OLE_ACTIVE_NAMES or low.startswith(OLE_ACTIVE_PREFIXES):
            return Problem(f"legacy Office file with macros or embedded objects ({e['name'][:40]})")
    mains = OLE_MAIN_STREAMS.get(suffix, ())
    main = next((cfb.find(m) for m in mains if cfb.find(m)), None)
    if main is None:
        return Problem(f"OLE file without the {' or '.join(mains)} stream of a *{suffix} (not a legacy Office document)")
    try:
        body = cfb.stream(main)
    except (ValueError, struct.error, IndexError) as exc:
        return Problem(f"main stream of the legacy Office file not readable ({exc})")
    if suffix in (".xls", ".xlt"):
        return _biff_problem(body)
    if suffix in (".ppt", ".pot", ".pps"):
        return _ppt_problem(body)
    if suffix in (".doc", ".dot"):
        if len(body) < 12 or struct.unpack_from("<H", body, 0)[0] != 0xA5EC:
            return Problem("Word document stream not readable (FIB)")
        if struct.unpack_from("<H", body, 10)[0] & 0x0100:
            return Problem("encrypted Word document (content not checkable)")
    return None


def os_metadata_problem(data: bytes, name: str) -> Optional[Problem]:
    """Review 4, P3-3: .DS_Store (Bud1 store) or Thumbs.db (OLE thumbnail cache) of a file browser -> None (the
    caller makes it a finding of the acceptable class os_metadata); anything else under that name is software."""
    if name == ".ds_store":
        if data[:8] != b"\x00\x00\x00\x01Bud1":
            return Problem("content does not match a .DS_Store file (Bud1)")
        why = _bud1_problem(data)
        if why:
            return Problem(f".DS_Store structure does not fit ({why})")
        sig = strong_signature(data)
        return Problem(f"{sig} inside a .DS_Store file") if sig else None
    try:
        cfb = _Cfb(data)
    except (ValueError, struct.error, IndexError) as exc:
        return Problem(f"thumbnail cache is no readable OLE compound file ({exc})")
    root = cfb.entries[0]["clsid"]
    if root.startswith(_MSI_CLSID_PREFIXES) and root.endswith(_MSI_CLSID_TAIL):
        return Problem("Windows Installer package (msi/msp/mst) under a thumbnail cache name")
    for e in cfb.entries[1:]:
        low = e["name"].lower()
        if low in OLE_ACTIVE_NAMES or low.startswith(OLE_ACTIVE_PREFIXES):
            return Problem(f"thumbnail cache with macros or embedded objects ({e['name'][:40]})")
    # review 5: the structure of a thumbnail cache - a Catalog stream and thumbnail streams with digit names, each
    # with a JPEG start; any other storage or stream (a Word document, a stream '256_256') is software
    if cfb.find("Catalog") is None:
        return Problem("OLE file under a thumbnail cache name without a Catalog stream")
    for e in cfb.entries[1:]:
        if e["type"] != 2 or not (e["name"] == "Catalog" or e["name"].isdigit()):
            return Problem(f"OLE file under a thumbnail cache name with a foreign entry ({e['name'][:40]})")
        if e["name"] != "Catalog":
            try:
                head = cfb.stream(e)[:64]
            except (ValueError, struct.error, IndexError) as exc:
                return Problem(f"thumbnail stream not readable ({exc})")
            if b"\xff\xd8\xff" not in head:
                return Problem(f"thumbnail stream {e['name'][:20]} without a JPEG start")
    return None


def _bud1_problem(data: bytes) -> str:
    """'' when the Bud1 header, the root block and its block addresses fit the file: no block over 1 MiB, nothing
    after the last block but padding (review 5). The content of the records is not checked."""
    size = len(data)
    if size < 36:
        return "shorter than its header"
    off, length, off2 = struct.unpack_from(">III", data, 8)
    if off != off2 or off < 32 or length < 8 or off + 4 + length > size:
        return "header offsets do not agree with the file"
    root = off + 4
    count = struct.unpack_from(">I", data, root)[0]
    if not 1 <= count <= 4096 or 8 + 4 * count > length:
        return "implausible block count"
    end = root + length
    for i in range(count):
        addr = struct.unpack_from(">I", data, root + 8 + 4 * i)[0]
        if addr == 0:
            continue
        b_off, b_len = addr & ~0x1F, 1 << (addr & 0x1F)
        if b_len > 1024 * 1024:
            return f"block of {b_len} bytes (unknown large block)"
        if b_off + 4 + b_len > size:
            return "block past the end of the file"
        end = max(end, b_off + 4 + b_len)
    if size - end > 4096:
        return f"{size - end} bytes after the last block"
    return ""


# --- fonts -----------------------------------------------------------------------------------------------------
def _sfnt_end(data: bytes, offset: int) -> int:
    """End of the last table of the sfnt at offset (raises ValueError when the directory does not fit the file)."""
    if offset + 12 > len(data):
        raise ValueError("table directory past the end")
    num = struct.unpack_from(">H", data, offset + 4)[0]
    if not 1 <= num <= 200 or offset + 12 + 16 * num > len(data):
        raise ValueError(f"implausible table count {num}")
    end = offset + 12 + 16 * num
    for i in range(num):
        t_off, t_len = struct.unpack_from(">II", data, offset + 12 + 16 * i + 8)
        if t_off + t_len > len(data):
            raise ValueError("table past the end of the file")
        end = max(end, t_off + t_len)
    return end


def font_problem(data: bytes, suffix: str) -> Optional[Problem]:
    """None for a font whose structure fits the file exactly (padding up to 3 bytes); else a Problem."""
    size = len(data)
    try:
        if suffix in (".ttf", ".otf"):
            if not data.startswith((b"\x00\x01\x00\x00", b"true", b"OTTO")):
                return Problem(f"content does not match *{suffix}")
            end = _sfnt_end(data, 0)
        elif suffix == ".ttc":
            if not data.startswith(b"ttcf") or size < 12:
                return Problem("content does not match *.ttc")
            n = struct.unpack_from(">I", data, 8)[0]
            if not 1 <= n <= 1000 or 12 + 4 * n > size:
                return Problem("implausible font count in *.ttc")
            end = 12 + 4 * n
            for i in range(n):
                end = max(end, _sfnt_end(data, struct.unpack_from(">I", data, 12 + 4 * i)[0]))
            if struct.unpack_from(">H", data, 4)[0] >= 2:
                # review 4, F3: TTC 2.0 carries a digital signature table (DSIG) after the fonts (20 of 27 Windows
                # TTC); it belongs to the file
                if 12 + 4 * n + 12 > size:
                    return Problem("*.ttc 2.0 header past the end")
                tag, d_len, d_off = struct.unpack_from(">4sII", data, 12 + 4 * n)
                end = max(end, 12 + 4 * n + 12)
                if tag == b"DSIG" and d_len:
                    if d_off + d_len > size:
                        return Problem("*.ttc DSIG table past the end of the file")
                    end = max(end, d_off + d_len)
        elif suffix in (".woff", ".woff2"):
            sig = b"wOFF" if suffix == ".woff" else b"wOF2"
            if not data.startswith(sig) or size < 48:
                return Problem(f"content does not match *{suffix}")
            if struct.unpack_from(">I", data, 8)[0] != size:
                return Problem(f"*{suffix} length field does not match the file size (data appended or cut)")
            end = size
            if suffix == ".woff":
                num = struct.unpack_from(">H", data, 12)[0]
                if 44 + 20 * num > size:
                    return Problem("*.woff table directory past the end")
                for i in range(num):
                    t_off, t_comp = struct.unpack_from(">II", data, 44 + 20 * i + 4)
                    if t_off + t_comp > size:
                        return Problem("*.woff table past the end of the file")
        elif suffix == ".eot":
            if size < 82 or struct.unpack_from("<I", data, 0)[0] != size or data[34:36] != b"LP":
                return Problem("content does not match *.eot (EOTSize/magic)")
            if struct.unpack_from("<I", data, 4)[0] > size:
                return Problem("*.eot font data larger than the file")
            end = size
        else:
            return Problem(f"unknown font type *{suffix}")
    except (ValueError, struct.error) as exc:
        return Problem(f"*{suffix} structure does not fit the file ({exc})")
    if size - end > 3:
        return Problem(f"data appended after the font tables of the *{suffix} ({size - end} bytes)")
    sig = strong_signature(data)
    if sig and suffix not in (".woff2",):
        return Problem(f"{sig} inside a *{suffix}")
    return None


# --- images ----------------------------------------------------------------------------------------------------
def _jpeg_end(data: bytes) -> int:
    """Offset after the EOI marker of the first JPEG image (ValueError when the structure breaks)."""
    pos, n = 2, len(data)
    while pos < n:
        if data[pos] != 0xFF:
            raise ValueError("marker expected")
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = data[pos]
        pos += 1
        if marker == 0xD9:
            return pos
        if marker in (0x01,) or 0xD0 <= marker <= 0xD7:
            continue
        if pos + 2 > n:
            break
        seg = struct.unpack_from(">H", data, pos)[0]
        pos += seg
        if marker == 0xDA:  # entropy-coded data up to the next marker that is not stuffing or a restart
            while pos + 1 < n:
                if data[pos] == 0xFF and data[pos + 1] != 0x00 and not 0xD0 <= data[pos + 1] <= 0xD7:
                    break
                pos += 1
    raise ValueError("no end marker")


def image_problem(data: bytes, suffix: str) -> Optional[Problem]:
    """Data after the end of the image (PNG/GIF/WebP/BMP strictly, JPEG/TIFF/ICO when it carries an executable or
    archive signature)."""
    size = len(data)
    trailing = b""
    if suffix == ".png":
        i = data.rfind(b"IEND")
        if i < 0:
            return Problem("PNG without IEND chunk")
        trailing = data[i + 8:]
        if trailing.strip(b"\x00\r\n\t "):
            return Problem(f"data appended after the PNG end ({len(trailing)} bytes"
                           + (f", {strong_signature(trailing)}" if strong_signature(trailing) else "") + ")")
        return None
    if suffix == ".gif":
        if not data.rstrip(b"\x00").endswith(b"\x3b"):
            return Problem("data appended after the GIF end (no trailer byte at the end)")
        body = data[13:]
        sig = strong_signature(body)
        return Problem(f"{sig} inside a GIF") if sig else None
    if suffix == ".webp":
        riff = struct.unpack_from("<I", data, 4)[0] + 8 if size >= 8 else 0
        if size - riff > 1:
            return Problem(f"data appended after the WebP end ({size - riff} bytes)")
        return None
    if suffix == ".bmp":
        field = struct.unpack_from("<I", data, 2)[0] if size >= 6 else 0
        if field and size - field > 16:
            trailing = data[field:]
            return Problem(f"data appended after the BMP end ({size - field} bytes)")
        sig = strong_signature(data[54:])
        return Problem(f"{sig} inside a BMP") if sig else None
    if suffix in (".jpg", ".jpeg"):
        try:
            end = _jpeg_end(data)
        except (ValueError, struct.error):
            return Problem("JPEG structure not readable up to its end marker", not_checked=True)
        trailing = data[end:]
        sig = strong_signature(trailing)
        return Problem(f"{sig} appended after the JPEG end ({len(trailing)} bytes)") if sig else None
    # TIFF, ICO: no simple end; the whole file must not carry an executable or archive signature
    sig = strong_signature(data[8:])
    return Problem(f"{sig} inside a *{suffix}") if sig else None


# --- PDF -------------------------------------------------------------------------------------------------------
# Review 4: a name ends at PDF white space, NUL included (U3). Object streams are found in one linear pass over the
# objects (R2); their length is the direct /Length and 'endstream' must follow it (U2); their filter chain is applied
# in order (U4); a stream that does not unpack completely within the budget is 'not fully inspected' (U1), as is a
# named object stream that is not located. /OpenAction is a trigger: a destination array, a reference or an inline
# GoTo is no active content (F1, a quarter of real PDFs open "page 1, fit"); an inline action of another type is.
# The actions themselves (JavaScript, Launch, ...) are findings wherever they stand.
PDF_ACTIVE_NAMES = frozenset({b"JavaScript", b"JS", b"AA", b"Launch", b"EmbeddedFile", b"EF", b"EmbeddedFiles",
                              b"RichMedia", b"GoToE", b"XFA", b"SubmitForm", b"ImportData"})
_PDF_NAME_RE = re.compile(rb"/([^\s\x00/<>\[\]()%{}]+)")
_PDF_HEX_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
_PDF_WS_RE = re.compile(rb"[ \t\r\n\x00\x0c]*")
_PDF_OBJ_RE = re.compile(rb"(?<![0-9])[0-9]{1,10}[ \t\r\n\x00\x0c]+[0-9]{1,5}[ \t\r\n\x00\x0c]+obj(?![A-Za-z0-9])")
_PDF_STREAM_RE = re.compile(rb">>[ \t\r\n\x00\x0c]{0,64}stream(?:\r\n|\n|\r)")
_PDF_ENDSTREAM_RE = re.compile(rb"[ \t\r\n\x00\x0c]{0,64}endstream")
_PDF_LENGTH_RE = re.compile(rb"([0-9]{1,12})(?![0-9])(?![ \t\r\n\x00\x0c]{1,16}[0-9]{1,5}[ \t\r\n\x00\x0c]{1,16}R)")
_PDF_S_RE = re.compile(rb"/S[ \t\r\n\x00\x0c]{0,64}/([^\s\x00/<>\[\]()%{}]+)")
PDF_STREAM_BUDGET = 64 * 1024 * 1024    # unpacked bytes per object stream
PDF_TOTAL_BUDGET = 256 * 1024 * 1024    # unpacked bytes of all object streams of one file
PDF_MAX_OBJSTM = 10000
PDF_MAX_FILTERS = 4


def _pdf_unhex(raw: bytes) -> bytes:
    return _PDF_HEX_RE.sub(lambda h: bytes([int(h.group(1), 16)]), raw) if b"#" in raw else raw


def _pdf_names(data: bytes, start: int = 0, end: Optional[int] = None):
    """(name with #xx resolved, start, end) of every name in data[start:end]."""
    for m in _PDF_NAME_RE.finditer(data, start, len(data) if end is None else end):
        yield _pdf_unhex(m.group(1)), m.start(), m.end()


_PDF_REF_RE = re.compile(rb"([0-9]{1,10})[ \t\r\n\x00\x0c]+([0-9]{1,5})[ \t\r\n\x00\x0c]+R")
_PDF_MAX_REFS = 64


def _pdf_uri_local(buf: bytes, pos: int) -> bool:
    """A /URI string at pos that opens a UNC path or a local file (review 5: NTLM leak / local program)."""
    j = _PDF_WS_RE.match(buf, pos).end()
    if buf.startswith(b"(", j):
        raw = buf[j + 1:j + 80].replace(b"\\\\", b"\\").replace(b"\\134", b"\\")
    elif buf.startswith(b"<", j) and not buf.startswith(b"<<", j):
        close = buf.find(b">", j, j + 200)
        hexed = buf[j + 1:close] if close > 0 else b""
        if not _PDF_HEXSTR_RE.fullmatch(hexed):
            return False  # no PDF hex string (binary data after '/F<'): a reader takes no target from it
        digits = re.sub(rb"[ \t\r\n\x00\x0c]", b"", hexed)
        raw = bytes.fromhex((digits + b"0" * (len(digits) % 2)).decode("ascii"))
    else:
        return False
    return raw.startswith(b"\\\\") or raw[:5].lower() == b"file:"


def _pdf_action_at(buf: bytes, j: int) -> bytes:
    """The /S type of an action dictionary starting at j (b'' when none is readable)."""
    close = buf.find(b">>", j + 2, j + 4096)
    s = _PDF_S_RE.search(buf, j + 2, close if close > 0 else min(len(buf), j + 4096))
    return _pdf_unhex(s.group(1)) if s else b""


_PDF_TARGET_NAMES = (b"URI", b"F", b"UF")  # a link target or a file specification
_PDF_HEXSTR_RE = re.compile(rb"[0-9A-Fa-f \t\r\n\x00\x0c]*")


def _pdf_obj_end(buf: bytes, ref) -> int:
    """The end of 'n g obj' for the reference ref in buf, -1 when it is not a plain object of buf."""
    obj = re.search(rb"(?<![0-9])" + ref.group(1) + rb"[ \t\r\n\x00\x0c]+" + ref.group(2)
                    + rb"[ \t\r\n\x00\x0c]+obj", buf)
    return obj.end() if obj else -1


def _pdf_openaction_unresolved(buf: bytes) -> bool:
    """Review 5, C2: an /OpenAction by reference whose object is no plain object of buf (it lies in an object
    stream) or past the reference limit - its action type is unknown, so the file is not fully inspected."""
    refs = 0
    for name, _, end in _pdf_names(buf):
        if name == b"OpenAction":
            ref = _PDF_REF_RE.match(buf, _PDF_WS_RE.match(buf, end).end())
            if ref:
                refs += 1
                if refs > _PDF_MAX_REFS or _pdf_obj_end(buf, ref) < 0:
                    return True
    return False


def _pdf_active(buf: bytes) -> str:
    """The first active name in buf ('' if none); /OpenAction only as an action other than GoTo - inline or by
    reference to an object of this buffer (review 5); a link target or file specification (/URI, /F, /UF) to a
    UNC path or a file: URL."""
    refs = 0
    for name, _, end in _pdf_names(buf):
        if name in PDF_ACTIVE_NAMES:
            return "/" + name.decode("latin-1")
        if name in _PDF_TARGET_NAMES and _pdf_uri_local(buf, end):
            return "/" + name.decode("latin-1") + " (UNC path or local file)"
        if name == b"OpenAction":
            j = _PDF_WS_RE.match(buf, end).end()
            ref = _PDF_REF_RE.match(buf, j)
            if ref and refs < _PDF_MAX_REFS:
                refs += 1
                k = _pdf_obj_end(buf, ref)
                if k >= 0:
                    k = _PDF_WS_RE.match(buf, k).end()
                    if buf.startswith(b"<<", k):
                        action = _pdf_action_at(buf, k)
                        if action != b"GoTo":
                            return "/OpenAction (" + ("/" + action.decode("latin-1") if action else "an action") + ", by reference)"
                continue
            if buf.startswith(b"<<", j):
                close = buf.find(b">>", j + 2, j + 4096)
                s = _PDF_S_RE.search(buf, j + 2, close if close > 0 else min(len(buf), j + 4096))
                action = _pdf_unhex(s.group(1)) if s else b""
                if action != b"GoTo":
                    return "/OpenAction (" + ("/" + action.decode("latin-1") if action else "an action") + ")"
    return ""


def _pdf_filters(data: bytes, dict_start: int, dict_end: int) -> Tuple[Optional[List[bytes]], str]:
    """The filter chain of a stream dictionary in order, or (None, reason) when it cannot be read."""
    names = list(_pdf_names(data, dict_start, dict_end))
    if any(n in (b"DecodeParms", b"DP", b"Predictor") for n, _, _ in names):
        return None, "decode parameters"
    for i, (name, _, end) in enumerate(names):
        if name != b"Filter":
            continue
        j = _PDF_WS_RE.match(data, end).end()
        if data.startswith(b"[", j):
            close = data.find(b"]", j, dict_end)
            if close < 0:
                return None, "filter array not closed"
            return [n for n, _, _ in _pdf_names(data, j, close)], ""
        if data.startswith(b"/", j):
            return [names[i + 1][0]] if i + 1 < len(names) else [], ""
        return None, "indirect filter"
    return [], ""


def _pdf_unpack(raw: bytes, filters: List[bytes], budget: int) -> Tuple[Optional[bytes], str]:
    if len(filters) > PDF_MAX_FILTERS:
        return None, f"more than {PDF_MAX_FILTERS} filters"
    for f in filters:
        if f not in (b"FlateDecode", b"Fl"):
            return None, f"filter /{f.decode('latin-1')[:40]} the check does not unpack"
        d = zlib.decompressobj()
        try:
            out = d.decompress(raw, budget + 1)
        except zlib.error:
            return None, "not unpackable (FlateDecode)"
        if len(out) > budget or d.unconsumed_tail:
            return None, f"larger than the unpack budget ({budget // (1024 * 1024)} MiB)"
        if not d.eof:
            return None, "compressed data cut (no end of the stream)"
        raw = out
    return raw, ""


# Review 5 (commit C): the second line under the class 'pdf' - every Flate stream of the file is inflated (within
# the budgets) and its names are searched, whatever its dictionary says. A fake object head or '>>stream' in a
# comment or string (V1/V3) or an object stream without /Type (V2) no longer hides an action.
_PDF_ANY_STREAM_RE = re.compile(rb"stream(?:\r\n|\n|\r)")
PDF_MAX_STREAMS = 100000
_INFLATE_CHUNK = 65536


def _zlib_head(buf, pos: int) -> bool:
    return pos + 2 <= len(buf) and buf[pos] & 0x0F == 8 and ((buf[pos] << 8) | buf[pos + 1]) % 31 == 0


def _pdf_inflate(view, start: int, budget: int) -> Tuple[bytes, str]:
    """Inflate the zlib stream at start, fed in chunks (no copy of the rest of the file). Returns what was
    unpacked (at most budget bytes; also the part of a broken or cut stream, which is searched as well) and the
    reason the stream did not unpack completely ('' when it did)."""
    budget = max(0, budget)
    d = zlib.decompressobj()
    out: List[bytes] = []
    produced = 0
    pos = start
    why = ""
    while not d.eof and pos < len(view):
        try:
            chunk = d.decompress(view[pos:pos + _INFLATE_CHUNK], budget + 1 - produced)
        except zlib.error:
            why = "a compressed stream that does not unpack"
            break
        pos += _INFLATE_CHUNK
        produced += len(chunk)
        out.append(chunk)
        if produced > budget or d.unconsumed_tail:
            why = f"a stream larger than the unpack budget ({budget // (1024 * 1024)} MiB)"
            break
    if not why and not d.eof:
        why = "a compressed stream cut (no end of the stream)"
    return b"".join(out)[:budget], why


# An object stream starts with pairs of integers (object number, offset) - a reader needs them to find its objects,
# so a real object stream cannot drop them. Image, font, XRef, metadata and most content streams do not start so;
# searching their binary data for names gave false findings (review 5, real files: 95 of 108 hits).
_OBJSTM_HEAD_RE = re.compile(rb"[ \t\r\n\x00\x0c]*[0-9]+[ \t\r\n\x00\x0c]+[0-9]+[ \t\r\n\x00\x0c]")


def _objstm_like(buf: bytes) -> bool:
    """Could buf be (the start of) an object stream or another Flate layer? Data too short to tell counts as yes."""
    return len(buf) < 16 or _zlib_head(buf, 0) or bool(_OBJSTM_HEAD_RE.match(buf))


def _pdf_scan_streams(data: bytes) -> Tuple[str, str]:
    """(active name, reason the scan is incomplete) over every Flate stream that can be an object stream (whatever
    its dictionary says); nested Flate up to PDF_MAX_FILTERS levels. A stream that does not unpack completely is
    searched as far as it unpacked, and the scan goes on with the next stream (an incomplete stream does not hide a
    later one)."""
    view = memoryview(data)
    total = 0
    note = ""
    for n, m in enumerate(_PDF_ANY_STREAM_RE.finditer(data)):
        if n >= PDF_MAX_STREAMS:
            return "", note or f"more than {PDF_MAX_STREAMS} streams"
        p = m.end()
        if not _zlib_head(data, p):
            continue  # no zlib header: another filter (images, fonts) - not inflated
        try:
            head = zlib.decompressobj().decompress(view[p:p + 4096], 64)
        except zlib.error:
            head = b""
        if not _objstm_like(head):
            continue  # image, font, XRef, metadata or content data: no objects, so no actions
        raw, why = _pdf_inflate(view, p, min(PDF_STREAM_BUDGET, PDF_TOTAL_BUDGET - total))
        depth = 1
        while True:
            total += len(raw)
            if not why and _zlib_head(raw, 0):
                if depth >= PDF_MAX_FILTERS:
                    why = f"more than {PDF_MAX_FILTERS} nested Flate layers"
                    break
                depth += 1
                raw, why = _pdf_inflate(memoryview(raw), 0, min(PDF_STREAM_BUDGET, PDF_TOTAL_BUDGET - total))
                continue
            if _objstm_like(raw[:64]):
                active = _pdf_active(raw)
                if active:
                    return active, ""
            else:
                why = ""  # an inner layer that is no object stream (image data in two Flate layers)
            break
        note = note or why
    return "", note


def pdf_problem(data: bytes) -> Optional[Problem]:
    """software for an active PDF; not_checked (under the class 'pdf': 'not fully inspected') when a stream could
    not be inspected; None for a PDF where nothing was found."""
    tail = data[-2048:]
    eof = tail.rfind(b"%%EOF")
    if eof < 0:
        return Problem("PDF without %%EOF at the end (data appended or cut)")
    if tail[eof + 5:].strip(b"\x00\r\n\t "):
        return Problem(f"data appended after the last %%EOF of the PDF ({len(tail) - eof - 5} bytes)")
    active = _pdf_active(data)
    if active:
        return Problem(f"PDF with active content or an attachment ({active})")
    active, scan_note = _pdf_scan_streams(data)
    if active:
        return Problem(f"PDF with active content or an attachment in a compressed stream ({active})")
    problem = _pdf_object_streams(data)
    if problem is None and scan_note:
        return Problem(f"PDF stream scan not complete ({scan_note})", not_checked=True)
    if problem is None and _pdf_openaction_unresolved(data):
        return Problem("an /OpenAction refers to an object that is not resolved (inside an object stream or past "
                       "the reference limit)", not_checked=True)
    return problem


def _pdf_object_streams(data: bytes) -> Optional[Problem]:
    named = sum(1 for n, _, _ in _pdf_names(data) if n == b"ObjStm")
    if not named:
        return None
    starts = [m.end() for m in _PDF_OBJ_RE.finditer(data)] + [len(data)]
    located = 0
    unpacked_total = 0
    for k in range(len(starts) - 1):
        s = _PDF_STREAM_RE.search(data, starts[k], starts[k + 1])
        if s is None:
            continue
        dict_end = s.start() + 2
        names = [n for n, _, _ in _pdf_names(data, starts[k], dict_end)]
        if b"ObjStm" not in names:
            continue
        located += names.count(b"ObjStm")
        if located > PDF_MAX_OBJSTM:
            return Problem(f"PDF with more than {PDF_MAX_OBJSTM} object streams", not_checked=True)
        filters, why = _pdf_filters(data, starts[k], dict_end)
        body_start = body_end = s.end()
        if not why and filters and any(f not in (b"FlateDecode", b"Fl") for f in filters):
            why = "filter " + " ".join("/" + f.decode("latin-1")[:40] for f in filters) + " the check does not unpack"
        if not why:
            idx = data.find(b"/Length", starts[k], dict_end)
            length = _PDF_LENGTH_RE.match(data, _PDF_WS_RE.match(data, idx + 7).end()) if idx >= 0 else None
            if length is None:
                why = "no direct /Length"
            else:
                body_end = body_start + int(length.group(1))
                if body_end > len(data) or not _PDF_ENDSTREAM_RE.match(data, body_end):
                    why = "/Length does not end at endstream"
        if not why:
            raw, why = _pdf_unpack(data[body_start:body_end], filters or [],
                                   min(PDF_STREAM_BUDGET, PDF_TOTAL_BUDGET - unpacked_total))
        if why:
            return Problem(f"PDF object stream not fully inspected ({why})", not_checked=True)
        unpacked_total += len(raw)
        active = _pdf_active(raw)
        if active:
            return Problem(f"PDF with active content or an attachment in an object stream ({active})")
    if located < named:
        return Problem("PDF object stream not located (named, but no stream with that dictionary)", not_checked=True)
    return None


# --- markup ----------------------------------------------------------------------------------------------------
_ACTIVE_TAG_RE = re.compile(r"<\s*(?:[\w.-]+:)?(script|iframe|object|embed|frame|frameset|applet|base|portal)\b", re.I)
_TAG_RE = re.compile(r"<[^<>]*>")
_EVENT_ATTR_RE = re.compile(r"[\s/\"']on[a-z]+\s*=", re.I)
_SCHEME_RE = re.compile(r"(?:j\s*a\s*v\s*a|v\s*b)\s*s\s*c\s*r\s*i\s*p\s*t\s*:", re.I)
# review 4, R4/R5: no overlapping quantifiers; <link> is checked inside the tags _TAG_RE found, @import in a bounded
# window behind each occurrence (a 4 KB stylesheet of blanks held the check 8 minutes)
_LINK_TAG_RE = re.compile(r"<[ \t\r\n]*link\b", re.I)
_HREF_EXTERNAL_RE = re.compile(r"\bhref[ \t\r\n]*=[ \t\r\n]*(?:[\"'][ \t\r\n]*)?(?:https?:)?//", re.I)
_WS_RE = re.compile(r"[ \t\r\n\f]*")
_IMPORT_TARGET_RE = re.compile(r"(?:url\([ \t\r\n\f]{0,256})?(?:[\"'][ \t\r\n\f]{0,256})?(?:https?:)?//", re.I)


_IMPORT_AT_RE = re.compile(r"@import", re.I)


def _css_imports_external(text: str) -> bool:
    # review 5, R7/U5: on the original text (text.lower() is longer for 'İ': its indices looped back forever)
    for m in _IMPORT_AT_RE.finditer(text):
        j = _WS_RE.match(text, m.end()).end()
        if _IMPORT_TARGET_RE.match(text[j:j + 1024]):
            return True
    return False


def markup_problem(data: bytes, suffix: str) -> Optional[Problem]:
    text = data.decode("utf-8", "replace")
    if suffix == ".css":
        return Problem("stylesheet importing an external resource") if _css_imports_external(text) else None
    m = _ACTIVE_TAG_RE.search(text)
    if m:
        return Problem(f"markup with an active element (<{m.group(1).lower()}>, *{suffix})")
    external_link = False
    for tag in _TAG_RE.finditer(text):
        t = tag.group(0)
        if _EVENT_ATTR_RE.search(t):
            return Problem(f"markup with an event handler attribute (*{suffix})")
        external_link = external_link or bool(_LINK_TAG_RE.match(t) and _HREF_EXTERNAL_RE.search(t))
    norm = html.unescape(html.unescape(text))
    if _SCHEME_RE.search(norm):
        return Problem(f"markup with a javascript:/vbscript: link (*{suffix})")
    if external_link or _css_imports_external(text):
        return Problem(f"markup loading an external resource (*{suffix})")
    return None


_RTF_OBJECT_RE = re.compile(rb"\\(?:object|objemb|objlink|objautlink|objsub|objpub|objicemb|objhtml|objocx|objdata)"
                            rb"(?![a-z])", re.I)


def rtf_problem(data: bytes) -> Optional[Problem]:
    m = _RTF_OBJECT_RE.search(data)
    return Problem(f"RTF with an embedded object ({m.group(0).decode('ascii')})") if m else None


# an executable as base64 (DOS header of a PE, 32/64-bit ELF ident) or as a data URI with an executable media type
_B64_EXEC_RE = re.compile(rb"TVqQAAMAAAAEAAAA|TVpQAAIAAAAEAA|f0VMRgEBAQ|f0VMRgIBAQ")
_DATA_URI_EXEC_RE = re.compile(rb"data:application/(?:x-msdownload|x-msdos-program|x-dosexec|x-executable|"
                               rb"x-sharedlib|x-mach-binary|java-archive|x-msi|vnd\.microsoft\.portable-executable)",
                               re.I)


# a base64 run: one long line, optionally continued by further pure base64 lines (MIME/PEM-style wrapping)
_B64_RUN_RE = re.compile(rb"[A-Za-z0-9+/]{40,}={0,2}(?:[ \t]*\r?\n[ \t]*[A-Za-z0-9+/]{4,}={0,2})*")
_B64_SCAN_CHARS = 65536  # executable and archive headers sit at the start of the encoded data


_B64_DOC_MAX_CHARS = 48 * 1024 * 1024  # a base64 zip larger than this is not decoded as a document


def _base64_signature(data: bytes, zip_document_ok: Optional[Callable[[bytes], bool]] = None) -> str:
    """The strong executable/archive signature inside a decoded base64 run, '' if none.

    The prefix list above only knows the usual DOS header; a PE with another DOS stub or an archive passes it.
    Each run is decoded at all four alignments (the run may start inside a word) and checked like a binary."""
    for m in _B64_RUN_RE.finditer(data):
        blob = re.sub(rb"\s", b"", m.group(0))[:_B64_SCAN_CHARS]
        for shift in range(4):
            chunk = blob[shift:]
            chunk = chunk[:len(chunk) // 4 * 4]
            try:
                raw = binascii.a2b_base64(chunk)
            except (binascii.Error, ValueError):
                continue
            if raw.startswith(b"PK\x03\x04") and zip_document_ok is not None:
                # review 4, P3-3: an upload example in API documentation (a DOCX as base64) is checked like the
                # document itself; any other zip stays a finding
                whole = re.sub(rb"\s", b"", m.group(0))[shift:]
                if len(whole) > _B64_DOC_MAX_CHARS:
                    return "zip archive (too large to check as a document)"
                try:
                    doc = binascii.a2b_base64(whole[:len(whole) // 4 * 4])
                except (binascii.Error, ValueError):
                    return "zip archive"
                if zip_document_ok(doc):
                    break
                return "zip archive"
            sig = strong_signature(raw)
            if sig:
                return sig
            # an executable at the start of the encoded data, whatever its machine type
            if raw.startswith(b"\x7fELF"):
                return "ELF header"
            if raw.startswith(b"MZ") and b"PE\x00\x00" in raw[:4096]:
                return "PE executable (MZ ... PE)"
    return ""


def text_problem(data: bytes, zip_document_ok: Optional[Callable[[bytes], bool]] = None) -> Optional[Problem]:
    """Any text document: an embedded executable as base64 or data URI (review 3, P3-9)."""
    if _B64_EXEC_RE.search(data):
        return Problem("base64-encoded executable in a text file")
    sig = _base64_signature(data, zip_document_ok)
    if sig:
        return Problem(f"base64-encoded binary in a text file ({sig})")
    if _DATA_URI_EXEC_RE.search(data):
        return Problem("data URI with an executable media type in a text file")
    return None


# review 4, R5: the XSLT namespace and a stylesheet/transform element are looked for separately (no [^>]* scan)
_XML_SCRIPT_RE = re.compile(rb"<[ \t\r\n]*[\w.-]+:script\b", re.I)
_XSLT_ELEMENT_RE = re.compile(rb"<[ \t\r\n]*(?:[\w.-]+:)?(?:stylesheet|transform)\b", re.I)
_XML_BUILD_RE = re.compile(rb"<[ \t\r\n]*project\b", re.I)
_XML_BUILD_INNER_RE = re.compile(rb"<[ \t\r\n]*(?:target|modelVersion|dependencies|dependency)\b", re.I)


def xml_problem(data: bytes) -> Optional[Problem]:
    if _XML_SCRIPT_RE.search(data) or (b"/XSL/Transform" in data and _XSLT_ELEMENT_RE.search(data)):
        return Problem("XML with script or an XSLT stylesheet (code)")
    if _XML_BUILD_RE.search(data) and _XML_BUILD_INNER_RE.search(data):
        return Problem("Ant/Maven build file (XML <project> with targets or dependencies)")
    return None


# --- container references and declarations in YAML/JSON/TOML ---------------------------------------------------
# Review 5: fail-closed instead of more recognition. A YAML/JSON/TOML file that carries a container or job keyword AS A
# KEY (block or flow form, after normalising BOM, UTF-16 and CR line ends) is a finding, unless the reader proves one
# of a few exceptions. Classes:
#   software (never acceptable): Kubernetes-like objects (apiVersion with an API version + kind), Compose (a top-level
#     services mapping with Compose keys or image references), containers/initContainers/dockerfile, docker-image://,
#     image references (tag, digest, registry, variable, template; a bare word next to Compose/job keys), image maps
#     (name/repository/registry/tag/digest), and every construct the reader does not model (merge key, '?' key,
#     anchor/alias/tag, flow mapping, tab indentation) together with a container keyword;
#   data_config (acceptable with a reason): job keywords (steps, script, run, uses, jobs, stages, pipeline, ...; an
#     Ansible play), image-like names next to services that are not a Compose mapping, path-like values outside any
#     context, Backstage descriptors - "YAML/JSON data with container/job keywords, confirmed as data by the operator".
# Proven exceptions (green): specification documents (openapi/swagger/asyncapi/$schema on their top level) below
# their top level; values that cannot be an image reference (upper case in the repository path, blanks, '://', a
# leading '/'); an image file path or a bare word outside any services/job context; the content of block scalars.
CLASS_DATA_CONFIG = "data_config"
IMAGE_FILE_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".bmp", ".ico", ".tif", ".tiff", ".avif",
                       ".heic")
_NOT_A_REF = frozenset({"true", "false", "null", "none", "yes", "no", "~", "string", "str", "example"})
_SPEC_KEYS = frozenset({"openapi", "swagger", "asyncapi", "$schema"})
_JOB_KEYS = frozenset({"steps", "script", "run", "uses", "jobs", "stages", "pipeline", "pipelines", "before_script",
                       "after_script", "runs-on", "vmImage", "commands", "entrypoint"})
_PLAY_KEYS = frozenset({"tasks", "roles", "handlers"})  # with 'hosts': an Ansible play
_CONTAINER_KEYS = frozenset({"containers", "initContainers", "dockerfile"})
_COMPOSE_KEYS = frozenset({"build", "extends", "<<", "ports", "volumes", "environment", "env_file", "depends_on",
                           "healthcheck", "restart", "deploy", "command", "entrypoint", "networks", "expose"})
_REF_SUBKEYS = frozenset({"name", "repository", "registry", "tag", "digest"})
_KEYWORDS = sorted(_JOB_KEYS | _PLAY_KEYS | _CONTAINER_KEYS | _COMPOSE_KEYS | {"image", "services", "apiVersion", "kind",
                                                                              "hosts"}, key=len, reverse=True)
# a keyword as a key: at a line start or behind white space / '{' ',' '[' '?', optionally quoted, then ':' followed by
# white space, the end, or a flow/quote character ("image":"x" in JSON)
_KW_RE = re.compile(r"(?:^|(?<=[\s{,\[?]))[\"']?(" + "|".join(re.escape(k) for k in _KEYWORDS)
                    + r")[\"']?[ \t]*:(?![^\s{\[\"'])")
_KEY_LINE_RE = re.compile(r"""((?:-[ \t]+)*)["']?([A-Za-z_$][\w.$-]{0,100}|<<)["']?[ \t]*([:=])[ \t]*(.*)$""")
_BLOCK_SCALAR_RE = re.compile(r"[|>][-+0-9]{0,3}[ \t]*(?:#.*)?$")
_IMAGE_CHARS_RE = re.compile(r"[A-Za-z0-9._/:@-]+")
_REF_SUBKEY_RE = re.compile(r"(?:^|[\s{,])[\"']?(?:name|repository|registry|tag|digest)[\"']?[ \t]*:")
# a one-level flow mapping whose keys are all JSON Schema keywords ('image: {type: string}' in a split OpenAPI file) is
# a schema definition, proven no image reference
_FLOW_KEYS_RE = re.compile(r"[{,][ \t]*[\"']?([\w$-]{1,40})[\"']?[ \t]*:")
_SCHEMA_KEYS = frozenset({"type", "format", "description", "example", "examples", "items", "$ref", "enum", "default",
                          "title", "pattern", "nullable", "readOnly", "writeOnly", "minLength", "maxLength",
                          "required", "deprecated", "const", "minimum", "maximum"})


def _schema_flow(value: str) -> bool:
    if not value.startswith("{") or value.count("{") != 1 or "}" not in value:
        return False
    keys = _FLOW_KEYS_RE.findall(value)
    return bool(keys) and set(keys) <= _SCHEMA_KEYS
_API_VERSION_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9.-]{0,250}[a-z0-9])?/)?v[0-9]{1,3}(?:(?:alpha|beta)[0-9]{1,3})?")
_NOTEBOOK_RE = re.compile(rb'"nbformat"[ \t]*:')
_CELLS_RE = re.compile(rb'"cells"[ \t]*:')
_JSON_MAX_NODES = 1_000_000
_IMAGE_MAP_SCAN = 1000


class _Key:
    __slots__ = ("col", "indent", "key", "sep", "value", "dash")

    def __init__(self, col: int, indent: int, key: str, sep: str, value: str, dash: bool) -> None:
        self.col, self.indent, self.key, self.sep, self.value, self.dash = col, indent, key, sep, value, dash


class _Doc:
    __slots__ = ("keys", "kw", "unmodelled")

    def __init__(self) -> None:
        self.keys: List[_Key] = []
        self.kw: Dict[str, int] = {}
        self.unmodelled = ""


def _scalar(value: str) -> str:
    v = value.strip()
    if v[:1] in ("'", '"'):
        q = v[0]
        end = v.find(q, 1)
        return v[1:end] if end > 0 else v[1:]
    return v.split(" #", 1)[0].rstrip(", \t")


def _image_class(value: str, ctx: int) -> str:
    """'software', 'data_config' or '' for an image value. ctx 2: Compose service or job keys around; 1: services
    present but no Compose mapping; 0: no context."""
    v = _scalar(value)
    if not v or v.lower() in _NOT_A_REF:
        return ""
    if "${" in v or "{{" in v or "$(" in v or v.startswith("$"):
        return "software"
    if len(v) > 512 or "://" in v or not _IMAGE_CHARS_RE.fullmatch(v):
        return ""  # blanks or other characters: cannot be an image reference
    base = v.split("@", 1)[0]
    digest = "@" in v
    last = base.rsplit("/", 1)[-1]
    tagged = ":" in last
    repo = base[:base.rfind(":")] if tagged else base
    parts = repo.split("/")
    domain = len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost")
    path = parts[1:] if domain else parts
    if any(not p or p != p.lower() for p in path):
        return ""  # an empty component (leading '/') or upper case: no repository path
    if digest or tagged or domain:
        return "software"
    if repo.lower().endswith(IMAGE_FILE_SUFFIXES):
        return CLASS_DATA_CONFIG if ctx else ""
    if len(path) == 1:
        return "software" if ctx == 2 else (CLASS_DATA_CONFIG if ctx == 1 else "")
    return "software" if ctx == 2 else CLASS_DATA_CONFIG


def _yaml_documents(text: str, toml: bool) -> List[_Doc]:
    docs = [_Doc()]
    doc = docs[0]
    skip_indent = -1          # inside a block scalar: lines indented more than this are its content
    capture: Optional[_Key] = None
    for line in text.split("\n"):
        if not toml and (line.startswith("---") and line[3:4] in ("", " ", "\t") or line.rstrip() == "..."):
            doc = _Doc()
            docs.append(doc)
            skip_indent, capture = -1, None
            continue
        stripped = line.lstrip(" \t")
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(stripped)
        if skip_indent >= 0:
            if indent > skip_indent:
                if capture is not None:
                    capture.value = stripped.strip()
                    capture = None
                continue
            skip_indent, capture = -1, None
        if "\t" in line[:indent]:
            doc.unmodelled = doc.unmodelled or "tab indentation"
        for m in _KW_RE.finditer(line):
            doc.kw[m.group(1)] = doc.kw.get(m.group(1), 0) + 1
        if toml and stripped.startswith("["):
            continue
        m = _KEY_LINE_RE.match(line, indent)
        if not m:
            if stripped[:1] in ("?", ":", "{", "[", "}", "]") or ("{" in stripped and ":" in stripped):
                doc.unmodelled = doc.unmodelled or "complex key or flow collection"
            continue
        value = m.group(4).strip()
        if value.startswith("#"):
            value = ""  # 'services:  # app stack': a comment, no value
        k = _Key(indent + len(m.group(1)), indent, m.group(2), m.group(3), value, bool(m.group(1)))
        doc.keys.append(k)
        v = k.value
        if k.key == "<<":
            doc.unmodelled = doc.unmodelled or "merge key"
        elif v[:1] in ("&", "*", "!"):
            doc.unmodelled = doc.unmodelled or "anchor, alias or tag"
        elif (v.startswith("{") and not _schema_flow(v)) or (v.startswith("[") and "{" in v):
            doc.unmodelled = doc.unmodelled or "flow mapping"
        elif not toml and _BLOCK_SCALAR_RE.match(v):
            skip_indent = indent
            k.value = ""
            capture = k if k.key == "image" else None
    return docs


def _yaml_doc_problem(doc: _Doc, toml: bool) -> Tuple[str, str]:
    """(class, reason) of one YAML document ('' if none); software wins over data_config."""
    keys = [k for k in doc.keys if (k.sep == "=") == toml]
    kw = doc.kw
    if not keys and not kw:
        return "", ""
    top_col = min((k.col for k in keys), default=0)
    top = {k.key for k in keys if k.col == top_col}
    spec = bool(top & _SPEC_KEYS)
    found = ""
    container_kw = {"services", "build", "apiVersion", "kind"} | _CONTAINER_KEYS
    if not toml and "apiVersion" in kw and "kind" in kw:
        api_by_col: Dict[int, _Key] = {}
        kind_by_col: Dict[int, _Key] = {}
        for k in keys:
            if k.key == "apiVersion":
                api_by_col.setdefault(k.col, k)
            elif k.key == "kind":
                kind_by_col.setdefault(k.col, k)
        cols = set(api_by_col) & set(kind_by_col)
        if spec:
            cols &= {top_col}
        elif not cols:
            return "software", "Kubernetes or similar declaration (apiVersion + kind, not a plain mapping)"
        for col in sorted(cols):
            api, kind = _scalar(api_by_col[col].value), _scalar(kind_by_col[col].value)
            if not api or not kind or api[:1] in "{$&*!" or kind[:1] in "{$&*!":
                return "software", "Kubernetes or similar declaration (apiVersion + kind)"
            if api.startswith("backstage.io/"):
                found = found or "data_config:catalog descriptor (apiVersion + kind of backstage.io)"
            elif _API_VERSION_RE.fullmatch(api):
                return "software", f"Kubernetes or similar declaration (apiVersion {api[:40]} + kind {kind[:40]})"
    services_ctx = 0
    in_services: set = set()
    if not toml:
        for i, k in enumerate(keys):
            if k.key != "services" or k.col != top_col:
                continue
            services_ctx = max(services_ctx, 1)
            if k.value and not k.value.startswith(("{", "&", "*", "!")):
                continue  # a plain value ('services: Dienste'): no collection
            # a flow, anchored, aliased or tagged services value: the 'not modelled' rule below makes it software
            j = i + 1
            if j < len(keys) and keys[j].col > k.col and not keys[j].dash:
                services_ctx = 2
                while j < len(keys) and keys[j].col > k.col:
                    in_services.add(j)
                    if keys[j].key in _COMPOSE_KEYS:
                        return "software", f"Compose declaration (services with {keys[j].key})"
                    j += 1
    if spec:
        return ("data_config", found[12:]) if found else ("", "")
    if not toml and kw.keys() & _CONTAINER_KEYS:
        return "software", "container declaration (" + ", ".join(sorted(kw.keys() & _CONTAINER_KEYS)) + ")"
    job = bool(kw.keys() & _JOB_KEYS) or ("hosts" in kw and bool(kw.keys() & _PLAY_KEYS))
    block_images = 0
    for i, k in enumerate(keys):
        if k.key != "image":
            continue
        block_images += 1
        ctx = 2 if (i in in_services or job) else services_ctx
        if not k.value:
            n = 0
            for c in keys[i + 1:i + 1 + _IMAGE_MAP_SCAN]:
                if c.col <= k.col:
                    break
                n += 1
                if c.key in _REF_SUBKEYS and _image_class(c.value, 2):
                    return "software", f"container image reference (image map with {c.key}: {_scalar(c.value)[:60]})"
            if n >= _IMAGE_MAP_SCAN:
                return "software", "container image map too large to check"
            continue
        if k.value[:1] in ("&", "*", "!"):
            # the reader does not resolve it: in a Compose/job context it may name any image; elsewhere the 'not
            # modelled' rules below decide (software next to services/build/apiVersion/kind, else data_config)
            if ctx:
                return "software", f"container image reference (image: {k.value[:60]}, anchor, alias or tag)"
            continue
        if _schema_flow(k.value):
            continue
        if k.value[:1] in ("{", "["):
            if ctx == 2 or _REF_SUBKEY_RE.search(k.value):
                return "software", f"container image reference (image: {k.value[:60]})"
            found = found or f"data_config:image as a flow collection ({k.value[:60]})"
            continue
        cls = _image_class(k.value, ctx)
        if cls == "software":
            return "software", f"container image reference (image: {_scalar(k.value)[:60]})"
        if cls and not found:
            found = f"data_config:image value next to services or a path ({_scalar(k.value)[:60]})"
    if not toml and kw.get("image", 0) > block_images:
        # an image key in a flow collection the reader does not model
        if services_ctx or job:
            return "software", "container image reference in a flow collection"
        found = found or "data_config:image key in a flow collection"
    if doc.unmodelled and kw.keys() & container_kw:
        return "software", f"YAML the check does not model ({doc.unmodelled}) with container keywords"
    if doc.unmodelled and "image" in kw:
        found = found or f"data_config:image key in YAML the check does not model ({doc.unmodelled})"
    if job:
        names = sorted(kw.keys() & (_JOB_KEYS | _PLAY_KEYS | {"hosts"}))
        found = found or "data_config:job keywords (" + ", ".join(names[:6]) + ")"
    if not toml and "build" in kw and not found:
        found = "data_config:build key outside a Compose file"
    return ("data_config", found[12:]) if found else ("", "")


def _json_problem(obj: Any) -> Tuple[str, str]:
    if not isinstance(obj, (dict, list)):
        return "", ""
    spec = isinstance(obj, dict) and bool(set(obj) & _SPEC_KEYS)
    found = ""
    services = obj.get("services") if isinstance(obj, dict) else None
    compose_ids = set()
    if isinstance(services, dict) and any(isinstance(s, dict) for s in services.values()):
        for s in services.values():
            if isinstance(s, dict):
                if s.keys() & _COMPOSE_KEYS:
                    return "software", "Compose declaration (services with " + sorted(s.keys() & _COMPOSE_KEYS)[0] + ")"
                compose_ids.add(id(s))
    services_ctx = 1 if services is not None else 0
    stack: List[Tuple[Any, int, bool]] = [(obj, 0, False)]
    images: List[Tuple[Any, bool]] = []
    job = False
    hosts = play = False
    count = 0
    while stack:
        node, depth, in_svc = stack.pop()
        count += 1
        if count > _JSON_MAX_NODES:
            return "software", "JSON document too large to check"
        if isinstance(node, dict):
            nested = spec and depth > 0
            api, kind = node.get("apiVersion"), node.get("kind")
            if "apiVersion" in node and "kind" in node and not nested:
                if not isinstance(api, str) or not isinstance(kind, str) or not api or not kind:
                    return "software", "Kubernetes or similar declaration (apiVersion + kind)"
                if api.startswith("backstage.io/"):
                    found = found or "catalog descriptor (apiVersion + kind of backstage.io)"
                elif _API_VERSION_RE.fullmatch(api):
                    return "software", f"Kubernetes or similar declaration (apiVersion {api[:40]} + kind {kind[:40]})"
            if not nested:
                if node.keys() & _CONTAINER_KEYS:
                    return "software", "container declaration (" + ", ".join(sorted(node.keys() & _CONTAINER_KEYS)) + ")"
                job = job or bool(node.keys() & _JOB_KEYS)
                hosts = hosts or "hosts" in node
                play = play or bool(node.keys() & _PLAY_KEYS)
                if "image" in node:
                    images.append((node["image"], in_svc or id(node) in compose_ids))
            children = [(c, depth + 1, in_svc or id(node) in compose_ids) for c in node.values()]
        else:
            children = [(c, depth + 1, in_svc) for c in node]
        stack.extend(c for c in children if isinstance(c[0], (dict, list)))
    job = job or (hosts and play)
    for img, in_svc in images:
        ctx = 2 if (in_svc or job) else services_ctx
        if isinstance(img, dict):
            if any(isinstance(img.get(s), str) and img.get(s) for s in _REF_SUBKEYS):
                return "software", "container image reference (image map with name/repository/registry/tag)"
            continue
        cls = _image_class(img, ctx) if isinstance(img, str) else ""
        if cls == "software":
            return "software", f"container image reference (image: {img[:60]})"
        if cls and not found:
            found = f"image value next to services or a path ({img[:60]})"
    if job and not found:
        found = "job keywords in JSON data"
    return (CLASS_DATA_CONFIG, found) if found else ("", "")


def data_problem(data: bytes, suffix: str) -> Optional[Problem]:
    """YAML/JSON/TOML and .txt: container/job declarations, fail-closed (review 5); notebooks under another name."""
    if suffix in (".json", ".txt") and _NOTEBOOK_RE.search(data) and _CELLS_RE.search(data):
        return Problem("Jupyter notebook (code cells) under another extension")
    text = data.decode("utf-8", "replace").lstrip("﻿").replace("\r\n", "\n").replace("\r", "\n")
    if "docker-image://" in text:
        return Problem("Docker Bake context (docker-image://)")
    cls, why = "", ""
    parsed = False
    if suffix in (".json", ".jsonc", ".excalidraw") or text.lstrip()[:1] in ("{", "["):
        try:
            cls, why = _json_problem(json.loads(text))
            parsed = True
        except RecursionError:
            return Problem("JSON nested too deeply to check", not_checked=True)
        except ValueError:
            parsed = False  # JSON with comments or a trailing comma, YAML flow style: read as lines (fail-closed)
    if not parsed:
        toml = suffix == ".toml"
        for doc in _yaml_documents(text, toml):
            c, w = _yaml_doc_problem(doc, toml)
            if c == "software":
                cls, why = c, w
                break
            if c and not cls:
                cls, why = c, w
    if not cls:
        return None
    if suffix == ".txt" and cls != "software":
        return None  # plain text: only declarations count
    if cls == CLASS_DATA_CONFIG:
        return Problem(f"YAML/JSON data with container or job keywords ({why})", cls=CLASS_DATA_CONFIG)
    return Problem(why)


# --- media -----------------------------------------------------------------------------------------------------
def media_problem(data: bytes, suffix: str) -> Optional[Problem]:
    ok = {
        ".mp4": data[4:8] == b"ftyp", ".m4v": data[4:8] == b"ftyp", ".m4a": data[4:8] == b"ftyp",
        ".mov": data[4:8] in (b"ftyp", b"moov", b"mdat", b"wide", b"free", b"skip"),
        ".webm": data.startswith(b"\x1a\x45\xdf\xa3"), ".mkv": data.startswith(b"\x1a\x45\xdf\xa3"),
        ".mp3": data.startswith(b"ID3") or (len(data) > 1 and data[0] == 0xFF and data[1] & 0xE0 == 0xE0),
        ".wav": data.startswith(b"RIFF") and data[8:12] == b"WAVE",
        ".ogg": data.startswith(b"OggS"), ".flac": data.startswith(b"fLaC"),
    }.get(suffix, False)
    if not ok:
        return Problem(f"content does not match *{suffix}")
    sig = strong_signature(data[12:])
    return Problem(f"{sig} inside a *{suffix}") if sig else None


MEDIA_SUFFIXES = frozenset({".mp4", ".m4v", ".m4a", ".mov", ".webm", ".mkv", ".mp3", ".wav", ".ogg", ".flac"})
