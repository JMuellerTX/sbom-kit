"""E4 test fixtures: minimal real containers built in Python (no third-party data in the repository).

cfb(streams): an OLE compound file (the container format of msi/msm/msp) whose root carries the MSI CLSID, so the
kit recognizes it as msi by its content, whatever its name; 7-Zip opens it with -tCompound.
cab(files): a Microsoft cabinet with one uncompressed folder; 7-Zip opens it with -tCab.
"""
from __future__ import annotations

import struct

_SECTOR = 512
_FREE, _END, _FATSECT, _NOSTREAM = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFF
MSI_CLSID = bytes([0x84, 0x10, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46])
_MINI_CUTOFF = 4096


def _dir_entry(name: str, kind: int, child: int, right: int, start: int, size: int, clsid: bytes = b"\0" * 16) -> bytes:
    raw = name.encode("utf-16-le") + b"\0\0"
    assert len(raw) <= 64
    return (raw.ljust(64, b"\0") + struct.pack("<HBB", len(raw), kind, 1) + struct.pack("<III", _NOSTREAM, right, child)
            + clsid + b"\0" * 4 + b"\0" * 16 + struct.pack("<IQ", start, size))


def cfb(streams: dict[str, bytes], clsid: bytes = MSI_CLSID) -> bytes:
    """Each stream must have at least 4096 bytes (stored in regular sectors; smaller ones would need a mini stream)."""
    names = list(streams)
    assert 1 <= len(names) <= 3, "one directory sector: root + up to 3 streams"
    assert all(len(streams[n]) >= _MINI_CUTOFF for n in names), "streams below 4096 bytes need a mini stream"
    datas = [streams[n] for n in names]
    fat: list[int] = [_FATSECT, _END]  # sector 0: FAT, sector 1: directory
    starts: list[int] = []
    body = b""
    for data in datas:
        count = (len(data) + _SECTOR - 1) // _SECTOR
        first = len(fat)
        starts.append(first)
        fat.extend(range(first + 1, first + count))
        fat.append(_END)
        body += data.ljust(count * _SECTOR, b"\0")
    assert len(fat) <= _SECTOR // 4, "one FAT sector"
    fat_sector = b"".join(struct.pack("<I", x) for x in fat).ljust(_SECTOR, b"\xff")
    entries = [_dir_entry("Root Entry", 5, 1, _NOSTREAM, _END, 0, clsid)]
    for idx, name in enumerate(names):
        right = idx + 2 if idx + 1 < len(names) else _NOSTREAM
        entries.append(_dir_entry(name, 2, _NOSTREAM, right, starts[idx], len(streams[name])))
    directory = b"".join(entries).ljust(_SECTOR, b"\0")
    header = (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 16 + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6)
              + b"\0" * 6 + struct.pack("<IIIIIIIII", 0, 1, 1, 0, _MINI_CUTOFF, _END, 0, _END, 0)
              + struct.pack("<I", 0) + struct.pack("<I", _FREE) * 108)
    assert len(header) == _SECTOR, len(header)
    return header + fat_sector + directory + body


def cab(files: dict[str, bytes]) -> bytes:
    """One folder, no compression, one CFDATA block per 32 KiB (checksums 0 = not computed, allowed by the format)."""
    names = list(files)
    data = b"".join(files[n] for n in names)
    blocks = [data[i:i + 32768] for i in range(0, len(data), 32768)] or [b""]
    file_entries = b""
    offset = 0
    for name in names:
        file_entries += struct.pack("<IIHHHH", len(files[name]), offset, 0, 0x5A21, 0x6000, 0x20) + name.encode("ascii") + b"\0"
        offset += len(files[name])
    coff_files = 36 + 8
    data_start = coff_files + len(file_entries)
    cf_data = b"".join(struct.pack("<IHH", 0, len(b), len(b)) + b for b in blocks)
    total = data_start + len(cf_data)
    header = (b"MSCF" + struct.pack("<IIIII", 0, total, 0, coff_files, 0) + bytes([3, 1])
              + struct.pack("<HHHHH", 1, len(names), 0, 0x1234, 0))
    folder = struct.pack("<IHH", data_start, len(blocks), 0)
    return header + folder + file_entries + cf_data
