"""Bounded read-only Electron ASAR header parser and entry inspector.

Follows Electron's ASAR pickle header format without loading full archives into memory.
Reference: https://github.com/electron/asar/blob/main/src/disk.ts
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MAX_HEADER_BYTES = 32 * 1024 * 1024  # 32 MiB cap for ASAR JSON header
MAX_ENTRY_READ_BYTES = 16 * 1024 * 1024  # 16 MiB cap for single entry reads


@dataclass(frozen=True)
class AsarEntry:
    path: str
    size: int
    offset: int | None  # None if unpacked
    unpacked: bool
    sha256: str | None = None


@dataclass
class AsarArchiveInfo:
    file_size: int
    payload_base: int
    entries: dict[str, AsarEntry] = field(default_factory=dict)
    error: str | None = None


def _walk_tree(node: Any, prefix: str, file_size: int, payload_base: int, out: dict[str, AsarEntry]) -> None:
    if not isinstance(node, dict):
        return
    files = node.get("files")
    if not isinstance(files, dict):
        return
    for name, meta in files.items():
        if not isinstance(name, str) or not isinstance(meta, dict):
            continue
        rel = f"{prefix}/{name}" if prefix else name
        if "files" in meta:
            _walk_tree(meta, rel, file_size, payload_base, out)
            continue
        raw_size = meta.get("size")
        if not isinstance(raw_size, int) or raw_size < 0:
            continue
        unpacked = bool(meta.get("unpacked", False))
        offset_val: int | None = None
        if not unpacked:
            raw_off = meta.get("offset")
            if isinstance(raw_off, str) and raw_off.isdigit():
                offset_val = int(raw_off)
            elif isinstance(raw_off, int) and raw_off >= 0:
                offset_val = raw_off
            else:
                continue
            # Bounds check against actual archive size
            if payload_base + offset_val + raw_size > file_size:
                continue
        sha256 = None
        integ = meta.get("integrity")
        if isinstance(integ, dict) and integ.get("algorithm") == "SHA256":
            h = integ.get("hash")
            if isinstance(h, str):
                sha256 = h
        out[rel] = AsarEntry(
            path=rel,
            size=raw_size,
            offset=offset_val,
            unpacked=unpacked,
            sha256=sha256,
        )


def parse_asar_header(archive_path: Path) -> AsarArchiveInfo:
    """Parse an ASAR archive header safely using bounded reads only."""
    try:
        st = os.lstat(archive_path)
        if not archive_path.is_file():
            return AsarArchiveInfo(file_size=0, payload_base=0, error="NotRegularFile")
        file_size = st.st_size
        if file_size < 16:
            return AsarArchiveInfo(file_size=file_size, payload_base=0, error="TruncatedHeader")

        with archive_path.open("rb") as fh:
            prefix = fh.read(16)
            if len(prefix) < 16:
                return AsarArchiveInfo(file_size=file_size, payload_base=0, error="TruncatedHeader")
            size1, header_size, size2, string_len = struct.unpack("<IIII", prefix)
            # Electron ASAR pickle invariants:
            # size1 == 4, payload size == header_size, inner pickle header size2 == header_size - 4
            if size1 != 4 or header_size < 8 or string_len == 0:
                return AsarArchiveInfo(file_size=file_size, payload_base=0, error="InvalidPickleHeader")
            if string_len > MAX_HEADER_BYTES or header_size > MAX_HEADER_BYTES + 16:
                return AsarArchiveInfo(file_size=file_size, payload_base=0, error="HeaderTooLarge")
            payload_base = 8 + header_size
            if 16 + string_len > file_size or payload_base > file_size:
                return AsarArchiveInfo(file_size=file_size, payload_base=0, error="HeaderOutOfBounds")

            raw_json = fh.read(string_len)
            if len(raw_json) < string_len:
                return AsarArchiveInfo(file_size=file_size, payload_base=0, error="TruncatedHeaderJson")

        header_obj = json.loads(raw_json.decode("utf-8"))
        entries: dict[str, AsarEntry] = {}
        _walk_tree(header_obj, "", file_size, payload_base, entries)
        return AsarArchiveInfo(file_size=file_size, payload_base=payload_base, entries=entries)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return AsarArchiveInfo(file_size=0, payload_base=0, error=type(exc).__name__)


def read_asar_entry(
    archive_path: Path,
    archive: AsarArchiveInfo,
    entry: AsarEntry,
    max_bytes: int = MAX_ENTRY_READ_BYTES,
) -> tuple[bytes | None, bool | None]:
    """Read a packed entry's bytes (bounded) and optionally verify SHA256 against ASAR integrity."""
    if entry.unpacked or entry.offset is None or entry.size > max_bytes:
        return None, None
    start = archive.payload_base + entry.offset
    if start + entry.size > archive.file_size:
        return None, None
    try:
        with archive_path.open("rb") as fh:
            fh.seek(start)
            data = fh.read(entry.size)
        if len(data) != entry.size:
            return None, None
        verified: bool | None = None
        if entry.sha256:
            verified = hashlib.sha256(data).hexdigest().lower() == entry.sha256.lower()
        return data, verified
    except OSError:
        return None, None
