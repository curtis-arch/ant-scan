"""Read-only LevelDB SSTable (.ldb/.sst) Snappy block scanner.

Reads bytes directly from immutable SSTable files without opening a LevelDB handle,
preventing lock contention, journal creation, or file mutation on live Chromium stores.
"""

from __future__ import annotations

import struct
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

LEVELDB_TABLE_MAGIC = 0xDB4775248B80FB57
MAX_SSTABLE_BYTES = 32 * 1024 * 1024
MAX_BLOCK_UNCOMPRESSED = 8 * 1024 * 1024


def snappy_uncompress(data: bytes) -> bytes | None:
    """Minimal bounded pure-Python Snappy block decompressor."""
    if not data:
        return None
    i = 0
    n = len(data)
    ulen = 0
    shift = 0
    while i < n:
        b = data[i]
        i += 1
        ulen |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
        if shift > 35:
            return None
    if ulen > MAX_BLOCK_UNCOMPRESSED:
        return None

    out = bytearray()
    while i < n and len(out) < ulen:
        tag = data[i]
        i += 1
        tag_type = tag & 0x03
        if tag_type == 0:
            lit_len = tag >> 2
            if lit_len < 60:
                lit_len += 1
            else:
                extra = lit_len - 59
                if i + extra > n:
                    return None
                lit_len = int.from_bytes(data[i : i + extra], "little") + 1
                i += extra
            if i + lit_len > n or len(out) + lit_len > ulen:
                return None
            out.extend(data[i : i + lit_len])
            i += lit_len
        else:
            if tag_type == 1:
                length = ((tag >> 2) & 0x07) + 4
                if i >= n:
                    return None
                offset = ((tag & 0xE0) << 3) | data[i]
                i += 1
            elif tag_type == 2:
                length = (tag >> 2) + 1
                if i + 2 > n:
                    return None
                offset = int.from_bytes(data[i : i + 2], "little")
                i += 2
            else:
                length = (tag >> 2) + 1
                if i + 4 > n:
                    return None
                offset = int.from_bytes(data[i : i + 4], "little")
                i += 4
            if offset == 0 or offset > len(out) or len(out) + length > ulen:
                return None
            for _ in range(length):
                out.append(out[-offset])
    return bytes(out) if len(out) == ulen else None


def _read_varint(buf: bytes, off: int) -> tuple[int, int]:
    val = 0
    shift = 0
    n = len(buf)
    while off < n:
        b = buf[off]
        off += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, off
        shift += 7
        if shift > 63:
            break
    return 0, off


@dataclass
class LevelDbScanResult:
    present: bool
    files_scanned: int = 0
    sstable_blocks_read: int = 0
    block_decode_errors: int = 0
    term_hits: dict[str, int] = field(default_factory=dict)


def scan_leveldb_dir(directory: Path, terms: list[bytes]) -> LevelDbScanResult:
    """Scan a LevelDB directory (.log raw + .ldb/.sst Snappy-decoded) for exact byte terms."""
    if not directory.exists() or not directory.is_dir():
        return LevelDbScanResult(present=False)

    hits: Counter[str] = Counter()
    files_scanned = 0
    blocks_read = 0
    decode_errors = 0

    try:
        entries = sorted(directory.iterdir())
    except OSError:
        return LevelDbScanResult(present=True)

    for p in entries:
        try:
            if not p.is_file() or p.is_symlink():
                continue
            sz = p.stat().st_size
            if sz == 0 or sz > MAX_SSTABLE_BYTES:
                continue
            raw = p.read_bytes()
        except OSError:
            continue

        files_scanned += 1
        # Literal scan (covers .log WAL records and uncompressed SSTable entries)
        for term in terms:
            c = raw.count(term)
            if c:
                hits[term.decode("ascii", "ignore")] += c

        # Snappy SSTable block decode for .ldb/.sst
        if p.suffix in (".ldb", ".sst") and len(raw) >= 48:
            if struct.unpack_from("<Q", raw, len(raw) - 8)[0] != LEVELDB_TABLE_MAGIC:
                continue
            off = len(raw) - 48
            _, off = _read_varint(raw, off)  # metaindex offset
            _, off = _read_varint(raw, off)  # metaindex size
            idx_off, off = _read_varint(raw, off)
            idx_sz, off = _read_varint(raw, off)
            if idx_off + idx_sz + 5 > len(raw):
                continue
            idx_type = raw[idx_off + idx_sz]
            idx_raw = raw[idx_off : idx_off + idx_sz]
            idx_blk = snappy_uncompress(idx_raw) if idx_type == 1 else idx_raw
            if not idx_blk or len(idx_blk) < 4:
                decode_errors += 1
                continue
            n_restarts = struct.unpack_from("<I", idx_blk, len(idx_blk) - 4)[0]
            limit = len(idx_blk) - 4 - 4 * n_restarts
            if limit <= 0 or limit > len(idx_blk):
                continue
            pos = 0
            while pos < limit:
                _, pos = _read_varint(idx_blk, pos)  # shared
                non_shared, pos = _read_varint(idx_blk, pos)
                val_len, pos = _read_varint(idx_blk, pos)
                pos += non_shared
                v_start = pos
                pos += val_len
                if pos > limit:
                    break
                b_off, vo = _read_varint(idx_blk, v_start)
                b_sz, _ = _read_varint(idx_blk, vo)
                if b_off + b_sz + 5 > len(raw):
                    continue
                b_type = raw[b_off + b_sz]
                b_raw = raw[b_off : b_off + b_sz]
                if b_type == 1:
                    blk = snappy_uncompress(b_raw)
                    if blk is None:
                        decode_errors += 1
                        continue
                else:
                    blk = b_raw
                blocks_read += 1
                for term in terms:
                    c = blk.count(term)
                    if c:
                        hits[term.decode("ascii", "ignore")] += c

    return LevelDbScanResult(
        present=True,
        files_scanned=files_scanned,
        sstable_blocks_read=blocks_read,
        block_decode_errors=decode_errors,
        term_hits=dict(sorted(hits.items())),
    )
