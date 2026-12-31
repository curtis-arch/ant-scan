"""Read-only Chromium Simple Cache parser.

Follows Chromium's Simple Cache file layout:
  https://github.com/chromium/chromium/blob/main/net/disk_cache/simple/simple_entry_format.h
  https://github.com/chromium/chromium/blob/main/net/http/http_cache.cc
"""

from __future__ import annotations

import gzip
import re
import struct
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

try:
    import brotli as _brotli  # type: ignore[import-not-found]
except ImportError:
    _brotli = None

try:
    from compression import zstd as _stdlib_zstd  # type: ignore[attr-defined]
except ImportError:
    _stdlib_zstd = None

try:
    import zstandard as _zstandard  # type: ignore[import-not-found]
except ImportError:
    _zstandard = None

SIMPLE_INITIAL_MAGIC = 0xFCFB6D1BA7725C30
SIMPLE_FINAL_MAGIC = 0xF4FA6F45970D41D8
FLAG_HAS_CRC32 = 1 << 0
FLAG_HAS_KEY_SHA256 = 1 << 1
SIMPLE_HEADER_SIZE = 24
SIMPLE_EOF_SIZE = 24
KEY_SHA256_SIZE = 32

MAX_ENTRY_FILE_BYTES = 32 * 1024 * 1024  # 32 MiB cap per cache file
MAX_DECOMPRESSED_BYTES = 16 * 1024 * 1024  # 16 MiB cap per decompressed body

_HTTP_STATUS_RE = re.compile(rb"^HTTP/([0-9.]+)\s+(\d{3})(?:\s|$)")
_URL_TOKEN_RE = re.compile(r"https?://[^\s]+$")


@dataclass(frozen=True)
class SimpleCacheEntry:
    mtime_utc: str
    url: str | None
    has_key_sha256: bool
    http_protocol: str | None
    status_code: int | None
    headers: dict[str, str]
    stream1_body: bytes
    has_external_stream2: bool
    tls_has_sift_science: bool = False
    tls_has_hexagon_cdn: bool = False
    parse_error: str | None = None


@dataclass
class DecodeResult:
    data: bytes | None
    encoding: str
    status: Literal["decoded", "identity", "unsupported_codec", "decode_error", "size_cap_exceeded"]


def codec_capabilities() -> dict[str, bool]:
    return {
        "gzip": True,
        "deflate": True,
        "brotli": _brotli is not None,
        "zstd": (_stdlib_zstd is not None) or (_zstandard is not None),
        "dcz": False,
    }


def extract_url_from_cache_key(key: str) -> str | None:
    """Extract the target HTTP(S) URL from a Chromium cache key.

    Chromium keys may carry partition/isolation prefixes such as:
      - '1/0/https://example.com/a'
      - '1/0/_dk_https://a.com https://a.com https://target.com/path?x=1'
      - '_dk_https://a.com https://target.com/path'
    """
    # Take the last whitespace-delimited segment, then strip any leading '<digits>/<digits>/' prefix
    segment = key.rsplit(" ", 1)[-1]
    m = _URL_TOKEN_RE.search(segment)
    if not m:
        return None
    return m.group(0)


def _parse_stream0_http_headers(stream0: bytes) -> tuple[str | None, int | None, dict[str, str]]:
    """Extract serialized HTTP status line and headers from Chromium HttpResponseInfo (stream 0)."""
    http_idx = stream0.find(b"HTTP/")
    if http_idx == -1:
        return None, None, {}
    blob = stream0[http_idx:]
    end_idx = blob.find(b"\x00\x00")
    if end_idx != -1:
        blob = blob[:end_idx]
    parts = blob.split(b"\x00")
    if not parts:
        return None, None, {}
    m = _HTTP_STATUS_RE.match(parts[0])
    if not m:
        return None, None, {}
    proto = m.group(1).decode("ascii", "ignore")
    status_code = int(m.group(2))
    headers: dict[str, str] = {}
    for raw_hdr in parts[1:]:
        line = raw_hdr.decode("latin-1", "replace")
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return proto, status_code, headers


def parse_simple_cache_file(path: Path) -> SimpleCacheEntry:
    """Parse a Chromium Simple Cache `*_0` entry backwards from validated EOF records."""
    try:
        st = path.lstat()
        if not path.is_file() or path.is_symlink():
            return SimpleCacheEntry("", None, False, None, None, {}, b"", False, parse_error="NotRegularFile")
        mtime_utc = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if st.st_size > MAX_ENTRY_FILE_BYTES:
            return SimpleCacheEntry(mtime_utc, None, False, None, None, {}, b"", False, parse_error="FileTooLarge")
        if st.st_size < SIMPLE_HEADER_SIZE + SIMPLE_EOF_SIZE:
            return SimpleCacheEntry(mtime_utc, None, False, None, None, {}, b"", False, parse_error="TruncatedFile")

        raw = path.read_bytes()
    except OSError as exc:
        return SimpleCacheEntry("", None, False, None, None, {}, b"", False, parse_error=type(exc).__name__)

    magic, version, key_len, _key_hash, _pad = struct.unpack_from("<QIIII", raw, 0)
    if magic != SIMPLE_INITIAL_MAGIC:
        return SimpleCacheEntry(mtime_utc, None, False, None, None, {}, b"", False, parse_error="InvalidMagic")
    if version < 5 or version > 20:
        return SimpleCacheEntry(mtime_utc, None, False, None, None, {}, b"", False, parse_error="UnsupportedVersion")
    key_end = SIMPLE_HEADER_SIZE + key_len
    if key_len == 0 or key_end + SIMPLE_EOF_SIZE > len(raw):
        return SimpleCacheEntry(mtime_utc, None, False, None, None, {}, b"", False, parse_error="InvalidKeyLength")

    key_str = raw[SIMPLE_HEADER_SIZE:key_end].decode("utf-8", "replace")
    url = extract_url_from_cache_key(key_str)

    # Validate final EOF record (Stream 0) at end of file
    eof0_pos = len(raw) - SIMPLE_EOF_SIZE
    eof0_magic, eof0_flags, eof0_crc, stream0_size, _ = struct.unpack_from("<QIIII", raw, eof0_pos)
    if eof0_magic != SIMPLE_FINAL_MAGIC:
        return SimpleCacheEntry(mtime_utc, url, False, None, None, {}, b"", False, parse_error="InvalidFinalEOF")

    has_sha256 = bool(eof0_flags & FLAG_HAS_KEY_SHA256)
    stream0_end = eof0_pos - (KEY_SHA256_SIZE if has_sha256 else 0)
    stream0_start = stream0_end - stream0_size
    if stream0_start < key_end or stream0_start > stream0_end:
        return SimpleCacheEntry(mtime_utc, url, has_sha256, None, None, {}, b"", False, parse_error="InvalidStream0Bounds")

    stream0 = raw[stream0_start:stream0_end]
    if (eof0_flags & FLAG_HAS_CRC32) and (zlib.crc32(stream0) & 0xFFFFFFFF) != eof0_crc:
        return SimpleCacheEntry(mtime_utc, url, has_sha256, None, None, {}, b"", False, parse_error="Stream0CrcMismatch")

    proto, status_code, headers = _parse_stream0_http_headers(stream0)
    # Chromium HttpResponseInfo (stream0) embeds the serialized DER TLS certificate chain.
    # Checking stream0 only prevents false positives from response body text in stream1.
    tls_has_sift_science = b"Sift Science" in stream0
    tls_has_hexagon_cdn = (b"hexagon-cdn" in stream0) or (b"hexagon-analytics" in stream0)

    # Stream 1 sits between key_end and stream0_start, ending with its own 24-byte EOF record.
    # Per Chromium simple_entry_format.h, Stream 1's EOF sets stream_size=0; its bytes span [key_end : eof1_pos].
    stream1 = b""
    if stream0_start >= key_end + SIMPLE_EOF_SIZE:
        eof1_pos = stream0_start - SIMPLE_EOF_SIZE
        eof1_magic, eof1_flags, eof1_crc, stream1_size, _ = struct.unpack_from("<QIIII", raw, eof1_pos)
        if eof1_magic == SIMPLE_FINAL_MAGIC:
            expected_len = eof1_pos - key_end
            if stream1_size == 0 or stream1_size == expected_len:
                cand = raw[key_end:eof1_pos]
                if not (eof1_flags & FLAG_HAS_CRC32) or (zlib.crc32(cand) & 0xFFFFFFFF) == eof1_crc:
                    stream1 = cand

    # Check if an external *_1 file exists for Stream 2
    ext_path = path.with_name(path.name[:-2] + "_1") if path.name.endswith("_0") else None
    has_ext = bool(ext_path and ext_path.is_file())

    return SimpleCacheEntry(
        mtime_utc=mtime_utc,
        url=url,
        has_key_sha256=has_sha256,
        http_protocol=proto,
        status_code=status_code,
        headers=headers,
        stream1_body=stream1,
        has_external_stream2=has_ext,
        tls_has_sift_science=tls_has_sift_science,
        tls_has_hexagon_cdn=tls_has_hexagon_cdn,
    )


def validate_gif_1x1(body: bytes) -> tuple[bool, tuple[int, int] | None]:
    """Validate whether a cache body is a GIF87a/GIF89a image and return its (width, height)."""
    if len(body) < 10:
        return False, None
    if body[:6] not in (b"GIF89a", b"GIF87a"):
        return False, None
    w, h = struct.unpack_from("<HH", body, 6)
    return (w == 1 and h == 1), (w, h)


def _looks_like_utf8_text(data: bytes) -> bool:
    """Detect already-decoded cache payloads (Chromium sometimes stores decoded bytes with original header)."""
    if not data:
        return False
    sample = data[:512]
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126)
    return (printable / len(sample)) > 0.85


def decode_body(body: bytes, content_encoding: str) -> DecodeResult:
    """Bounded decompression with explicit reporting of unsupported codecs and failures."""
    enc = (content_encoding or "").strip().lower()
    if not body:
        return DecodeResult(data=b"", encoding=enc or "identity", status="identity")
    if not enc or enc == "identity":
        return DecodeResult(data=body, encoding="identity", status="identity")

    # Handle dictionary-compressed zstd (RFC 9842) explicitly
    if "dcz" in enc:
        if _looks_like_utf8_text(body):
            return DecodeResult(data=body, encoding="dcz(already-decoded)", status="decoded")
        return DecodeResult(data=None, encoding="dcz", status="unsupported_codec")

    try:
        if "gzip" in enc:
            if body[:2] != b"\x1f\x8b" and _looks_like_utf8_text(body):
                return DecodeResult(data=body, encoding="gzip(already-decoded)", status="decoded")
            out = gzip.decompress(body)
            if len(out) > MAX_DECOMPRESSED_BYTES:
                return DecodeResult(data=None, encoding="gzip", status="size_cap_exceeded")
            return DecodeResult(data=out, encoding="gzip", status="decoded")

        if "deflate" in enc:
            try:
                out = zlib.decompress(body)
            except zlib.error:
                out = zlib.decompress(body, -zlib.MAX_WBITS)
            if len(out) > MAX_DECOMPRESSED_BYTES:
                return DecodeResult(data=None, encoding="deflate", status="size_cap_exceeded")
            return DecodeResult(data=out, encoding="deflate", status="decoded")

        if "br" in enc:
            if _looks_like_utf8_text(body):
                return DecodeResult(data=body, encoding="br(already-decoded)", status="decoded")
            if _brotli is None:
                return DecodeResult(data=None, encoding="br", status="unsupported_codec")
            out = _brotli.decompress(body)
            if len(out) > MAX_DECOMPRESSED_BYTES:
                return DecodeResult(data=None, encoding="br", status="size_cap_exceeded")
            return DecodeResult(data=out, encoding="br", status="decoded")

        if "zstd" in enc:
            if _looks_like_utf8_text(body):
                return DecodeResult(data=body, encoding="zstd(already-decoded)", status="decoded")
            if _stdlib_zstd is not None:
                out = _stdlib_zstd.decompress(body)
            elif _zstandard is not None:
                dctx = _zstandard.ZstdDecompressor()
                out = dctx.decompress(body, max_output_size=MAX_DECOMPRESSED_BYTES)
            else:
                return DecodeResult(data=None, encoding="zstd", status="unsupported_codec")
            if len(out) > MAX_DECOMPRESSED_BYTES:
                return DecodeResult(data=None, encoding="zstd", status="size_cap_exceeded")
            return DecodeResult(data=out, encoding="zstd", status="decoded")

        return DecodeResult(data=None, encoding=enc, status="unsupported_codec")
    except Exception:
        return DecodeResult(data=None, encoding=enc, status="decode_error")
