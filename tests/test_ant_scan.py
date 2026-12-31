"""Synthetic unit and redaction-canary tests for ant-scan (zero real user data)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import plistlib
import struct
import tempfile
import unittest
import zlib
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from ant_scan.asar import parse_asar_header
from ant_scan.cache import (
    FLAG_HAS_CRC32,
    FLAG_HAS_KEY_SHA256,
    SIMPLE_FINAL_MAGIC,
    SIMPLE_INITIAL_MAGIC,
    parse_simple_cache_file,
)
from ant_scan.cli import main as cli_main
from ant_scan.signals import run_scan

GIF_1X1 = (
    b"GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00"
    b"!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
)


def build_simple_cache_entry(
    key: str,
    status_line: str,
    headers: dict[str, str],
    body: bytes,
    include_key_sha256: bool = True,
    stream0_trailer: bytes = b"",
) -> bytes:
    key_b = key.encode("utf-8")
    hdr = struct.pack("<QIIII", SIMPLE_INITIAL_MAGIC, 9, len(key_b), 0, 0)

    # Stream 1 + EOF (real Chromium Simple Cache sets stream_size=0 on Stream 1 EOF)
    s1_crc = zlib.crc32(body) & 0xFFFFFFFF
    eof1 = struct.pack("<QIIII", SIMPLE_FINAL_MAGIC, FLAG_HAS_CRC32, s1_crc, 0, 0)

    # Stream 0 (simulated HttpResponseInfo prefix + null-delimited headers + optional TLS cert bytes)
    hdr_parts = [status_line.encode("latin-1")] + [
        f"{k}: {v}".encode("latin-1") for k, v in headers.items()
    ]
    stream0 = b"\x00\x00\x00\x00" + b"\x00".join(hdr_parts) + b"\x00\x00" + stream0_trailer
    s0_crc = zlib.crc32(stream0) & 0xFFFFFFFF
    flags0 = FLAG_HAS_CRC32 | (FLAG_HAS_KEY_SHA256 if include_key_sha256 else 0)
    sha_block = hashlib.sha256(key_b).digest() if include_key_sha256 else b""
    eof0 = struct.pack("<QIIII", SIMPLE_FINAL_MAGIC, flags0, s0_crc, len(stream0), 0)

    return hdr + key_b + body + eof1 + stream0 + sha_block + eof0


def build_asar(files_map: dict[str, bytes], unpacked_names: set[str] | None = None) -> bytes:
    unpacked_names = unpacked_names or set()
    root: dict = {"files": {}}
    payload = bytearray()

    for rel, content in files_map.items():
        parts = rel.split("/")
        cur = root
        for part in parts[:-1]:
            cur = cur["files"].setdefault(part, {"files": {}})
        name = parts[-1]
        if rel in unpacked_names:
            cur["files"][name] = {"size": len(content), "unpacked": True}
        else:
            offset = len(payload)
            payload.extend(content)
            cur["files"][name] = {
                "size": len(content),
                "offset": str(offset),
                "integrity": {
                    "algorithm": "SHA256",
                    "hash": hashlib.sha256(content).hexdigest(),
                },
            }

    raw_json = json.dumps(root).encode("utf-8")
    pad = (4 - (len(raw_json) % 4)) % 4
    padded_json = raw_json + (b"\x00" * pad)
    size2 = len(padded_json) + 4
    header_size = size2 + 4
    prefix = struct.pack("<IIII", 4, header_size, size2, len(raw_json))
    return prefix + padded_json + bytes(payload)


class TestAntScan(unittest.TestCase):
    def test_simple_cache_with_key_sha256_and_http2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "aabbccddeeff0011_0"
            raw = build_simple_cache_entry(
                key="1/0/https://s-cdn.anthropic.com/images/test123.gif?v=122&fad=123.45",
                status_line="HTTP/2 200",
                headers={"Date": "Sun, 27 Dec 2026 16:33:46 GMT", "Content-Type": "image/gif"},
                body=GIF_1X1,
                include_key_sha256=True,
            )
            p.write_bytes(raw)
            ent = parse_simple_cache_file(p)
            self.assertIsNone(ent.parse_error)
            self.assertTrue(ent.has_key_sha256)
            self.assertEqual(ent.http_protocol, "2")
            self.assertEqual(ent.status_code, 200)
            self.assertEqual(ent.stream1_body, GIF_1X1)
            self.assertTrue(ent.url and ent.url.startswith("https://s-cdn.anthropic.com/images/"))

    def test_truncated_and_malformed_cache_entries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad1 = Path(td) / "0000000000000001_0"
            bad1.write_bytes(b"short")
            self.assertEqual(parse_simple_cache_file(bad1).parse_error, "TruncatedFile")

            bad2 = Path(td) / "0000000000000002_0"
            bad2.write_bytes(b"\x00" * 128)
            self.assertEqual(parse_simple_cache_file(bad2).parse_error, "InvalidMagic")

    def test_asar_packed_unpacked_and_malformed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            good = Path(td) / "app.asar"
            good.write_bytes(build_asar({"resources/umber-finch.bin": b"BINARYDATA"}))
            info = parse_asar_header(good)
            self.assertIsNone(info.error)
            ent = info.entries["resources/umber-finch.bin"]
            self.assertFalse(ent.unpacked)
            self.assertEqual(ent.size, 10)

            unp = Path(td) / "unpacked.asar"
            unp.write_bytes(
                build_asar({"resources/umber-finch.bin": b"BINARYDATA"}, {"resources/umber-finch.bin"})
            )
            uinfo = parse_asar_header(unp)
            self.assertTrue(uinfo.entries["resources/umber-finch.bin"].unpacked)

            corrupt = Path(td) / "corrupt.asar"
            corrupt.write_bytes(b"\xFF" * 32)
            self.assertIsNotNone(parse_asar_header(corrupt).error)

    def test_end_to_end_dedupe_misleading_entries_and_canary_redaction(self) -> None:
        canaries = [
            "11111111-2222-3333-4444-555555555555",
            "99999999-8888-7777-6666-555555555555",
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "Canary Private Medical Chat",
            "CANARY_AUDIO_FP_98765",
            "CANARY_WEBGL_HASH_ABCDEF1234567890",
            "CANARY_SESSION_TOKEN_XYZ1",
            "CANARY_SESSION_TOKEN_XYZ2",
            "canarygifname.gif",
            "canaryuser@example.test",
            "canaryhomeuser",
        ]
        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td) / "Users/canaryhomeuser"
            app = Path(td) / "Claude.app"
            res = app / "Contents/Resources"
            res.mkdir(parents=True)
            with (app / "Contents/Info.plist").open("wb") as fh:
                plistlib.dump({"CFBundleShortVersionString": "20.3155.1"}, fh)

            (res / "app.asar").write_bytes(build_asar({"resources/umber-finch.bin": b"X" * 512}))
            gs_code = b"export function SendBrowserReport(){return 'cai_glistening_summit.next browser_report';}"
            (res / "ion-dist.asar").write_bytes(build_asar({"assets/v1/ce8f0d266-TestHash.js": gs_code}))

            sup = fake_home / "Library/Application Support/Claude"
            cache_real = sup / "Cache.noindex/Cache_Data"
            cache_real.mkdir(parents=True)
            # Symlink Cache -> Cache.noindex (must be deduplicated by inode!)
            os.symlink(sup / "Cache.noindex", sup / "Cache")

            logs = fake_home / "Library/Logs/Claude"
            logs.mkdir(parents=True)
            (logs / "main.log").write_text(
                "2026-12-27 10:00:00 [info] Starting app { appVersion: '20.3155.1' }\n"
                "2026-12-27 10:00:01 [info] user=canaryuser@example.test\n",
                encoding="utf-8",
            )

            # Valid beacon #1 (HTTP/1.1 200, generic /new page + simulated Stream 0 TLS cert chain)
            q1 = (
                "v=122&S=CANARY_SESSION_TOKEN_XYZ1&ui=11111111-2222-3333-4444-555555555555"
                "&uu=99999999-8888-7777-6666-555555555555&fad=CANARY_AUDIO_FP_98765"
                "&fvch=CANARY_WEBGL_HASH_ABCDEF1234567890&sw=2560&sh=1440&fhc=16&fdm=32&to=360"
                "&u=https%3A%2F%2Fclaude.ai%2Fnew&t=New%20session%20-%20Claude"
                "&ua=Claude/19.39161.1&r=1"
            )
            (cache_real / "0000000000000001_0").write_bytes(
                build_simple_cache_entry(
                    f"1/0/https://s-cdn.anthropic.com/images/canarygifname.gif?{q1}",
                    "HTTP/1.1 200",
                    {"Date": "Thu, 17 Dec 2026 22:04:26 GMT", "Content-Type": "image/gif"},
                    GIF_1X1,
                    stream0_trailer=b"CERT:Sift Science, Inc.|SAN:b-0.hexagon-cdn.com",
                )
            )

            # Valid beacon #2 (HTTP/2 200, private /chat/<uuid> + sensitive title; TLS strings only in body must NOT count)
            q2 = (
                "v=122&S=CANARY_SESSION_TOKEN_XYZ2&ui=11111111-2222-3333-4444-555555555555"
                "&uu=99999999-8888-7777-6666-555555555555&fad=CANARY_AUDIO_FP_98765"
                "&fvch=CANARY_WEBGL_HASH_ABCDEF1234567890&sw=1728&sh=1117&fhc=16&fdm=32&to=360"
                "&u=https%3A%2F%2Fclaude.ai%2Fchat%2Faaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
                "&t=Canary%20Private%20Medical%20Chat%20-%20Claude"
                "&ua=Claude/20.3155.1&r=2"
            )
            (cache_real / "0000000000000002_0").write_bytes(
                build_simple_cache_entry(
                    f"1/0/https://s-cdn.anthropic.com/images/canarygifname.gif?{q2}",
                    "HTTP/2 200",
                    {"Date": "Sun, 27 Dec 2026 16:33:46 GMT", "Content-Type": "image/gif"},
                    GIF_1X1 + b"Sift Science hexagon-cdn",
                )
            )

            # Misleading hostname (must be ignored)
            (cache_real / "0000000000000003_0").write_bytes(
                build_simple_cache_entry(
                    f"1/0/https://evil-s-cdn.anthropic.com/images/canarygifname.gif?{q1}",
                    "HTTP/1.1 200",
                    {"Content-Type": "image/gif"},
                    GIF_1X1,
                )
            )

            # Misleading 404 entry with 'HTTP/1.1 200' inside body (must be ignored)
            (cache_real / "0000000000000004_0").write_bytes(
                build_simple_cache_entry(
                    f"1/0/https://s-cdn.anthropic.com/images/canarygifname.gif?{q1}",
                    "HTTP/1.1 404",
                    {"Content-Type": "text/plain"},
                    b"HTTP/1.1 200 fake body",
                )
            )

            res_obj = run_scan(home=fake_home, app_bundle=app, app_support=sup, logs_dir=logs)
            # Symlink dedupe worked: exactly 2 beacons, not 4!
            self.assertEqual(res_obj["findings"]["sift"]["confirmed_beacon_count"], 2)
            self.assertEqual(res_obj["findings"]["sift"]["unique_counts"]["sessions_S"], 2)
            self.assertEqual(res_obj["findings"]["sift"]["unique_counts"]["audio_measurement_fad"], 1)
            self.assertEqual(res_obj["findings"]["sift"]["unique_counts"]["webgl_hash_fvch"], 1)
            tp = res_obj["findings"]["sift"]["tls_and_page_context"]
            self.assertEqual(tp["beacons_with_sift_science_tls_cert"], 1)
            self.assertEqual(tp["beacons_with_hexagon_cdn_tls_cert"], 1)
            self.assertEqual(tp["beacons_with_chat_url_path"], 1)
            self.assertEqual(tp["beacons_with_non_generic_title"], 1)
            self.assertEqual(tp["observed_url_path_categories"], {"chat": 1, "new": 1})
            self.assertEqual(len(res_obj["environment"]["duplicate_cache_aliases_skipped"]), 1)
            self.assertTrue(res_obj["findings"]["umber_finch"]["asar_packed_binary_present"])
            self.assertEqual(
                len(res_obj["findings"]["glistening_summit"]["bundled_in_ion_dist"]["bundled_collector_entries"]),
                1,
            )

            # Run CLI in both human and JSON modes and verify ZERO canary leaks!
            for extra in ([], ["--json"]):
                out_buf, err_buf = io.StringIO(), io.StringIO()
                with redirect_stdout(out_buf), redirect_stderr(err_buf):
                    rc = cli_main(
                        ["scan", "--app", str(app), "--support-dir", str(sup), "--logs-dir", str(logs), *extra]
                    )
                self.assertEqual(rc, 0)
                combined = out_buf.getvalue() + err_buf.getvalue()
                for c in canaries:
                    self.assertNotIn(c, combined, f"Canary leaked in output: {c}")

    def test_diff_command(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            old_p = Path(td) / "old.json"
            new_p = Path(td) / "new.json"
            base = {
                "scanner": {"generated_at_utc": "2026-12-27T00:00:00Z"},
                "environment": {"installed_version": "20.3155.1"},
                "findings": {
                    "sift": {
                        "verdict": "sent-confirmed",
                        "confirmed_beacon_count": 1,
                        "beacons": [{"timestamp_utc": "2026-12-27T12:00:00Z"}],
                    },
                    "glistening_summit": {
                        "verdict": "shipped",
                        "bundled_in_ion_dist": {"bundled_collector_entries": [{}]},
                    },
                    "umber_finch": {"verdict": "shipped", "asar_packed_binary_present": True},
                },
            }
            updated = json.loads(json.dumps(base))
            updated["scanner"]["generated_at_utc"] = "2026-12-30T00:00:00Z"
            updated["findings"]["sift"]["confirmed_beacon_count"] = 2
            updated["findings"]["sift"]["beacons"].append({"timestamp_utc": "2026-12-30T01:00:00Z"})

            old_p.write_text(json.dumps(base), encoding="utf-8")
            new_p.write_text(json.dumps(updated), encoding="utf-8")

            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc = cli_main(["diff", str(old_p), str(new_p)])
            self.assertEqual(rc, 0)
            diff = json.loads(out_buf.getvalue())
            self.assertEqual(diff["sift"]["beacon_count_delta"], 1)
            self.assertEqual(diff["sift"]["newly_retained_timestamps_utc"], ["2026-12-30T01:00:00Z"])


if __name__ == "__main__":
    unittest.main()
