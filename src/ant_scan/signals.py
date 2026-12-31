"""Core read-only signal checks for Sift, Glistening Summit, Umber Finch, and auxiliary artifacts."""

from __future__ import annotations

import plistlib
import re
from collections import Counter
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse

from . import SCHEMA_VERSION, __version__
from .asar import parse_asar_header, read_asar_entry
from .cache import (
    codec_capabilities,
    decode_body,
    parse_simple_cache_file,
    validate_gif_1x1,
)
from .leveldb import scan_leveldb_dir
from .paths import DiscoveryResult, discover_macos_paths
from .redact import ChronologicalLabeler, scrub_home_path

_CLAUDE_UA_RE = re.compile(r"Claude/([0-9]+(?:\.[0-9]+)+)")
_LAZY_IMPORT_RE = re.compile(rb'import\(["\']\.\/([A-Za-z0-9._-]+\.js)["\']\)')
_LOG_VER_RE = re.compile(r"appVersion:\s*'([0-9]+(?:\.[0-9]+)+)'")
_LOG_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})")
_MAX_LOG_BYTES = 32 * 1024 * 1024


_GENERIC_TITLES = frozenset({
    "",
    "Claude",
    "Claude Desktop",
    "New session - Claude",
    "New chat - Claude",
})


def _classify_page_url_path(u_val: str | None) -> tuple[str, bool]:
    """Return (allowlisted_category, contains_chat_path) without ever emitting raw URLs/UUIDs."""
    if not u_val:
        return "missing", False
    path = (urlparse(u_val).path or "").rstrip("/")
    if "/chat/" in (urlparse(u_val).path or ""):
        return "chat", True
    if path == "":
        return "root", False
    if path == "/new":
        return "new", False
    if path == "/recents":
        return "recents", False
    if path.startswith("/project"):
        return "projects", False
    if path.startswith("/settings"):
        return "settings", False
    if path.startswith("/login") or path.startswith("/oauth"):
        return "auth", False
    return "other", False


def _read_installed_version(app_bundle: Path | None) -> str | None:
    if app_bundle is None:
        return None
    plist_path = app_bundle / "Contents/Info.plist"
    if not plist_path.is_file():
        return None
    try:
        with plist_path.open("rb") as fh:
            data = plistlib.load(fh)
        ver = data.get("CFBundleShortVersionString") or data.get("CFBundleVersion")
        return str(ver) if ver else None
    except Exception:
        return None


def _parse_http_date_utc(date_hdr: str) -> str | None:
    if not date_hdr:
        return None
    try:
        dt = parsedate_to_datetime(date_hdr)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return None


def _scan_logs(logs_dir: Path | None, shipit_dir: Path | None) -> dict[str, Any]:
    cov: dict[str, Any] = {
        "logs_dir_present": logs_dir is not None,
        "shipit_dir_present": shipit_dir is not None,
        "files_scanned": 0,
        "earliest_timestamp": None,
        "latest_timestamp": None,
        "observed_app_versions": [],
        "indicator_line_counts": {
            "umber_finch": 0,
            "device_check_token": 0,
            "glistening_summit": 0,
            "s_cdn_anthropic": 0,
        },
    }
    versions: set[str] = set()
    timestamps: list[str] = []

    dirs_to_scan = [d for d in (logs_dir, shipit_dir) if d is not None]
    for d in dirs_to_scan:
        try:
            entries = sorted(d.iterdir())
        except OSError:
            continue
        for p in entries:
            try:
                if not p.is_file() or p.is_symlink():
                    continue
                if p.stat().st_size > _MAX_LOG_BYTES:
                    continue
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            cov["files_scanned"] += 1
            for line in text.splitlines():
                if p.name.startswith("main"):
                    m_ts = _LOG_TS_RE.match(line)
                    if m_ts:
                        timestamps.append(m_ts.group(1))
                    m_ver = _LOG_VER_RE.search(line)
                    if m_ver:
                        versions.add(m_ver.group(1))
                low = line.lower()
                if "umber-finch" in low or "umber_finch" in low:
                    cov["indicator_line_counts"]["umber_finch"] += 1
                if "device_check_token" in low:
                    cov["indicator_line_counts"]["device_check_token"] += 1
                if "glistening_summit" in low:
                    cov["indicator_line_counts"]["glistening_summit"] += 1
                if "s-cdn.anthropic.com" in low:
                    cov["indicator_line_counts"]["s_cdn_anthropic"] += 1

    if timestamps:
        timestamps.sort()
        cov["earliest_timestamp"] = timestamps[0]
        cov["latest_timestamp"] = timestamps[-1]
    cov["observed_app_versions"] = sorted(versions)
    return cov


def _check_asars(app_bundle: Path | None) -> tuple[dict[str, Any], dict[str, Any]]:
    """Inspect app.asar and ion-dist.asar headers (bounded) for Umber Finch and Glistening Summit."""
    umber: dict[str, Any] = {
        "verdict": "environment-not-found",
        "loose_binary_present": False,
        "asar_packed_binary_present": False,
        "asar_entry_unpacked": None,
        "asar_binary_size_bytes": None,
        "asar_parse_error": None,
    }
    gs_bundle: dict[str, Any] = {
        "ion_dist_present": False,
        "bundled_collector_entries": [],
        "asar_parse_error": None,
    }
    if app_bundle is None:
        return umber, gs_bundle

    res_dir = app_bundle / "Contents/Resources"
    loose_uf = res_dir / "umber-finch.bin"
    umber["loose_binary_present"] = loose_uf.is_file()

    # 1. app.asar — exact nested path check for resources/umber-finch.bin
    app_asar = res_dir / "app.asar"
    if app_asar.is_file():
        info = parse_asar_header(app_asar)
        if info.error:
            umber["asar_parse_error"] = info.error
        else:
            entry = info.entries.get("resources/umber-finch.bin")
            if entry is None:
                # Also check any exact basename match in ASAR tree
                for rel, ent in info.entries.items():
                    if rel.rsplit("/", 1)[-1] == "umber-finch.bin":
                        entry = ent
                        break
            if entry is not None:
                umber["asar_packed_binary_present"] = not entry.unpacked
                umber["asar_entry_unpacked"] = entry.unpacked
                umber["asar_binary_size_bytes"] = entry.size
                umber["verdict"] = "shipped"
            elif umber["loose_binary_present"]:
                umber["verdict"] = "shipped"
            else:
                umber["verdict"] = "not-observed-in-retained-window"
    elif umber["loose_binary_present"]:
        umber["verdict"] = "shipped"

    # 2. ion-dist.asar — check for bundled Glistening Summit collector chunk (ce8f0d266-*.js)
    ion_asar = res_dir / "ion-dist.asar"
    if ion_asar.is_file():
        gs_bundle["ion_dist_present"] = True
        ion_info = parse_asar_header(ion_asar)
        if ion_info.error:
            gs_bundle["asar_parse_error"] = ion_info.error
        else:
            for rel, ent in sorted(ion_info.entries.items()):
                base = rel.rsplit("/", 1)[-1]
                if base.startswith("ce8f0d266-") and base.endswith(".js"):
                    data, verified = read_asar_entry(ion_asar, ion_info, ent)
                    markers = {}
                    if data is not None:
                        markers = {
                            "SendBrowserReport": data.count(b"SendBrowserReport"),
                            "browser_report": data.count(b"browser_report"),
                            "device_check_token": data.count(b"device_check_token"),
                            "cai_glistening_summit_storage_keys": (
                                b"cai_glistening_summit.next" in data
                                or b"cai_glistening_summit.last" in data
                            ),
                        }
                    gs_bundle["bundled_collector_entries"].append({
                        "asar_path": rel,
                        "size_bytes": ent.size,
                        "unpacked": ent.unpacked,
                        "sha256_verified": verified,
                        "markers": markers,
                    })

    return umber, gs_bundle


def _check_auxiliary(app_bundle: Path | None, app_support: Path | None) -> dict[str, Any]:
    """Inventory auxiliary artifacts (presence and file counts only — no content/IDs)."""
    aux: dict[str, Any] = {
        "app_support_files": {},
        "app_support_dirs_file_counts": {},
        "app_bundle_extras": {},
    }
    if app_support is not None:
        for fname in ("ant-did", "ant-device-registry.json", "Network/Cookies"):
            p = app_support / fname
            aux["app_support_files"][fname] = {
                "present": p.is_file(),
                "size_bytes": p.stat().st_size if p.is_file() else 0,
            }
        for dname in ("IndexedDB", "Code Cache", "Service Worker", "Crashpad", "sentry"):
            p = app_support / dname
            if p.is_dir():
                cnt = sum(1 for f in p.rglob("*") if f.is_file() and not f.is_symlink())
                aux["app_support_dirs_file_counts"][dname] = cnt
            else:
                aux["app_support_dirs_file_counts"][dname] = 0

    if app_bundle is not None:
        res = app_bundle / "Contents/Resources"
        smol = res / "smol-bin.arm64.img"
        aux["app_bundle_extras"]["smol-bin.arm64.img"] = {
            "present": smol.is_file(),
            "size_bytes": smol.stat().st_size if smol.is_file() else 0,
        }
        unpacked = res / "app.asar.unpacked"
        if unpacked.is_dir():
            native_nodes = sorted(
                str(f.relative_to(unpacked))
                for f in unpacked.rglob("*")
                if f.is_file() and f.suffix in (".node", ".dylib")
            )
            aux["app_bundle_extras"]["unpacked_native_binaries"] = native_nodes
        else:
            aux["app_bundle_extras"]["unpacked_native_binaries"] = []

    return aux


def run_scan(
    home: Path | None = None,
    app_bundle: Path | None = None,
    app_support: Path | None = None,
    logs_dir: Path | None = None,
    shipit_dir: Path | None = None,
) -> dict[str, Any]:
    """Run a complete read-only local scan and return a strictly redacted report dict."""
    h = home or Path.home()
    disc: DiscoveryResult = discover_macos_paths(
        home=h,
        app_bundle=app_bundle,
        app_support=app_support,
        logs_dir=logs_dir,
        shipit_dir=shipit_dir,
    )

    installed_version = _read_installed_version(disc.app_bundle)
    codecs = codec_capabilities()
    log_cov = _scan_logs(disc.logs_dir, disc.shipit_dir)
    umber_info, gs_bundle = _check_asars(disc.app_bundle)
    aux_info = _check_auxiliary(disc.app_bundle, disc.app_support)

    # Umber Finch state files check (filename presence only)
    umber_state_files = 0
    if disc.app_support is not None:
        umber_state_files = sum(
            1 for p in disc.app_support.glob("umber-finch*.json") if p.is_file()
        )

    # LevelDB Snappy-decompressed check for Local Storage & Session Storage
    ldb_terms = [
        b"cai_glistening_summit.next",
        b"cai_glistening_summit.last",
        b"cai_glistening_summit",
        b"umber-finch",
        b"umber_finch",
        b"disableEssentialTelemetry",
    ]
    local_storage_res = (
        scan_leveldb_dir(disc.app_support / "Local Storage/leveldb", ldb_terms)
        if disc.app_support is not None
        else scan_leveldb_dir(Path("/nonexistent"), ldb_terms)
    )
    session_storage_res = (
        scan_leveldb_dir(disc.app_support / "Session Storage", ldb_terms)
        if disc.app_support is not None
        else scan_leveldb_dir(Path("/nonexistent"), ldb_terms)
    )

    # Chromium Simple Cache inspection (HTTP caches separated from Shared Dictionary)
    cache_coverage_list: list[dict[str, Any]] = []
    raw_beacons: list[dict[str, Any]] = []
    sift_scripts: list[dict[str, Any]] = []
    gs_flag_only_count = 0
    gs_loader_count = 0
    gs_discovered_lazy_chunks: set[str] = set()
    http_cache_urls: list[str] = []

    total_unsupported_codecs = 0
    total_decode_errors = 0

    for loc in disc.cache_locations:
        loc_cov: dict[str, Any] = {
            "path": loc.display_path,
            "kind": loc.kind,
            "entries_found": 0,
            "entries_parsed": 0,
            "parse_errors": {},
            "external_stream2_entries": 0,
            "encodings": {},
            "decode_statuses": {},
            "earliest_mtime_utc": None,
            "latest_mtime_utc": None,
        }
        parse_errs: Counter[str] = Counter()
        enc_counts: Counter[str] = Counter()
        dec_counts: Counter[str] = Counter()
        mtimes: list[str] = []

        try:
            files = sorted(loc.path.glob("*_0"))
        except OSError:
            loc_cov["parse_errors"] = {"PermissionOrIOError": 1}
            cache_coverage_list.append(loc_cov)
            continue

        loc_cov["entries_found"] = len(files)

        for fp in files:
            entry = parse_simple_cache_file(fp)
            if entry.parse_error:
                parse_errs[entry.parse_error] += 1
                continue
            loc_cov["entries_parsed"] += 1
            if entry.mtime_utc:
                mtimes.append(entry.mtime_utc)
            if entry.has_external_stream2:
                loc_cov["external_stream2_entries"] += 1

            # Only treat HTTP/partition caches as network observations (not Shared Dictionary)
            if loc.kind == "shared_dictionary":
                continue

            if not entry.url:
                continue
            http_cache_urls.append(entry.url)
            pu = urlparse(entry.url)
            enc = (entry.headers.get("content-encoding") or "identity").strip().lower()
            enc_counts[enc] += 1

            # 1) Sift tracking pixel beacons: exact HTTPS host + /images/*.gif + cached 2xx status
            if pu.scheme == "https" and pu.hostname == "s-cdn.anthropic.com":
                if pu.path.startswith("/images/") and pu.path.endswith(".gif"):
                    if entry.status_code is not None and 200 <= entry.status_code < 300:
                        is_1x1, dims = validate_gif_1x1(entry.stream1_body)
                        q_pairs = parse_qsl(pu.query, keep_blank_values=True)
                        key_counts = Counter(k for k, _ in q_pairs)
                        dup_keys = sorted(k for k, c in key_counts.items() if c > 1)
                        blank_keys = sorted(k for k, v in q_pairs if v == "")
                        q_map = dict(q_pairs)
                        ua = q_map.get("ua", "")
                        m_ver = _CLAUDE_UA_RE.search(ua)
                        raw_beacons.append({
                            "timestamp_utc": _parse_http_date_utc(entry.headers.get("date", "")) or entry.mtime_utc,
                            "mtime_utc": entry.mtime_utc,
                            "http_protocol": entry.http_protocol,
                            "status_code": entry.status_code,
                            "content_type": entry.headers.get("content-type", ""),
                            "body_bytes": len(entry.stream1_body),
                            "valid_gif_1x1": is_1x1,
                            "gif_dimensions": list(dims) if dims else None,
                            "claude_build": m_ver.group(1) if m_ver else "unknown",
                            "param_count": len(q_pairs),
                            "distinct_param_count": len(key_counts),
                            "duplicate_param_keys": dup_keys,
                            "blank_param_keys": blank_keys,
                            "tls_sift_science_cert": entry.tls_has_sift_science,
                            "tls_hexagon_cdn_cert": entry.tls_has_hexagon_cdn,
                            # Raw map stays in memory only — stripped before returning!
                            "_params": q_map,
                        })
                elif (pu.path.startswith("/js/") or pu.path == "/s.js") and pu.path.endswith(".js"):
                    dec = decode_body(entry.stream1_body, enc)
                    dec_counts[dec.status] += 1
                    body_bytes = dec.data or b""
                    sift_scripts.append({
                        "path": pu.path,
                        "status_code": entry.status_code,
                        "mtime_utc": entry.mtime_utc,
                        "encoding": enc,
                        "decode_status": dec.status,
                        "decoded_bytes": len(body_bytes) if dec.data is not None else None,
                        "tls_sift_science_cert": entry.tls_has_sift_science,
                        "tls_hexagon_cdn_cert": entry.tls_has_hexagon_cdn,
                        "has_sift_marker": (b"Sift" in body_bytes or b"_setAccount" in body_bytes),
                        "has_offline_audio_ctx": b"OfflineAudioContext" in body_bytes,
                        "has_webgl": b"webgl" in body_bytes.lower(),
                        "has_canvas": b"canvas" in body_bytes.lower(),
                    })
                    continue

            # 2) Decode JS/JSON/HTML payloads for Glistening Summit loader discovery
            ctype = (entry.headers.get("content-type") or "").lower()
            is_text_asset = (
                any(t in ctype for t in ("javascript", "ecmascript", "json", "html"))
                or pu.path.endswith((".js", ".mjs"))
            )
            if is_text_asset and entry.stream1_body:
                dec = decode_body(entry.stream1_body, enc)
                dec_counts[dec.status] += 1
                if dec.status == "unsupported_codec":
                    total_unsupported_codecs += 1
                elif dec.status in ("decode_error", "size_cap_exceeded"):
                    total_decode_errors += 1
                if dec.data:
                    has_flag = b"cai_glistening_summit" in dec.data
                    has_loader = b"unnamed_glistening_summit" in dec.data and b"SendBrowserReport" in dec.data
                    if has_loader:
                        gs_loader_count += 1
                        idx = dec.data.find(b"unnamed_glistening_summit")
                        window = dec.data[max(0, idx - 64) : min(len(dec.data), idx + 320)]
                        for m_imp in _LAZY_IMPORT_RE.finditer(window):
                            gs_discovered_lazy_chunks.add(m_imp.group(1).decode("ascii", "ignore"))
                    elif has_flag:
                        gs_flag_only_count += 1

        if mtimes:
            mtimes.sort()
            loc_cov["earliest_mtime_utc"] = mtimes[0]
            loc_cov["latest_mtime_utc"] = mtimes[-1]
        loc_cov["parse_errors"] = dict(sorted(parse_errs.items()))
        loc_cov["encodings"] = dict(sorted(enc_counts.items()))
        loc_cov["decode_statuses"] = dict(sorted(dec_counts.items()))
        cache_coverage_list.append(loc_cov)

    # Check if any dynamically discovered Glistening Summit lazy chunk appears in HTTP cache URLs
    gs_lazy_chunks_fetched = sorted({
        chunk
        for chunk in gs_discovered_lazy_chunks
        if any(chunk in url for url in http_cache_urls)
    })

    # Process Sift beacons chronologically with strict in-memory redaction
    raw_beacons.sort(key=lambda r: (r["timestamp_utc"], r["mtime_utc"]))
    sess_lbl = ChronologicalLabeler("S")
    fad_lbl = ChronologicalLabeler("fad#")
    fvch_lbl = ChronologicalLabeler("fvch#")
    cf_lbl = ChronologicalLabeler("cf#")
    ui_lbl = ChronologicalLabeler("ui#")
    uu_lbl = ChronologicalLabeler("uu#")

    redacted_beacons: list[dict[str, Any]] = []
    build_counts: Counter[str] = Counter()
    resolutions: set[str] = set()
    url_path_categories: Counter[str] = Counter()
    beacons_with_chat_url = 0
    beacons_with_non_generic_title = 0
    beacons_with_sift_cert = 0
    beacons_with_hexagon_cert = 0
    by_session: dict[str, dict[str, Any]] = {}

    for b in raw_beacons:
        pm = b["_params"]
        s_tag = sess_lbl.label(pm.get("S")) or "missing"
        f_tag = fad_lbl.label(pm.get("fad"))
        g_tag = fvch_lbl.label(pm.get("fvch"))
        c_tag = cf_lbl.label(pm.get("cf"))
        u_tag = ui_lbl.label(pm.get("ui"))
        uu_tag = uu_lbl.label(pm.get("uu"))

        sw, sh = pm.get("sw"), pm.get("sh")
        res_str = f"{sw}x{sh}" if sw and sh else None
        if res_str:
            resolutions.add(res_str)
        build_counts[b["claude_build"]] += 1

        u_cat, has_chat_path = _classify_page_url_path(pm.get("u"))
        url_path_categories[u_cat] += 1
        if has_chat_path:
            beacons_with_chat_url += 1

        t_val = pm.get("t")
        t_is_generic = (t_val is None) or (t_val.strip() in _GENERIC_TITLES)
        if not t_is_generic:
            beacons_with_non_generic_title += 1
        if b["tls_sift_science_cert"]:
            beacons_with_sift_cert += 1
        if b["tls_hexagon_cdn_cert"]:
            beacons_with_hexagon_cert += 1

        entry_out = {
            "timestamp_utc": b["timestamp_utc"],
            "http_protocol": b["http_protocol"],
            "status_code": b["status_code"],
            "valid_gif_1x1": b["valid_gif_1x1"],
            "body_bytes": b["body_bytes"],
            "claude_build": b["claude_build"],
            "param_count": b["param_count"],
            "distinct_param_count": b["distinct_param_count"],
            "duplicate_param_keys": b["duplicate_param_keys"],
            "blank_param_keys": b["blank_param_keys"],
            "tls_sift_science_cert": b["tls_sift_science_cert"],
            "tls_hexagon_cdn_cert": b["tls_hexagon_cdn_cert"],
            "page_context": {
                "url_path_category": u_cat,
                "url_has_chat_path": has_chat_path,
                "title_is_generic": t_is_generic,
                "title_length": len(t_val) if t_val else 0,
            },
            "session_label": s_tag,
            "screen": res_str,
            "cpu_cores_fhc": pm.get("fhc"),
            "memory_gb_fdm": pm.get("fdm"),
            "tz_offset_to": pm.get("to"),
            "sift_version_v": pm.get("v"),
            "redacted_fields": {
                "fad": {"label": f_tag, "length": len(pm.get("fad", "")) if pm.get("fad") else 0},
                "fvch": {"label": g_tag, "length": len(pm.get("fvch", "")) if pm.get("fvch") else 0},
                "cf": {"label": c_tag, "length": len(pm.get("cf", "")) if pm.get("cf") else 0},
                "ui": {"label": u_tag, "length": len(pm.get("ui", "")) if pm.get("ui") else 0},
                "uu": {"label": uu_tag, "length": len(pm.get("uu", "")) if pm.get("uu") else 0},
            },
        }
        redacted_beacons.append(entry_out)

        grp = by_session.setdefault(
            s_tag,
            {"beacon_count": 0, "builds": set(), "fad_labels": set(), "fvch_labels": set()},
        )
        grp["beacon_count"] += 1
        grp["builds"].add(b["claude_build"])
        if f_tag:
            grp["fad_labels"].add(f_tag)
        if g_tag:
            grp["fvch_labels"].add(g_tag)

    # Compute exact constant vs varying fields across all beacons
    constant_fields: list[str] = []
    varying_fields: dict[str, int] = {}
    if raw_beacons:
        all_keys = sorted({k for r in raw_beacons for k in r["_params"].keys()})
        for k in all_keys:
            vals = {r["_params"].get(k) for r in raw_beacons}
            if len(vals) == 1:
                constant_fields.append(k)
            else:
                varying_fields[k] = len(vals)

    session_summary = {
        k: {
            "beacon_count": v["beacon_count"],
            "builds": sorted(v["builds"]),
            "unique_fad": len(v["fad_labels"]),
            "unique_fvch": len(v["fvch_labels"]),
        }
        for k, v in sorted(by_session.items())
    }

    if not disc.cache_locations and disc.app_support is None:
        sift_verdict = "environment-not-found"
    elif redacted_beacons:
        sift_verdict = "sent-confirmed"
    elif sift_scripts:
        sift_verdict = "fetched"
    else:
        sift_verdict = "not-observed-in-retained-window"

    if not gs_bundle["ion_dist_present"] and not disc.cache_locations:
        gs_verdict = "environment-not-found"
    elif gs_bundle["bundled_collector_entries"] or gs_loader_count > 0:
        gs_verdict = "shipped"
    else:
        gs_verdict = "not-observed-in-retained-window"

    # Completeness status
    if disc.app_bundle is None and disc.app_support is None:
        completeness = "failed"
    elif disc.missing_paths or total_unsupported_codecs > 0 or total_decode_errors > 0:
        completeness = "partial"
    else:
        completeness = "complete"

    limitations = [
        "HTTP cache reflects only retained GET entries within the observed window; evicted records and uncached POST requests are not visible.",
        "Glistening Summit ships inside ion-dist.asar and can load locally without an HTTP fetch; execution cannot be ruled out from HTTP cache or compacted LevelDB alone.",
        "Umber Finch logs '[umber-finch]' on error paths ('not sent') and posts to device_check_token; zero log hits do not prove non-execution.",
    ]
    if total_unsupported_codecs > 0:
        limitations.append(
            f"{total_unsupported_codecs} text/JS cache bodies used codecs unavailable to this Python environment (e.g. dcz, zstd, or br without brotli) and were not searched."
        )

    return {
        "scanner": {
            "name": "ant-scan",
            "version": __version__,
            "schema_version": SCHEMA_VERSION,
            "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "completeness": completeness,
            "codecs": codecs,
        },
        "environment": {
            "app_bundle_path": scrub_home_path(disc.app_bundle, h) if disc.app_bundle else None,
            "installed_version": installed_version,
            "app_support_path": scrub_home_path(disc.app_support, h) if disc.app_support else None,
            "duplicate_cache_aliases_skipped": disc.duplicate_aliases_skipped,
            "missing_paths": disc.missing_paths,
        },
        "coverage": {
            "caches": cache_coverage_list,
            "logs": log_cov,
            "leveldb_storage": {
                "local_storage": {
                    "present": local_storage_res.present,
                    "files_scanned": local_storage_res.files_scanned,
                    "sstable_blocks_read": local_storage_res.sstable_blocks_read,
                    "block_decode_errors": local_storage_res.block_decode_errors,
                    "term_hits": local_storage_res.term_hits,
                },
                "session_storage": {
                    "present": session_storage_res.present,
                    "files_scanned": session_storage_res.files_scanned,
                    "sstable_blocks_read": session_storage_res.sstable_blocks_read,
                    "block_decode_errors": session_storage_res.block_decode_errors,
                    "term_hits": session_storage_res.term_hits,
                },
            },
        },
        "findings": {
            "sift": {
                "verdict": sift_verdict,
                "confirmed_beacon_count": len(redacted_beacons),
                "cached_scripts": sift_scripts,
                "observed_builds": dict(sorted(build_counts.items())),
                "unique_counts": {
                    "sessions_S": sess_lbl.unique_count,
                    "audio_measurement_fad": fad_lbl.unique_count,
                    "webgl_hash_fvch": fvch_lbl.unique_count,
                    "canvas_cf": cf_lbl.unique_count,
                    "user_id_ui": ui_lbl.unique_count,
                    "cookie_uuid_uu": uu_lbl.unique_count,
                    "screen_resolutions": len(resolutions),
                },
                "persistence_summary": {
                    "all_beacons_same_fad": len(redacted_beacons) > 0 and fad_lbl.unique_count == 1,
                    "all_beacons_same_fvch": len(redacted_beacons) > 0 and fvch_lbl.unique_count == 1,
                    "all_beacons_same_cf": len(redacted_beacons) > 0 and cf_lbl.unique_count == 1,
                    "constant_field_count": len(constant_fields),
                    "varying_field_count": len(varying_fields),
                    "constant_fields": constant_fields,
                    "varying_fields": varying_fields,
                },
                "tls_and_page_context": {
                    "beacons_with_sift_science_tls_cert": beacons_with_sift_cert,
                    "beacons_with_hexagon_cdn_tls_cert": beacons_with_hexagon_cert,
                    "scripts_with_sift_science_tls_cert": sum(
                        1 for s in sift_scripts if s.get("tls_sift_science_cert")
                    ),
                    "beacons_with_chat_url_path": beacons_with_chat_url,
                    "beacons_with_non_generic_title": beacons_with_non_generic_title,
                    "observed_url_path_categories": dict(sorted(url_path_categories.items())),
                },
                "by_session": session_summary,
                "beacons": redacted_beacons,
            },
            "glistening_summit": {
                "verdict": gs_verdict,
                "execution_status": "unresolved",
                "bundled_in_ion_dist": gs_bundle,
                "http_cache_flag_only_bundles": gs_flag_only_count,
                "http_cache_loader_bundles": gs_loader_count,
                "discovered_lazy_chunk_targets": sorted(gs_discovered_lazy_chunks),
                "lazy_chunks_found_in_http_cache": gs_lazy_chunks_fetched,
                "leveldb_storage_key_hits": {
                    "local_storage": local_storage_res.term_hits.get("cai_glistening_summit.next", 0)
                    + local_storage_res.term_hits.get("cai_glistening_summit.last", 0),
                    "session_storage": session_storage_res.term_hits.get("cai_glistening_summit.next", 0)
                    + session_storage_res.term_hits.get("cai_glistening_summit.last", 0),
                },
            },
            "umber_finch": {
                **umber_info,
                "execution_status": "unresolved",
                "top_level_state_file_count": umber_state_files,
                "retained_log_line_hits": log_cov["indicator_line_counts"]["umber_finch"],
                "device_check_token_log_hits": log_cov["indicator_line_counts"]["device_check_token"],
            },
            "auxiliary_inventory": aux_info,
        },
        "limitations": limitations,
    }
