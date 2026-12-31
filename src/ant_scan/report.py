"""Human-readable terminal formatter and longitudinal snapshot diffing."""

from __future__ import annotations

from typing import Any


def format_human_report(report: dict[str, Any]) -> str:
    lines: list[str] = []
    sc = report["scanner"]
    env = report["environment"]
    cov = report["coverage"]
    f = report["findings"]
    sift = f["sift"]
    gs = f["glistening_summit"]
    uf = f["umber_finch"]

    lines.append(f"ant-scan {sc['version']} (schema {sc['schema_version']}) — {sc['generated_at_utc']}")
    lines.append(f"Scan completeness: {sc['completeness']} | Installed Claude Desktop: {env['installed_version'] or 'not found'}")
    lines.append("")

    # 1. Coverage block (explicitly shows what could and could not be inspected)
    lines.append("COVERAGE")
    if env["duplicate_cache_aliases_skipped"]:
        lines.append(f"  Deduplicated cache aliases: {', '.join(env['duplicate_cache_aliases_skipped'])}")
    for c in cov["caches"]:
        win = (
            f"{c['earliest_mtime_utc']} -> {c['latest_mtime_utc']}"
            if c["earliest_mtime_utc"]
            else "empty"
        )
        enc_str = ", ".join(f"{k}={v}" for k, v in c["encodings"].items()) or "none"
        lines.append(
            f"  [{c['kind']}] {c['path']}: {c['entries_parsed']}/{c['entries_found']} parsed | window={win}"
        )
        if c["kind"] != "shared_dictionary":
            lines.append(f"    encodings: {enc_str}")
            if c["decode_statuses"]:
                dec_str = ", ".join(f"{k}={v}" for k, v in c["decode_statuses"].items())
                lines.append(f"    text decode: {dec_str}")
    lg = cov["logs"]
    lines.append(
        f"  [logs] {lg['files_scanned']} files | window={lg['earliest_timestamp'] or 'none'} -> {lg['latest_timestamp'] or 'none'}"
    )
    if lg["observed_app_versions"]:
        lines.append(f"    observed builds in main*.log: {', '.join(lg['observed_app_versions'])}")
    ls_cov = cov["leveldb_storage"]["local_storage"]
    ss_cov = cov["leveldb_storage"]["session_storage"]
    lines.append(
        f"  [leveldb] Local Storage: {ls_cov['sstable_blocks_read']} SSTable blocks | Session Storage: {ss_cov['sstable_blocks_read']} SSTable blocks"
    )
    lines.append("")

    # 2. Sift
    lines.append(f"1. SIFT FINGERPRINTING — verdict: {sift['verdict']}")
    u = sift["unique_counts"]
    p = sift["persistence_summary"]
    lines.append(
        f"  Confirmed 2xx 1x1 GIF beacons: {sift['confirmed_beacon_count']} | "
        f"Builds: {len(sift['observed_builds'])} | Sessions(S): {u['sessions_S']} | "
        f"Resolutions: {u['screen_resolutions']}"
    )
    lines.append(
        f"  Unique values: fad(audio)={u['audio_measurement_fad']}, fvch(webgl)={u['webgl_hash_fvch']}, "
        f"cf(canvas)={u['canvas_cf']}, ui={u['user_id_ui']}, uu={u['cookie_uuid_uu']}"
    )
    if sift["confirmed_beacon_count"] > 0:
        tp = sift.get("tls_and_page_context", {})
        n_b = sift["confirmed_beacon_count"]
        cats = ", ".join(f"{k}={v}" for k, v in tp.get("observed_url_path_categories", {}).items()) or "none"
        lines.append(
            f"  TLS cert chain (Stream 0): Sift Science={tp.get('beacons_with_sift_science_tls_cert', 0)}/{n_b}, "
            f"hexagon-cdn={tp.get('beacons_with_hexagon_cdn_tls_cert', 0)}/{n_b}"
        )
        lines.append(
            f"  Page context (u/t): /chat/ URLs={tp.get('beacons_with_chat_url_path', 0)}/{n_b}, "
            f"non-generic titles={tp.get('beacons_with_non_generic_title', 0)}/{n_b} (paths: {cats})"
        )
        lines.append(
            f"  Field stability across beacons: {p['constant_field_count']} constant, {p['varying_field_count']} varying"
        )
        for idx, b in enumerate(sift["beacons"], 1):
            lines.append(
                f"    [{idx}] {b['timestamp_utc']} | HTTP/{b['http_protocol']} {b['status_code']} | "
                f"build={b['claude_build']} | {b['session_label']} | {b['screen'] or '?'} | params={b['param_count']}"
            )
    if sift["cached_scripts"]:
        for s in sift["cached_scripts"]:
            lines.append(
                f"  Cached script: {s['path']} ({s['decoded_bytes']}B, HTTP {s['status_code']}, "
                f"OfflineAudioContext={s['has_offline_audio_ctx']}, WebGL={s['has_webgl']})"
            )
    lines.append("")

    # 3. Glistening Summit
    lines.append(
        f"2. GLISTENING SUMMIT — verdict: {gs['verdict']} (execution: {gs['execution_status']})"
    )
    bundled = gs["bundled_in_ion_dist"]["bundled_collector_entries"]
    lines.append(f"  Bundled collector in ion-dist.asar: {len(bundled)}")
    for ent in bundled:
        lines.append(
            f"    {ent['asar_path']} ({ent['size_bytes']}B, sha256_verified={ent['sha256_verified']}, "
            f"SendBrowserReport={ent['markers'].get('SendBrowserReport', 0)})"
        )
    lines.append(
        f"  HTTP cache: {gs['http_cache_loader_bundles']} loader bundles, "
        f"{gs['http_cache_flag_only_bundles']} flag-only bundles, "
        f"{len(gs['lazy_chunks_found_in_http_cache'])}/{len(gs['discovered_lazy_chunk_targets'])} lazy chunks cached"
    )
    lines.append(
        f"  LevelDB storage key hits (cai_glistening_summit.next/.last): "
        f"Local={gs['leveldb_storage_key_hits']['local_storage']}, "
        f"Session={gs['leveldb_storage_key_hits']['session_storage']}"
    )
    lines.append("")

    # 4. Umber Finch
    lines.append(
        f"3. UMBER FINCH — verdict: {uf['verdict']} (execution: {uf['execution_status']})"
    )
    lines.append(
        f"  Loose Contents/Resources/umber-finch.bin: {uf['loose_binary_present']} | "
        f"Packed inside app.asar: {uf['asar_packed_binary_present']} "
        f"({uf['asar_binary_size_bytes'] or 0}B)"
    )
    lines.append(
        f"  Top-level umber-finch*.json state files: {uf['top_level_state_file_count']} | "
        f"Retained log hits: {uf['retained_log_line_hits']}"
    )
    lines.append("")

    # 5. Limitations
    lines.append("LIMITATIONS")
    for lim in report["limitations"]:
        lines.append(f"  - {lim}")

    return "\n".join(lines)


def diff_snapshots(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Compare two redacted scan snapshots without overclaiming newly retained = newly initiated."""
    old_sift = old.get("findings", {}).get("sift", {})
    new_sift = new.get("findings", {}).get("sift", {})

    old_ts = {b.get("timestamp_utc") for b in old_sift.get("beacons", [])}
    new_ts = {b.get("timestamp_utc") for b in new_sift.get("beacons", [])}

    return {
        "old_generated_at_utc": old.get("scanner", {}).get("generated_at_utc"),
        "new_generated_at_utc": new.get("scanner", {}).get("generated_at_utc"),
        "installed_version_change": {
            "old": old.get("environment", {}).get("installed_version"),
            "new": new.get("environment", {}).get("installed_version"),
        },
        "sift": {
            "verdict_change": {"old": old_sift.get("verdict"), "new": new_sift.get("verdict")},
            "beacon_count_delta": (
                new_sift.get("confirmed_beacon_count", 0) - old_sift.get("confirmed_beacon_count", 0)
            ),
            "chat_url_beacon_delta": (
                new_sift.get("tls_and_page_context", {}).get("beacons_with_chat_url_path", 0)
                - old_sift.get("tls_and_page_context", {}).get("beacons_with_chat_url_path", 0)
            ),
            "non_generic_title_beacon_delta": (
                new_sift.get("tls_and_page_context", {}).get("beacons_with_non_generic_title", 0)
                - old_sift.get("tls_and_page_context", {}).get("beacons_with_non_generic_title", 0)
            ),
            "newly_retained_timestamps_utc": sorted(t for t in (new_ts - old_ts) if t),
            "evicted_or_absent_timestamps_utc": sorted(t for t in (old_ts - new_ts) if t),
        },
        "glistening_summit": {
            "verdict_change": {
                "old": old.get("findings", {}).get("glistening_summit", {}).get("verdict"),
                "new": new.get("findings", {}).get("glistening_summit", {}).get("verdict"),
            },
            "bundled_count_delta": (
                len(new.get("findings", {}).get("glistening_summit", {}).get("bundled_in_ion_dist", {}).get("bundled_collector_entries", []))
                - len(old.get("findings", {}).get("glistening_summit", {}).get("bundled_in_ion_dist", {}).get("bundled_collector_entries", []))
            ),
        },
        "umber_finch": {
            "verdict_change": {
                "old": old.get("findings", {}).get("umber_finch", {}).get("verdict"),
                "new": new.get("findings", {}).get("umber_finch", {}).get("verdict"),
            },
            "packed_in_asar_change": {
                "old": old.get("findings", {}).get("umber_finch", {}).get("asar_packed_binary_present"),
                "new": new.get("findings", {}).get("umber_finch", {}).get("asar_packed_binary_present"),
            },
        },
        "note": "Cache timestamp changes reflect retained cache membership, not guaranteed proof of newly initiated network requests.",
    }
