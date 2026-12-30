"""macOS path discovery with filesystem-identity (st_dev, st_ino) deduplication."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .redact import scrub_home_path


@dataclass(frozen=True)
class CacheLocation:
    path: Path
    display_path: str
    kind: str  # "http_cache", "partition_cache", "shared_dictionary"


@dataclass
class DiscoveryResult:
    app_bundle: Path | None
    app_support: Path | None
    logs_dir: Path | None
    shipit_dir: Path | None
    cache_locations: list[CacheLocation] = field(default_factory=list)
    duplicate_aliases_skipped: list[str] = field(default_factory=list)
    missing_paths: list[str] = field(default_factory=list)


def _dir_identity(p: Path) -> tuple[int, int] | None:
    try:
        st = os.stat(p)  # follows symlinks so Cache -> Cache.noindex yields same inode
        return (st.st_dev, st.st_ino)
    except OSError:
        return None


def discover_macos_paths(
    home: Path | None = None,
    app_bundle: Path | None = None,
    app_support: Path | None = None,
    logs_dir: Path | None = None,
    shipit_dir: Path | None = None,
) -> DiscoveryResult:
    """Discover Claude Desktop locations on macOS without following outside mounts or modifying files."""
    h = home or Path.home()
    bundle = app_bundle if app_bundle is not None else Path("/Applications/Claude.app")
    support = app_support if app_support is not None else (h / "Library/Application Support/Claude")
    logs = logs_dir if logs_dir is not None else (h / "Library/Logs/Claude")
    shipit = shipit_dir if shipit_dir is not None else (
        h / "Library/Caches/com.anthropic.claudefordesktop.ShipIt"
    )

    missing: list[str] = []
    res_bundle = bundle if bundle.exists() and bundle.is_dir() else None
    if res_bundle is None:
        missing.append(scrub_home_path(bundle, h))

    res_support = support if support.exists() and support.is_dir() else None
    if res_support is None:
        missing.append(scrub_home_path(support, h))

    res_logs = logs if logs.exists() and logs.is_dir() else None
    if res_logs is None:
        missing.append(scrub_home_path(logs, h))

    res_shipit = shipit if shipit.exists() and shipit.is_dir() else None

    seen_inodes: set[tuple[int, int]] = set()
    locations: list[CacheLocation] = []
    skipped_aliases: list[str] = []

    def add_candidate(candidate: Path, kind: str) -> None:
        if not candidate.exists() or not candidate.is_dir():
            return
        ident = _dir_identity(candidate)
        if ident is None:
            return
        disp = scrub_home_path(candidate, h)
        if ident in seen_inodes:
            skipped_aliases.append(disp)
            return
        seen_inodes.add(ident)
        locations.append(CacheLocation(path=candidate, display_path=disp, kind=kind))

    if res_support is not None:
        # Check both Cache.noindex/Cache_Data and Cache/Cache_Data (often a symlink on macOS); dedupe by inode
        add_candidate(res_support / "Cache.noindex/Cache_Data", "http_cache")
        add_candidate(res_support / "Cache/Cache_Data", "http_cache")
        if not any(loc.kind == "http_cache" for loc in locations):
            add_candidate(res_support / "Cache.noindex", "http_cache")
            add_candidate(res_support / "Cache", "http_cache")

        # Separate Shared Dictionary from HTTP cache
        add_candidate(res_support / "Shared Dictionary/cache", "shared_dictionary")

        # Check Chromium Partitions (bounded depth)
        partitions = res_support / "Partitions"
        if partitions.exists() and partitions.is_dir():
            try:
                for child in sorted(partitions.iterdir()):
                    if child.is_dir() and not child.is_symlink():
                        add_candidate(child / "Cache.noindex/Cache_Data", "partition_cache")
                        add_candidate(child / "Cache/Cache_Data", "partition_cache")
            except OSError:
                pass

    return DiscoveryResult(
        app_bundle=res_bundle,
        app_support=res_support,
        logs_dir=res_logs,
        shipit_dir=res_shipit,
        cache_locations=locations,
        duplicate_aliases_skipped=skipped_aliases,
        missing_paths=missing,
    )
