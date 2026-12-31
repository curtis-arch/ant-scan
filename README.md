# ant-scan

Read-only macOS scanner for inspecting local Claude Desktop app bundles, logs, LevelDB storage, and Chromium Simple Cache for three distinct telemetry/fingerprinting mechanisms:

1. **Sift fingerprinting** (`s-cdn.anthropic.com/js/s-122.js` and `/images/*.gif` beacons)
2. **Glistening Summit** (`cai_glistening_summit` / `SendBrowserReport` in `ion-dist.asar` and cached JS bundles)
3. **Umber Finch** (`resources/umber-finch.bin` packed in `app.asar`, state files, and logs)

No network requests. No file writes. No raw identifiers, UUIDs, cookies, or fingerprint values printed to stdout or JSON.

## Install & Run

Requires Python 3.11+. Optional `brotli` improves JS cache coverage for Brotli-encoded assets (`zstd` uses Python 3.14+ `compression.zstd` or `zstandard` when installed; unavailable codecs are reported explicitly in the coverage block).

**Quit Claude Desktop before scanning** so caches and LevelDB files are not mid-write.

```bash
git clone https://github.com/curtis-arch/ant-scan.git
cd ant-scan
python3 -m venv .venv && source .venv/bin/activate
pip install -e .              # stdlib-only core
# optional: pip install -e ".[brotli]"

ant-scan scan                 # human-readable redacted summary
ant-scan scan --json > scan-2026-12-30.json
ant-scan diff old.json new.json
```

## What It Checks (and What It Cannot Prove)

Every run prints a **coverage block** showing which directories, encodings, log ranges, and LevelDB blocks were inspected—and which codecs could not be decoded (`dcz`, unavailable `br`/`zstd`)—so an unobserved signal is never misread as proof of absence.

- **Sift (`sent-confirmed`):** Parses Chromium Simple Cache `*_0` files backwards from validated EOF records (handling `FLAG_HAS_KEY_SHA256`), validates cached `2xx` HTTP response headers independently of wire protocol (`HTTP/1.1`, `HTTP/2`, `HTTP/3`), checks 1×1 `GIF89a`/`GIF87a` bodies, verifies embedded `Sift Science` / `hexagon-cdn` TLS certificate chains in Stream 0 (confirming CNAME cloaking locally), checks whether `u=` / `t=` carried `/chat/<uuid>` URLs or non-generic conversation titles (counts only—never prints titles or chat UUIDs), and counts unique vs. constant query fields across chronological sessions (`S1..Sn`).
- **Glistening Summit (`shipped`, execution `unresolved`):** Inspects `ion-dist.asar` for bundled `assets/v1/ce8f0d266-*.js`, scans decoded HTTP cache bundles for dynamic imports, and reads LevelDB `.ldb`/`.sst` Snappy blocks (read-only, without opening a mutating DB handle) for `cai_glistening_summit.next`/`.last`. Because the collector ships inside `ion-dist.asar` and reports via POST, execution cannot be ruled out from HTTP cache alone.
- **Umber Finch (`shipped`, execution `unresolved`):** Parses the `app.asar` pickle header for `resources/umber-finch.bin` (which loose `ls` checks miss when packed) and counts top-level `umber-finch*.json` state files and retained log mentions. Because `[umber-finch]` logs only on the error path ("not sent"), zero log hits do not prove non-execution.

See [docs/methodology.md](docs/methodology.md), [docs/architecture.md](docs/architecture.md), and [PRIVACY.md](PRIVACY.md) for format details, telemetry gating findings, and redaction rules.

## Exit Codes

- `0` — scan ran (`complete` or `partial`; findings do not change the exit code)
- `2` — Claude Desktop environment not found

## Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
