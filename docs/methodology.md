# Methodology & Limitations

## Verdict Vocabulary

`ant-scan` intentionally avoids labels like "clean", "dormant", or "not run":

- `sent-confirmed`: Retained HTTP cache contains a validated `2xx` response to the target HTTPS endpoint with a valid 1×1 GIF payload.
- `fetched`: Target script or chunk appeared in retained HTTP cache without a confirmed beacon response.
- `shipped`: Code or binary is present inside `/Applications/Claude.app` (loose or packed in `app.asar` / `ion-dist.asar`).
- `not-observed-in-retained-window`: No evidence found within the inspected retention window and supported codecs.
- `environment-not-found`: Expected Claude Desktop directory or app bundle was missing.
- `unresolved`: Local read-only inspection cannot conclusively prove or disprove execution.

## Binary Formats Parsed

### 1. Chromium Simple Cache (`*_0`)
Parsed backwards from the 24-byte `SimpleFileEOF` trailer (`0xf4fa6f45970d41d8`):
- Checks `FLAG_HAS_KEY_SHA256` (`flags & 2`) and accounts for the 32-byte key digest immediately preceding the final EOF record.
- Verifies CRC32 when `FLAG_HAS_CRC32` is set.
- Parses Stream 0 HTTP status line and headers independently of wire protocol (`HTTP/1.0`, `HTTP/1.1`, `HTTP/2`, `HTTP/3`).
- Inspects Stream 0's serialized `HttpResponseInfo` TLS certificate chain (never Stream 1 body) for `Sift Science` / `hexagon-cdn` markers confirming first-party CNAME cloaking (`s-cdn.anthropic.com` → Sift Science).
- Classifies each beacon's `u=` URL path into allowlisted categories (`new`, `chat`, `root`, `recents`, `projects`, `settings`, `auth`, `other`) and checks whether `t=` is a generic title (`New session - Claude`, `Claude`, etc.) vs. a non-generic conversation title—emitting counts and booleans only, never raw titles or `/chat/<uuid>` values.
- Validates Stream 1 bounds and 1×1 `GIF89a`/`GIF87a` header dimensions.
- Deduplicates `Cache` and `Cache.noindex` by `(st_dev, st_ino)` and separates `Shared Dictionary/cache` from HTTP response caches.

### 2. Electron ASAR (`app.asar`, `ion-dist.asar`)
Reads only the bounded pickle header (capped at 32 MiB) to walk the nested file tree, validate numeric offsets/sizes against archive length, and distinguish packed vs. unpacked entries. Individual entries (such as `assets/v1/ce8f0d266-*.js`) are read with bounded seeks and checked against the archive's SHA-256 integrity hash when present.

### 3. LevelDB SSTables (`.ldb`/`.sst`)
Reads immutable SSTable footers (`0xdb4775248b80fb57`), index blocks, and Snappy-compressed data blocks directly in pure Python so live Chromium storage directories are never locked or mutated.

## Known Blind Spots

1. **Retention & eviction:** HTTP cache only reflects entries still on disk. Absence before the earliest cache timestamp proves nothing about earlier sessions.
2. **POST requests:** `device_check_token` and Glistening Summit browser reports use POST requests, which do not appear in Chromium's GET HTTP cache.
3. **Bundled Glistening Summit collector:** `ion-dist.asar` bundles `assets/v1/ce8f0d266-*.js` locally, so Electron can dynamically import it without an HTTP request.
4. **Error-only Umber Finch logging:** `[umber-finch]` log lines in `app.asar` occur on the failure path (`not sent`). Zero log lines do not prove it never succeeded.
5. **Unsupported codecs:** Dictionary-compressed zstd (`dcz`, RFC 9842) and missing optional codecs (`brotli`, `zstd` on Python <3.14) are counted explicitly in `coverage.caches[*].decode_statuses`.
6. **Subprocessor disclosure:** Anthropic lists Sift at `https://trust.anthropic.com/subprocessors` for fraud and abuse detection. `ant-scan` reports local technical artifacts only.
