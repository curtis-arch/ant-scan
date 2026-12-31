# Privacy & Redaction Policy

Raw Chromium cache entries for Sift beacons contain account identifiers (`ui`), cookie-backed UUIDs (`uu`), session IDs (`S`), audio/WebGL/canvas measurements (`fad`, `fvch`, `cf`), and request paths. **Never post raw Sift URLs or raw cache files publicly.**

## Guarantees in `ant-scan`

- **Read-only:** Never writes to Claude Desktop files, never opens SQLite/LevelDB databases with a mutating client, never launches Claude, and makes zero network calls.
- **In-memory redaction:** Raw values of `fad`, `fvch`, `cf`, `ui`, `uu`, `S`, `t` (page/chat titles), `u` (full URLs including `/chat/<uuid>`), and GIF filenames stay in memory only to compute within-run chronological labels (`S1..Sn`), safe allowlisted path categories (`new`, `chat`, `root`, etc.), string lengths, unique counts, and constant-vs-varying field counts.
- **No hashes of fingerprints:** Longitudinal diffs compare aggregate counts and timestamps, never salted or unsalted hashes of raw fingerprint values.
- **Path & error scrubbing:** Home directory prefixes are replaced with `~`. Exceptions emit class names only (never raw exception strings that might include paths or payloads).
- **Canary tested:** `tests/test_ant_scan.py` plants synthetic UUIDs, chat UUIDs, private chat titles, emails, usernames, session tokens, GIF filenames, and fingerprint strings into fixtures and asserts none appear in stdout or stderr.
