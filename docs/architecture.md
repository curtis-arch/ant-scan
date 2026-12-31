# Claude Desktop Local Architecture & Telemetry Gating (macOS v20.3155.1)

Clean-room summary of static observations from `/Applications/Claude.app` (v20.3155.1) using read-only ASAR inspection, `otool`/`file`, and `rea-agents` passive metadata checks. No proprietary code or binaries are included in this repository.

## 1. Managed Telemetry Toggles (`desktopManagedConfig`)

Both `disableEssentialTelemetry` and `disableNonessentialTelemetry` are enterprise managed configuration keys (Admin Console / MDM profile / GPO / `/etc/claude-desktop`). The app's managed-config schema notes that `disableEssentialTelemetry` can only be set via the Admin Console (not a consumer in-app toggle).

| Mechanism | Controlled by `disableEssentialTelemetry`? | Controlled by `disableNonessentialTelemetry`? | Notes |
|---|---|---|---|
| Crash reports (`/api/landfill/desktop/`) | Yes | No | Listed in `app.asar` managed endpoint table |
| Datadog RUM (`/api/v2/rum`) | Yes | No | Listed in `app.asar` managed endpoint table |
| Usage analytics (`/api/event_logging/`) | No | Yes | Listed in `app.asar` managed endpoint table |
| Umber Finch (`device_check_token`) | Yes | No | Also requires `1p` mode, flag `4002574122`, and non-HIPAA org without customer-managed key |
| Glistening Summit (`DeviceSignalsGate`) | Yes | Yes | `canSendDeviceSignals()` requires `1p` mode and both keys false |
| Sift (`s-cdn.anthropic.com`) | Not in desktop endpoint table | Not in desktop endpoint table | Listed at `trust.anthropic.com/subprocessors` for fraud/abuse detection |

## 2. Mechanism Overview

### Sift (`s-cdn.anthropic.com`)
- First-party CNAME-cloaked Sift Science endpoint (`s-cdn.anthropic.com` → `hexagon-cdn.com`, confirmed via embedded `Sift Science, Inc.` DigiCert TLS certificate chain stored in Chromium Simple Cache Stream 0 on both `/js/s-122.js` and `/images/*.gif` entries).
- Sends `GET /images/<redacted>.gif` beacons with 78 query parameters (`v=122`), including `t=` (`document.title`) and `u=` (`location.href`). On the inspected Mac (Dec 17–27, 2026: 8 × HTTP 200 1×1 GIFs, 5 Claude Desktop builds, 6 sessions, 66 constant / 12 varying fields), all 8 retained beacons fired on `/new` (`New session - Claude`) with zero `/chat/<uuid>` URLs or private conversation titles; however, other users have documented older beacons firing on `/chat/<uuid>` pages carrying plaintext conversation titles in `t=`.

### Glistening Summit (`ion-dist.asar`)
- Bundled directly inside `ion-dist.asar` (`assets/v1/ce8f0d266-BzrzpPbR.js`, 5,332 B, plus helper `ca8c5df53-BoGUvmLt.js`, 2,369 B).
- Gated by `canSendDeviceSignals()`, `cai_glistening_summit`, org capabilities, and an IP-country check (`ionIpCountry !== "KR"` on the cleared path).
- Uses a two-step POST flow (`browser_report: "ask"` then `"send"`) to `/api/organizations/<org>/device_check_token` with Local Storage throttling (`cai_glistening_summit.next` / `.last`) and a `PerformanceObserver` on `/api/` resource entries.
- Execution on the inspected Mac remains `unresolved` (0/126 Snappy LevelDB SSTable block hits; 0/9 HTTP lazy chunks; local ASAR imports and POSTs do not appear in HTTP cache).

### Umber Finch (`app.asar` + Native Addons)
- On v20.3155.1, `resources/umber-finch.bin` (255,597 B, Shannon entropy 7.999 bits/byte) is packed inside `app.asar` rather than unpacked in `Contents/Resources/`.
- Orchestrated by `.vite/build/index.chunk-hcs3dkoj.js` and `heavyWorkWorker.js`, using:
  - Apple `DeviceCheck.framework` (`DCAppAttestService` via `swift_addon.node`), cached in `umber-finch-2.json`.
  - macOS hardware key signing (`SecKeyCreateRandomKey`) and an Electron `safeStorage` token (`umber-finch-3.json`).
  - System/hardware/display/DevTools/keychain/uptime/battery environment fields plus a 5-second `input-event` event-type tally (counts of `keyDown`/`mouseDown`/`mouseMove`/`mouseWheel`, not keystroke contents).
  - Server-gated challenge-response execution (`grant` + `challenge`) posted to `/api/organizations/<org>/device_check_token` with `anthropic-device-id`.
- Execution on the inspected Mac remains `unresolved` (0 top-level `umber-finch*.json` files and 0 retained log lines, noting `[umber-finch]` logs on error paths only).

## 3. Auxiliary Local Artifacts & Native Binaries

- `ant-did` (48 B) & `ant-device-registry.json` (295 B): Install/profile UUID (`anthropic-device-id` header) and local session-binding registry.
- `smol-bin.arm64.img` (32.5 MB): DOS/MBR disk image for Claude Desktop's local Linux VM (not a telemetry module).
- `usernet.node` (9.1 MB): Go user-space TCP/UDP network stack for the local VM.
- `computer_use.node` (1.6 MB): macOS ScreenCaptureKit and Accessibility addon for Computer Use.
- `claude-native-binding.node` (7.8 MB): Rust N-API library (`libclaude_native.dylib`) linking `IOKit`, `Security`, `CoreGraphics`, `CoreAudio`, `Carbon`, and `libbsm`.

## 4. Electron Fuses (`rea inspect-electron-fuses`)

Observed on `/Applications/Claude.app/Contents/Frameworks/Electron Framework` (v20.3155.1, arm64):
- `EnableEmbeddedAsarIntegrityValidation`: `enabled`
- `OnlyLoadAppFromAsar`: `enabled`
- `EnableCookieEncryption`: `enabled`
- `WasmTrapHandlers`: `enabled`
- `RunAsNode`: `disabled`
- `EnableNodeOptionsEnvironmentVariable`: `disabled`
- `EnableNodeCliInspectArguments`: `disabled`
