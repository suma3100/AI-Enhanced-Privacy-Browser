# Fingerprinting Test Results

Date: August 11, 2026

## Automated Tests

Run locally:

```powershell
npm.cmd run lint:syntax
npm.cmd run test:fingerprint
npm.cmd run test:fingerprint:electron
npm.cmd run test:fingerprint:browserleaks
npm.cmd run test:phishing
npm.cmd run test:blocker
```

Current local results:

| Command | Result |
|---|---:|
| `npm.cmd run lint:syntax` | PASS |
| `npm.cmd run test:fingerprint` | PASS |
| `npm.cmd run test:fingerprint:electron` | PASS |
| `npm.cmd run test:fingerprint:browserleaks` | PASS |
| `npm.cmd run test:phishing` | PASS |
| `npm.cmd run test:blocker` | PASS |

The Electron smoke test confirmed Navigator, Client Hints, Canvas stability, WebGL 1 identity, Audio Analyzer protection, native `AudioBuffer.getChannelData()`, WebGPU adapter limiting, Battery blocking, SpeechSynthesis voice normalization, Network Information normalization, media-device availability, permission control, screen normalization, and timezone consistency.

Canvas export behavior is now verified with actual protected `toDataURL()` output:

- same origin, same page/session: stable
- reload, same browser session: stable
- different origin, same browser session: different
- new guard/session secret: different

This test covers the BrowserLeaks Canvas Signature failure mode where a signature remained unchanged across SecureSphere restarts.

Frame and document-start Canvas coverage are now verified:

- top frame Canvas: protected
- same-origin iframe Canvas: protected
- cross-origin iframe Canvas: protected
- real BrowserLeaks Canvas signature: stable across refresh and different across a new V2 session
- page JavaScript in top frame and iframes: `require` and `process` remain unavailable

The local BrowserLeaks-pattern canvas test uses a 220x30 canvas, Arial 14px text, a colored rectangle, colored text, semi-transparent text, and PNG `toDataURL()` export.

Observed Electron V2 values after the BrowserLeaks follow-up fixes:

- `Date.prototype.toString()` includes `GMT+0000 (Coordinated Universal Time)`.
- `Date.prototype.toTimeString()` includes `GMT+0000 (Coordinated Universal Time)`.
- `Date.prototype.toLocaleString()` is formatted using the UTC profile timezone.
- `Intl.DateTimeFormat().resolvedOptions().timeZone` is `UTC`.
- `new Date().getTimezoneOffset()` is `0`.
- `navigator.getBattery()` rejects with `NotAllowedError`.
- `speechSynthesis.getVoices()` returns `SecureSphere English US` and `SecureSphere English`, both non-local English voices.

In the hidden Electron smoke window, WebGL 2 was unavailable. The V2 preload still installs the same guard for `WebGL2RenderingContext` when Chromium exposes it, matching earlier manual V2 WebGL 2 results.

## Internal Manual Self-Test

Open:

`privabrowse://fingerprint-test/`

Expected behavior:

- Browser Identity: Normalized
- Hardware: Normalized
- Display: Normalized
- Canvas: Randomized and stable within the same session
- WebGL: Normalized
- WebGPU: Limited, with adapter access restricted
- Audio: Randomized with native AudioBuffer semantics preserved
- Fonts: Limited
- WebRTC: Permission Controlled
- Client Hints: Normalized
- Timezone: Normalized
- Media: Permission Controlled
- Permissions: Permission Controlled
- Network-Layer Privacy: Limited, with Battery blocked and Network Information normalized where exposed

## External Validation

BrowserLeaks and TraceReveal are external validation references only. They are not runtime dependencies and no BrowserLeaks UI, text, assets, CSS, or source code are included in SecureSphere.

Recommended external checks:

- BrowserLeaks JavaScript
- BrowserLeaks Canvas
- BrowserLeaks WebGL
- BrowserLeaks WebRTC
- BrowserLeaks Fonts
- BrowserLeaks Client Hints
- BrowserLeaks Screen / CSS Media Queries / ClientRects
- BrowserLeaks WebGPU where available
- TraceReveal local checks where useful

External BrowserLeaks validation on `https://browserleaks.com/javascript` found timezone, Battery, and SpeechSynthesis voice leaks after the initial V2 pass. Those specific failures are now covered by the Electron smoke test before further BrowserLeaks validation.

External BrowserLeaks Canvas validation on `https://browserleaks.com/canvas` is covered by `npm.cmd run test:fingerprint:browserleaks`. The harness loads the real page in Electron with SecureSphere V2, extracts the displayed Canvas signature, verifies same-session refresh stability, and verifies that a new SecureSphere V2 session produces a different signature.

## Known Limitations

TLS JA3/JA4, HTTP/2, QUIC/HTTP/3, TCP/IP/JA4T, DNS resolver identity, IPv6 routing behavior, and some WebGPU adapter details require Chromium, OS, proxy, or network-stack control beyond safe JavaScript-level protection.
