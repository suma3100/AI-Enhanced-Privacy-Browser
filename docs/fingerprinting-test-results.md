# Fingerprinting Test Results

Date: August 12, 2026

## Automated Tests

Run locally:

```powershell
npm.cmd run lint:syntax
npm.cmd run test:fingerprint
npm.cmd run test:fingerprint:electron
npm.cmd run test:fingerprint:browserleaks
npm.cmd run test:fingerprint:webgl
npm.cmd run test:fingerprint:fonts
npm.cmd run test:fingerprint:fonts:strict
npm.cmd run test:fingerprint:audio
npm.cmd run test:fingerprint:external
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
| `npm.cmd run test:fingerprint:webgl` | PASS |
| `npm.cmd run test:fingerprint:fonts` | PASS as LIMITED |
| `npm.cmd run test:fingerprint:fonts:strict` | FAIL, expected unless Chromium local-font isolation is solved |
| `npm.cmd run test:fingerprint:audio` | PASS |
| `npm.cmd run test:fingerprint:external` | PASS |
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

The real BrowserLeaks WebGL harness confirmed WebGL and WebGL2 are both available under the guarded Electron environment. The displayed BrowserLeaks WebGL report hash stayed stable across refresh and across a new SecureSphere session because it represents the standardized SecureSphere capability profile. The WebGL image hash stayed stable across refresh and changed across a new SecureSphere session.

Observed BrowserLeaks WebGL values from the latest passing run:

- Initial Report Hash: `490fe6b5127e401b5e30f238056dea60`
- Refresh Report Hash: `490fe6b5127e401b5e30f238056dea60`
- New-session Report Hash: `490fe6b5127e401b5e30f238056dea60`
- Initial Image Hash: `4fc46fc8fc043db7c0d45ea373b477e0`
- Refresh Image Hash: `4fc46fc8fc043db7c0d45ea373b477e0`
- New-session Image Hash: `bac1bd170caa989eddc3d792af14d99e`

Development-only native probing found native high-entropy values including the detailed renderer `ANGLE (Intel, Intel(R) UHD Graphics (0x00004626) Direct3D11 vs_5_0 ps_5_0, D3D11)`, native viewport/texture/uniform limits, anisotropy `16`, and rare extension exposure. Protected WebGL/WebGL2 normalized those values to the SecureSphere profile and removed rare extensions while preserving shader compilation, buffer drawing, texture creation, and framebuffer completeness.

The real BrowserLeaks Fonts harness now distinguishes normal LIMITED validation from strict isolation:

- BrowserLeaks API evidence: `offsetWidth` and `offsetHeight` were called 3829 times each.
- Local Font Access: `queryLocalFonts()` rejects with `NotAllowedError` under SecureSphere.
- CDP local-font policy: `DOM.enable`, `CSS.enable`, and `CSS.setLocalFontsEnabled(false)` succeed before page load on the page target.
- CDP-only diagnostic: installed fonts such as Broadway, Algerian, Agency FB, Blackadder ITC, Bodoni MT, Calibri, Cambria, and Segoe UI still differ from monospace, proving the CDP command does not isolate ordinary CSS font matching in this Electron/Chromium build.
- Selected SecureSphere metric mitigation: the same local diagnostic converges most rare fonts to common metrics while retaining Segoe UI as a common Windows profile font.
- Remote WOFF2 / `FontFace` compatibility: PASS.
- Real BrowserLeaks strict isolation: FAIL, still `220 fonts / 175 unique metrics`, metrics fingerprint `A420E58498EF066FBDC08B3E4FD3E89D`.
- Fonts status: LIMITED, not PROTECTED.

The audio validation confirms:

- `AnalyserNode.getFloatFrequencyData`, `getByteFrequencyData`, `getFloatTimeDomainData`, and `getByteTimeDomainData` are wrapped.
- Same SecureSphere session readout is stable.
- A new SecureSphere session changes at least one protected audio readout.
- `AudioBuffer.getChannelData()` remains native and preserves writable shared channel semantics.

The broad external consistency validation loads real BrowserLeaks JavaScript and Features pages and checks the guarded page world for contradictions. The latest passing run confirmed:

- UA, appVersion, Client Hints, platform, languages, hardwareConcurrency, deviceMemory, DNT, GPC, and webdriver are coherent.
- screen dimensions, available screen, DPR, and common CSS media queries match the 1920x1080 / DPR 1 profile.
- timezone, Date strings, and Intl are UTC.
- geolocation rejects and permission state is denied.
- media devices are reduced to one blank entry per kind with no labels, deviceId, or groupId.
- Battery is blocked.
- Network Information is normalized.
- speech voices are reduced to SecureSphere voices.
- WebGPU adapter access is not exposed.
- Gamepad IDs and Bluetooth/USB/Serial/HID APIs are not exposed.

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
- Fonts: Limited; strict BrowserLeaks CSS font isolation is not achieved in stock Electron 37 / Chromium 138
- ClientRects / DOM Geometry: Limited
- TLS / HTTP2 / QUIC / DNS: Not protected at this layer
- WebRTC: Permission Controlled
- Client Hints: Normalized
- Timezone: Normalized
- Media: Permission Controlled
- Permissions: Permission Controlled
- Battery: Blocked
- Network Information: Normalized
- Speech Voices: Normalized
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

External BrowserLeaks WebGL validation on `https://browserleaks.com/webgl` is covered by `npm.cmd run test:fingerprint:webgl`. The harness loads the real page in Electron with SecureSphere V2, extracts BrowserLeaks report and image hashes, verifies report normalization, verifies same-session image stability, verifies cross-session image randomization, compares development-only native values against protected values, and checks basic WebGL/WebGL2 rendering compatibility.

External BrowserLeaks Fonts validation on `https://browserleaks.com/fonts` is covered by `npm.cmd run test:fingerprint:fonts`. This command exits 0 only for the supported LIMITED guarantees. `npm.cmd run test:fingerprint:fonts:strict` is the strict privacy acceptance test and fails until real BrowserLeaks font metrics are reduced/isolated.

## Known Limitations

TLS JA3/JA4, HTTP/2, QUIC/HTTP/3, TCP/IP/JA4T, DNS resolver identity, IPv6 routing behavior, and some WebGPU adapter details require Chromium, OS, proxy, or network-stack control beyond safe JavaScript-level protection.
