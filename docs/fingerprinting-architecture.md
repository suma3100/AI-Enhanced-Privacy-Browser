# SecureSphere Fingerprint Guard V2 Architecture

SecureSphere Fingerprint Guard V2 is a custom in-browser protection layer. BrowserLeaks and TraceReveal are development references only; the browser does not depend on either service at runtime.

## Layers

### A. Page / JavaScript surfaces

The sandboxed guest preload (`src/browserPreloadV2.js`) installs page-visible guards with `contextBridge.executeInMainWorld()`. It keeps `contextIsolation`, `sandbox`, `nodeIntegration=false`, and `webSecurity` intact.

Protected or reduced surfaces include Navigator identity, Client Hints, screen metadata, timezone and Date string representations, Canvas, WebGL, Audio, Fonts, ClientRects, MediaDevices, Permissions, Geolocation, Battery, Network Information, WebGPU adapter access, Gamepads, Bluetooth, USB, Serial, HID, and speech voices.

The installer uses a realm-local marker so reloads and repeated preload execution do not double-wrap prototypes.

### B. Browser / Chromium configuration

`src/main.js` applies Chromium switches for background-network reduction, hyperlink auditing, and WebRTC IP handling. V2 is now the default implementation behind the existing SecureSphere fingerprint toggle.

### C. Network / session surfaces

Main-process request headers normalize User-Agent, Accept-Language, DNT, GPC, and low-entropy Client Hint headers to match the JavaScript profile.

### D. Permission surfaces

Electron session permission handlers deny sensitive permissions by default. The page guard also reports controlled permission states for high-risk APIs such as geolocation, camera, microphone, notifications, and MIDI.

### E. Engine-level surfaces

TLS JA3/JA4, HTTP/2 frame ordering, QUIC/HTTP/3, TCP/IP/JA4T, DNS resolver identity, and deep WebGPU adapter behavior are not realistically solved with JavaScript prototype patches. These are documented as network or engine limitations.

## BrowserLeaks Follow-Up Fixes

BrowserLeaks JavaScript validation exposed that patching `Intl.DateTimeFormat().resolvedOptions()` alone is not enough: native Date string APIs can still render the host timezone. V2 now normalizes `getTimezoneOffset`, `toString`, `toTimeString`, `toDateString`, locale Date formatting, `Intl.DateTimeFormat`, and `resolvedOptions` together.

Battery protection now patches the actual exposed `navigator.getBattery` method in the main world and rejects access instead of reporting a blocked status from configuration alone.

SpeechSynthesis voice enumeration is reduced to a generic SecureSphere English voice list so host-installed Microsoft voices and local language packs are not exposed.

BrowserLeaks Canvas validation showed that a very sparse one-bit RGB perturbation could fail to affect the final exported signature across restarts. V2 now perturbs more deterministic copied/readback pixels and gives selected transparent pixels alpha `1` in the protected output copy only. The real page canvas is not mutated, but PNG/export bytes now depend on the per-origin session seed.

Further Canvas validation showed the more important root cause: the original V2 webview preload could be too late for real fingerprint pages that capture Canvas APIs at document start. SecureSphere now installs a CDP `Page.addScriptToEvaluateOnNewDocument` Canvas guard for guarded web contents so Canvas export/readback protection is present before page scripts run. `nodeIntegrationInSubFrames` remains off; `nodeIntegration` remains false, `sandbox` remains true, and page JavaScript still sees `require` and `process` as unavailable.

The generated frame preload embeds the current in-memory V2 profile in the preload isolated world and is removed on app shutdown. It is retained as an Electron session preload layer where supported, while the CDP document-start Canvas guard handles the BrowserLeaks timing failure. Neither path exposes the raw session secret as a website JavaScript API.

BrowserLeaks WebGL validation confirmed that rendering readback was already randomized correctly: the WebGL image hash stays stable across refresh and changes with a new SecureSphere session. The WebGL report hash is intentionally allowed to remain stable because capability data is normalized to one coherent SecureSphere WebGL profile rather than randomly changing between impossible GPU configurations.

WebGL capability normalization now lives in the central fingerprint profile. It standardizes the unmasked Intel/ANGLE renderer, reported WebKit strings, selected numeric limits, range limits, shader precision values, context attributes, and extension policy. Rare or high-entropy extensions such as `EXT_clip_control`, `WEBGL_debug_shaders`, `WEBGL_multi_draw`, `WEBGL_polygon_mode`, `WEBGL_provoking_vertex`, `WEBGL_stencil_texturing`, and `EXT_disjoint_timer_query_webgl2` are not exposed by the protected profile. `WEBGL_debug_renderer_info` remains available, but reads return normalized SecureSphere values.

WebGL protection is also installed through the document-start CDP script so pages cannot capture native `WebGLRenderingContext.prototype.getParameter` or WebGL2 equivalents before SecureSphere patches them.

## Identity Model

V2 builds one coherent Windows Chromium profile:

- User-Agent uses the actual Chromium major version from Electron and normalizes minor/build values.
- `navigator.platform`, `navigator.userAgent`, `navigator.userAgentData`, and HTTP Client Hint headers agree.
- `Accept-Language` agrees with `navigator.languages`.
- hardware and memory values use common Chromium buckets.
- WebGL identity and capability reporting use a Windows/ANGLE/Intel profile.

## Randomization Model

SecureSphere generates one session secret when the guard is created. Page-visible guards derive deterministic per-origin surface seeds from:

`sessionSecret + origin + protectionSurface`

Same origin, same session, and same input stay stable. Different origins and new browser sessions produce different randomized readout behavior where randomization is used.

The raw session secret is passed only through Electron preload arguments and is not exposed as a page API.

## Compatibility

Canvas and WebGL protections perturb read/export buffers rather than visible rendering. Audio protection wraps `AnalyserNode` readout methods and does not modify `AudioBuffer.getChannelData()`, preserving the normal writable shared buffer contract.
