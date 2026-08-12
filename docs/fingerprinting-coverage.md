# Fingerprinting Coverage Matrix

This matrix is based on the current BrowserLeaks category set inspected on August 11, 2026: IP Address, JavaScript, WebRTC, Canvas, WebGL, Fonts, Geolocation, Features Detection, TLS, Content Filters, and More Tools including QUIC, TCP/IP, HTTP/2, Chrome extension detection, WebGPU, Client Hints, DNS, CSS Media Queries, ClientRects, DNT/GPC, Flash, Silverlight, Java Applet, and old Firefox resources.

| BrowserLeaks category / surface | SecureSphere V2 status | Implementation / note |
|---|---:|---|
| IP/request identity | NETWORK-LAYER | Tor/proxy mode can route traffic, but public IP identity is network-dependent. |
| HTTP headers | NORMALIZED | Main-process header guard sets UA, Accept-Language, DNT, GPC, and Client Hints. |
| User-Agent | NORMALIZED | Runtime Chromium major, normalized minor/build. |
| Accept-Language | NORMALIZED | `en-US,en;q=0.9`, consistent with Navigator. |
| Client Hints headers | NORMALIZED | Low-entropy `Sec-CH-UA*` headers match JS Client Hints. |
| JavaScript browser information | NORMALIZED | Main-world guard normalizes high-entropy JS APIs to the SecureSphere profile. |
| Navigator platform/languages/hardware/deviceMemory | NORMALIZED | Common Windows Chromium values. |
| CPU/platform information | NORMALIZED | Rounded CPU and platform profile. |
| Screen resolution / available screen | NORMALIZED | Stable 1920x1080 profile with coherent available size. |
| Color depth / pixel depth | NORMALIZED | 24/24. |
| devicePixelRatio | NORMALIZED | 1. |
| Screen orientation | NORMALIZED | Derived coherently from screen profile. |
| Viewport-related fingerprinting | LIMITED | Screen metadata reduced; true viewport size remains available for compatibility. |
| Timezone / Intl / Date offset / Date strings | NORMALIZED | UTC timezone, zero Date offset, and Date string/locale formatting are aligned. |
| Plugins / mimeTypes | NORMALIZED | Native Chromium plugin objects retained to avoid unusual empty spoofing. |
| Touch capability | NORMALIZED | `maxTouchPoints=0`, consistent with desktop Windows. |
| webdriver exposure | PROTECTED | Reports false. |
| Battery API | BLOCKED | `navigator.getBattery()` rejects with `NotAllowedError` instead of exposing charge state. |
| Network Information API | NORMALIZED | Connection values are normalized when Chromium exposes the API. |
| Media devices | PERMISSION-GATED | Device enumeration is reduced to blank per-kind entries before permission; labels, deviceId, and groupId are hidden. |
| Permissions | PERMISSION-GATED | Central Electron denial plus JS permission states. |
| Speech synthesis voices | NORMALIZED | Voice list is reduced to generic SecureSphere English voices. |
| Web Audio API | RANDOMIZED | `AnalyserNode` frequency/time arrays receive deterministic sparse noise. |
| AudioBuffer semantics | PROTECTED | `AudioBuffer.getChannelData()` is not patched. |
| OfflineAudioContext fingerprints | LIMITED | Analyser readout is protected; full engine rendering differences remain possible. |
| Canvas | RANDOMIZED | `toDataURL`, `toBlob`, and `getImageData` perturb copied/readback data with actual export-hash tests for session/origin behavior in top frames and iframes. |
| OffscreenCanvas | LIMITED | `convertToBlob` preserved; deeper offscreen readback coverage depends on Chromium support. |
| WebGL 1 | NORMALIZED/RANDOMIZED | Vendor/renderer, report strings, limits, ranges, extensions, shader precision, and context attributes normalized; `readPixels` readback sparsely perturbed. |
| WebGL 2 | NORMALIZED/RANDOMIZED | Same policy applied to `WebGL2RenderingContext` where Chromium exposes it. |
| WebGL extensions / precision / capabilities | NORMALIZED | Conservative extension allowlist; rare high-entropy extensions removed; `getSupportedExtensions()` and `getExtension()` agree. |
| WebGPU | LIMITED | `requestAdapter()` is limited to no adapter; safe adapter-object spoofing is engine-level. |
| Fonts / Local Font Access API | LIMITED | `queryLocalFonts()` is blocked/denied by default; SecureSphere does not fake font objects. |
| Fonts / CSS installed-font matching | LIMITED | CDP `CSS.setLocalFontsEnabled(false)` succeeds before page load, but Electron 37 / Chromium 138 still lets ordinary CSS font-family layout resolve installed fonts in real BrowserLeaks. Selected large probe-shaped offset metrics are normalized, but full isolation would need a deeper Chromium font sandbox or fork. |
| Remote web fonts | PROTECTED | Downloadable `@font-face` / WOFF2 and `FontFace` API loading remain functional. |
| Font measurement techniques | LIMITED | BrowserLeaks Fonts uses `offsetWidth`/`offsetHeight`; selected known probes are reduced, but real BrowserLeaks still reports `220 fonts / 175 unique metrics`. |
| ClientRects / DOM geometry | LIMITED | `getBoundingClientRect` is rounded with tiny deterministic jitter; offset/client/scroll metrics are only normalized for selected font probes to avoid breaking layout. |
| CSS media-query fingerprint surfaces | LIMITED | Screen/DPR normalized; pure CSS probing cannot be fully patched from JS. |
| WebRTC local IP leakage | PROTECTED | Chromium `force-webrtc-ip-handling-policy=disable_non_proxied_udp`. |
| Public-IP WebRTC bypass risk | NETWORK-LAYER | Depends on proxy/Tor routing and Chromium networking. |
| SDP-related leakage | LIMITED | IP policy reduces candidate exposure; full SDP fingerprinting is engine behavior. |
| Geolocation | PERMISSION-GATED | Denied by session and JS guard unless policy changes. |
| DNT | PROTECTED | Header and `navigator.doNotTrack` set to `1`. |
| Global Privacy Control | PROTECTED | Header and JS GPC set when configurable. |
| Feature-detection fingerprinting | LIMITED | High-risk APIs reduced, but feature support itself is partly Chromium-level. |
| Bluetooth / USB / Serial / HID | PERMISSION-GATED | Page-visible navigator properties are removed where Chromium descriptors allow it; session permission handlers deny requests. |
| Gamepad IDs | PERMISSION-GATED | `navigator.getGamepads()` returns empty slots. |
| DeviceMotion / DeviceOrientation | LIMITED | Feature presence remains visible; permission and sensor data handling may require deeper Chromium/platform control. |
| Extension detection surfaces | BLOCKED | No production extension exposure; Chrome extension resource probing is not a normal app surface. |
| DNS leak considerations | NETWORK-LAYER | Not controllable from page JS; depends on proxy/Tor/OS resolver. |
| IPv6 leak considerations | NETWORK-LAYER | Depends on network routing and OS configuration. |
| TLS JA3 / JA4 | NOT PROTECTED AT THIS LAYER | Requires Chromium/network-stack level control. |
| HTTP/2 fingerprint | NOT PROTECTED AT THIS LAYER | Requires Chromium/network-stack level control. |
| QUIC / HTTP/3 fingerprint | NOT PROTECTED AT THIS LAYER | Requires Chromium/network-stack level control. |
| TCP/IP / JA4T fingerprint | NOT PROTECTED AT THIS LAYER | Requires OS/network-stack level control. |
| Content-filter detection | LIMITED | Tracker blocking may be detectable by design. |
| Flash Player | NOT APPLICABLE | Obsolete and unsupported by Chromium/Electron. |
| Silverlight | NOT APPLICABLE | Obsolete and unsupported by Chromium/Electron. |
| Java Applet | NOT APPLICABLE | Obsolete and unsupported by Chromium/Electron. |
| Old Firefox resources | NOT APPLICABLE | Firefox-only deprecated resource surface. |
