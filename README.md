# Privacy Browser Prototype

Electron + Chromium privacy browser 

Core features:

- Tracker blocking with conservative filter-list matching.
- Tor SOCKS5 proxy mode.
- Browser fingerprinting resistance.
- ML-based phishing URL detection.
- Secure Electron browser shell with tabs.

## Folder Structure

```text
.
|-- config
|   |-- allowlist.json
|   `-- settings.js
|-- ml
|   |-- feature_columns.json
|   `-- inference.py
|-- scripts
|   |-- blockerSelfTest.js
|   `-- phishingSelfTest.js
|-- src
|   |-- browserPreload.js
|   |-- main.js
|   |-- preload.js
|   |-- renderer
|   |   |-- components
|   |   |   `-- warningPage.js
|   |   |-- app.js
|   |   |-- index.html
|   |   |-- styles.css
|   |   `-- welcome.html
|   |-- services
|   |   |-- allowlistChecker.js
|   |   |-- featureExtractor.js
|   |   |-- filterEngine.js
|   |   |-- filterListDownloader.js
|   |   |-- filterParser.js
|   |   |-- fingerprintProtection.js
|   |   |-- phishingDetector.js
|   |   |-- ruleMatcher.js
|   |   |-- settingsStore.js
|   |   |-- tabManager.js
|   |   |-- torService.js
|   |   `-- trackerBlocker.js
|   `-- utils
|       |-- domainUtils.js
|       `-- urlUtils.js
|-- package.json
`-- README.md
```

## Phishing Detection V2

V2 is a URL-only trained-model pipeline kept separate from the older prototype artifacts. The final dataset is built from verified active PhishTank records, OpenPhish records, Tranco HTTPS homepages, programmatically validated legitimate path/query URLs, and validated legitimate HTTPS subdomain homepages from the legitimate collection pipeline.

The dataset is split by registered domain into `train_v2.csv`, `validation_v2.csv`, and `test_v2.csv`; the same registered domain and normalized URL are never shared across splits. This is meant to reduce leakage and overly optimistic accuracy.

Models compared:

- Logistic Regression
- Random Forest
- Gradient Boosting
- HistGradientBoosting
- Support Vector Machine

The selected trained model is a `RandomForestClassifier` wrapped with probability calibration and saved at `ml/models/v2/phishing_model_v2.joblib`. Random Forest was selected because it allowed the observed common legitimate browser examples, kept the validated legitimate regression gate below the false-positive target, and retained useful phishing blocking. The algorithm is the model family; the trained model is the saved, calibrated artifact fitted on this repository's V2 train/validation data.

V2 uses a three-way decision policy from the saved thresholds:

- `allow`: probability below warn threshold
- `warn`: probability between warn and block thresholds
- `block`: probability at or above block threshold

Current saved thresholds:

- warn: `0.806194`
- block: `0.921687`

Untouched test-split safety metrics for the selected model:

- legitimate block rate: `0.6431%`
- legitimate warning rate: `3.5370%`
- legitimate blocks per 1,000 URLs: `6.431`
- phishing block rate: `54.0663%`
- phishing warning rate: `18.6747%`
- phishing warn-or-block rate: `72.7410%`

The latest retrain was driven by real-world false positives in common legitimate navigation. The fix is in data and feature engineering, not allowlists: the final dataset now contains substantially more legitimate path/query URLs and validated legitimate subdomain homepages, keyword features no longer treat `login` or `account` in a hostname as independently suspicious, and single normal subdomain depth is not treated like deep subdomain stacking. This reduces false positives, but the trade-off is lower phishing warn-or-block coverage than earlier V2 artifacts.

The browser integration calls `ml/runtime/phishing_detector_v2.py` with `child_process.spawn`, an argument array, and `shell: false`. Python is resolved in this order: `PHISHING_PYTHON`, `.venv/Scripts/python.exe`, `venv/Scripts/python.exe`, `python`, then `python3`. The Python runtime is the single source of truth for warn/block thresholds.

If the detector, model, or dependencies cannot load, the browser receives an unavailable/error state and allows navigation rather than automatically blocking.

## URL Features

The reusable V2 feature extractor is `ml/training/url_features_v2.py`. It uses deterministic URL-only features, including:

- URL, hostname, path, and query lengths
- dots, subdomains, hyphens, digits, digit ratio, and special-character counts
- path segment and query parameter counts
- entropy
- IP host, explicit port, punycode, HTTPS, `@`, and double-slash-in-path indicators
- suspicious TLD and URL shortener indicators
- suspicious keyword and brand-like term counts
- encoded-character ratio, repeated-character patterns, and hostname/path token counts

V2 does not use live network requests, WHOIS, DNS, page content, heuristic score bonuses, forced probability floors, or allowlist overrides at runtime. Training/validation utilities may make bounded network requests only when explicitly collecting programmatically validated legitimate URL candidates.

## UI Integration

The Privacy Center includes a new `Phishing Protection` toggle. When enabled:

- address-bar navigation is checked before loading;
- top-level page navigations are checked where possible;
- suspicious/phishing pages show an overlay warning;
- the browser remains responsive because checks are async.

## Install

```powershell
npm install
```

Python is required for model inference. Recommended packages if using the existing trained model:

```powershell
pip install -r ml\requirements.txt
```

The browser still runs if those packages are missing, but phishing protection will report the detector as unavailable and will not automatically block pages.

## Run

```powershell
npm start
```

## Test

Syntax and Python AST check:

```powershell
npm run lint:syntax
```

Tracker blocker test:

```powershell
npm run test:blocker
```

Phishing detector test:

```powershell
npm.cmd run test:phishing
python -m unittest ml.tests.test_phishing_detector_v2
python ml\training\verify_v2_artifacts.py
python ml\training\evaluate_decision_policy_v2.py
```

Tor service logic test:

```powershell
npm run test:tor
```

Fingerprint Guard V2 tests:

```powershell
npm.cmd run lint:syntax
npm.cmd run test:fingerprint
npm.cmd run test:fingerprint:electron
npm.cmd run test:fingerprint:browserleaks
npm.cmd run test:fingerprint:webgl
npm.cmd run test:fingerprint:fonts
npm.cmd run test:fingerprint:audio
npm.cmd run test:fingerprint:external
```

`npm.cmd run test:fingerprint:fonts:strict` is available as the hard BrowserLeaks font-isolation check. It currently fails because stock Electron 37 / Chromium 138 still exposes installed CSS font metrics through ordinary layout; the normal fonts command validates the supported LIMITED behavior.

Direct Python inference test:

```powershell
python ml\runtime\phishing_detector_v2.py "https://example.com/"
```

Manual browser test:

1. Open the browser with `npm start`.
2. Keep `Phishing Protection` enabled in the Privacy Center.
3. Enter a URL from `ml\models\v2\manual_regression_v2.csv`.
4. Confirm allow URLs load normally, warn URLs show the warning page with Proceed, and block URLs show the existing blocking/warning page.

Presentation warning demo:

1. Open the browser with `npm start`.
2. Enter `privabrowse://demo-phishing-warning`.
3. SecureSphere opens the Suspicious Website Warning page with safe local demo values only.

This route does not call the Python detector, does not run secondary verification, does not make a network request, and never loads `demo.invalid`. It is intended only for local presentation/testing of the warning UI.

Tor demo:

1. Start Tor Browser or the Tor service.
2. Open the Privacy Center.
3. Click `Check Tor Connection`.
4. Tor Browser usually exposes `127.0.0.1:9150`; the Tor service usually exposes `127.0.0.1:9050`.

Tracker demo:

1. Open the Privacy Center.
2. Click `Run Tracker Blocking Test`.
3. The test runs locally against a known third-party DoubleClick URL and does not depend on an external test website.

Fingerprint demo:

1. Open the browser with `npm start`.
2. Open the Privacy Center.
3. Click `Run Fingerprint Self-Test`.
4. SecureSphere opens `privabrowse://fingerprint-test/`, a local self-test page with no external dependencies.

## Existing Privacy Features

Tracker blocking:

- uses EasyList/EasyPrivacy/Disconnect-style rules;
- only blocks conservative third-party subresource matches;
- never blocks main document navigation by default;
- includes allowlist and per-site pause controls.

Tor mode:

- checks `127.0.0.1:9150` first because Tor Browser commonly exposes SOCKS there;
- checks `127.0.0.1:9050` second because standalone Tor service often uses that port;
- applies the first available local SOCKS5 proxy;
- verifies the active Electron route with `session.resolveProxy("https://check.torproject.org/")`;
- falls back gracefully if Tor is not running.

## SecureSphere Fingerprint Guard V2

Browser fingerprinting lets sites combine small browser, hardware, rendering, media, and network details into a stable identifier. SecureSphere Fingerprint Guard V2 reduces that risk with one coherent custom profile instead of unrelated per-API spoofing.

Architecture:

- V2 is the default implementation behind the existing Fingerprint Guard toggle.
- Guest pages receive protection from the sandboxed `src/browserPreloadV2.js` preload through `contextBridge.executeInMainWorld()`.
- The main process normalizes HTTP `User-Agent`, `Accept-Language`, DNT, GPC, and Client Hint headers so they agree with JavaScript-visible values.
- The profile uses the actual Electron Chromium major version and normalizes minor/build information.
- A session secret is generated at browser startup. Guards derive deterministic per-origin, per-surface seeds so the same site is stable during one session while new sessions can differ.

Protected and reduced surfaces:

- Navigator identity, `navigator.userAgentData`, Client Hints, language, platform, CPU, memory, DNT, and GPC.
- Canvas export/readback through deterministic sparse perturbation on copied data, verified against actual exported bytes across reload, origin, session changes, and iframe realms.
- WebGL 1 and WebGL 2 vendor/renderer normalization, coherent capability/extension/shader precision normalization, and `readPixels` readback perturbation.
- WebGPU adapter access is limited because full adapter spoofing is engine-level.
- Audio Analyzer readout arrays receive stable sparse noise; `AudioBuffer.getChannelData()` remains native and writable.
- Fonts are LIMITED: explicit Local Font Access enumeration is blocked, remote WOFF/WOFF2 web fonts continue working, and selected large font-probe metrics are normalized, but real BrowserLeaks still reports the host installed-font metric dictionary in stock Electron/Chromium.
- ClientRects, display metadata, timezone/Intl/Date strings, media-device labels, permissions, geolocation, Battery, Network Information, speech voices, Gamepads, WebBluetooth, WebUSB, Serial, and HID are blocked, normalized, reduced, or permission controlled where safely configurable.
- WebRTC is configured with Chromium's non-proxied UDP restriction to reduce local IP leakage.

Limitations:

- TLS JA3/JA4, HTTP/2, QUIC/HTTP/3, TCP/IP/JA4T, DNS resolver identity, IPv6 routing behavior, and full WebGPU adapter fingerprints are browser-engine, OS, proxy, or network-stack surfaces. They are documented honestly rather than reported as JavaScript-level passes.
- Full CSS installed-font matching isolation would require a deeper Blink/Chromium font sandbox, standardized local font namespace, or Chromium fork.
- Tracker/content-filter detection can reveal that protection is active by observing blocked requests.

BrowserLeaks and TraceReveal are external validation/reference tools only. SecureSphere does not require them for fingerprint protection, and the local self-test does not copy BrowserLeaks source, UI, text, branding, CSS, or assets.

Security hardening:

- `contextIsolation: true`
- `nodeIntegration: false`
- sandboxed renderers/webviews
- validated IPC
- unsafe protocols blocked
- no shell execution for Python inference

## Limitations

- This is a prototype, not a production browser.
- URL-only phishing detection can miss attacks that require page-content analysis.
- V2 intentionally optimizes for lower false positives, so some phishing URLs are warned rather than blocked, and some are still allowed.
- The model artifact must match `ml/models/v2/feature_names_v2.json`.
- Python startup adds latency; production builds should use a long-running local service or bundled runtime.

## Future Enhancements

- HTML/content-based phishing features.
- Redirect-chain scoring.
- SSL certificate and WHOIS intelligence.
- Domain reputation feeds.
- Hybrid ML + LSTM/transformer model.
- Background Python inference service to avoid per-request process startup.
- Signed model updates and model version reporting.
