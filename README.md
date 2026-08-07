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

## Phishing Detection Flow

1. The renderer normalizes a URL from the address bar or top-level navigation.
2. `src/renderer/app.js` calls `window.secureBrowser.checkUrlSafety(url)`.
3. `src/preload.js` forwards the request through safe IPC.
4. `src/main.js` validates the URL and calls `src/services/phishingDetector.js`.
5. `phishingDetector.js` runs `ml/inference.py` with `child_process.spawn`, using an argument array and `shell: false`.
6. `ml/inference.py` extracts URL features and tries to load:
   - `ml/phishing_model.pkl`
   - `ml/phishing_model.joblib`
   - `phishing_notebook_outputs/best_phishing_detection_model.joblib`
7. Python returns JSON:

```json
{
  "prediction": "phishing",
  "confidence": 0.94,
  "risk_score": 94
}
```

8. Safe URLs load normally.
9. Suspicious or phishing URLs show the interstitial in `src/renderer/components/warningPage.js`.
10. The user can choose `Go Back` or `Proceed Anyway`.

If Python, model loading, or dependencies fail, the detector falls back to a JS heuristic instead of crashing.

## URL Features

The Python and JS feature extractors are modular and currently include:

- URL length
- domain/path/query length
- dot, hyphen, slash, percent, digit, and special-character counts
- IP address in host
- `@` symbol
- HTTPS usage
- `https` token inside domain
- prefix/suffix hyphen
- redirection `//`
- URL shortener detection
- suspicious keywords
- suspicious TLD
- subdomain count
- URL entropy
- query parameter count

This leaves room for later HTML/content features, WHOIS/SSL intelligence, redirect-chain analysis, or hybrid ML models.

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
pip install joblib scikit-learn xgboost
```

The browser still runs if those packages are missing, but it will use fallback heuristics.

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
npm run test:phishing
```

Tor service logic test:

```powershell
npm run test:tor
```

Direct Python inference test:

```powershell
python ml\inference.py --url "http://secure-login-paypal.example.tk/account/verify"
```

Manual browser test:

1. Open the browser with `npm start`.
2. Keep `Phishing Protection` enabled in the Privacy Center.
3. Enter a phishing-like URL such as `http://secure-login-paypal.example.tk/account/verify`.
4. Confirm the warning page shows URL, prediction, confidence/risk score, and buttons.

Tor demo:

1. Start Tor Browser or the Tor service.
2. Open the Privacy Center.
3. Click `Check Tor Connection`.
4. Tor Browser usually exposes `127.0.0.1:9150`; the Tor service usually exposes `127.0.0.1:9050`.

Tracker demo:

1. Open the Privacy Center.
2. Click `Run Tracker Blocking Test`.
3. The test runs locally against a known third-party DoubleClick URL and does not depend on an external test website.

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

Fingerprinting resistance:

- spoofs selected navigator values;
- reduces plugins and MIME exposure;
- adds basic canvas/audio/WebGL mitigations.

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
- The fallback heuristic is for demos and resilience, not a replacement for a trained model.
- The model artifact must match `ml/feature_columns.json`.
- Python startup adds latency; production builds should use a long-running local service or bundled runtime.

## Future Enhancements

- HTML/content-based phishing features.
- Redirect-chain scoring.
- SSL certificate and WHOIS intelligence.
- Domain reputation feeds.
- Hybrid ML + LSTM/transformer model.
- Background Python inference service to avoid per-request process startup.
- Signed model updates and model version reporting.
