# SecureSphere

**SecureSphere** is an Electron + Chromium privacy-focused desktop browser developed as a final-year academic project. It combines browser-level privacy controls, IP anonymization, tracker blocking, fingerprinting resistance, and AI-assisted phishing protection in a single desktop application.

The current build provides two privacy-routing modes:

- **Standard Privacy** — everyday low-latency privacy using a single-hop TLS-authenticated relay that hides the user's public IP address.
- **Anonymous Tab** — stronger anonymity using an embedded Tor runtime and Tor routing for the anonymous tab.

SecureSphere is an academic prototype and is not intended to be a drop-in replacement for a production security/privacy browser.

---

## Core Features

### IP Anonymization

- **Standard Privacy** routes traffic through the SecureSphere relay.
- The relay hides the user's real public IP from destination websites.
- TLS is used between SecureSphere and the relay.
- Relay authentication is required and invalid/unavailable credentials fail closed.
- **Anonymous Tabs** use the bundled Tor runtime for stronger anonymity.
- The browser verifies the active routing state before treating anonymous routing as ready.
- The relay and Tor implementations are kept separate so users can choose between lower latency and stronger anonymity.

### Tracker Blocking

- Conservative filter-list based blocking.
- EasyList/EasyPrivacy/Disconnect-style rules.
- Primarily targets third-party subresource requests.
- Main document navigation is not blocked by default.
- Includes allowlist and per-site pause controls.
- Includes a local tracker-blocking self-test.

### Fingerprint Guard V2

SecureSphere uses a custom browser fingerprinting defense rather than relying on a third-party fingerprinting service.

Protected or reduced surfaces include:

- Navigator identity and User-Agent Client Hints
- Language, platform, CPU and memory information
- DNT and GPC
- Canvas readback/export
- WebGL vendor/renderer and related capabilities
- Audio analyzer readout arrays
- Local Font Access enumeration
- ClientRects and selected display metadata
- Timezone/Intl information
- Media-device labels
- Permissions and selected hardware/network APIs
- WebRTC local IP exposure

The implementation uses a coherent session profile and deterministic per-origin/per-surface seeds so protected values remain stable for a site during a browser session while new sessions can receive different values.

Some fingerprint surfaces are intentionally documented as limitations because they require deeper Chromium/OS/network-stack changes, including TLS/JA3/JA4, HTTP/2, QUIC, TCP/IP fingerprints, DNS resolver identity, full WebGPU adapter spoofing, and complete installed-font isolation.

### AI Phishing Protection

SecureSphere integrates a multi-stage phishing detection pipeline.

- URL-only V2 machine-learning detection.
- Calibrated Random Forest model for the primary URL classifier.
- Deep-learning BiLSTM model used by the packaged fusion pipeline.
- Probability-based allow, warn, and block decisions.
- Secondary verification for cases that require additional analysis.
- Pre-navigation checking prevents suspicious top-level pages from loading before the decision is made.
- Warning pages provide the detected decision and controlled continuation where applicable.
- The packaged runtime is bundled with the Windows application, so end users do not need to install Python separately for the production phishing runtime.
- If the detector/runtime cannot be loaded, the browser reports an unavailable state rather than silently treating the detector as healthy.

### Secure DNS

SecureSphere includes browser-level Secure DNS controls intended to reduce exposure of DNS requests to the local network resolver.

### Password Vault

A local password-vault feature is included for storing browser credentials within the application.

### Security Audit and Blockchain

The Security Audit feature provides tamper-evident local audit anchoring.

- Security events can be recorded by the browser audit layer.
- The audit contract is deployed to a local chain for the packaged academic build.
- The Windows package includes a standalone Anvil runtime.
- The local chain state is persisted under the user's application data directory.
- Audit records can be anchored and subsequently verified after an application restart.

This blockchain component is intended for demonstrating tamper-evident audit storage in the academic project; it is not a public blockchain deployment.

---

## Privacy Modes

| Mode | Routing | Primary purpose |
|---|---|---|
| **Standard Privacy** | SecureSphere TLS relay | Everyday IP privacy with lower latency |
| **Anonymous Tab** | Embedded Tor | Stronger anonymity |
| **Off** | Direct networking | Direct connection when privacy routing is intentionally disabled |

The browser's privacy controls are designed around a privacy-by-default workflow: Standard Privacy is suitable for ordinary browsing, while Anonymous Tabs provide a separate stronger-anonymity mode.

---

## Architecture

At a high level:

```text
                         SecureSphere
                              |
                 +------------+------------+
                 |                         |
          Standard Privacy          Anonymous Tab
                 |                         |
       TLS-authenticated relay       Embedded Tor
                 |                         |
              Internet                 Tor Network
                 |
             Destination

Browser navigation
       |
       +--> Tracker Blocking
       |
       +--> Fingerprint Guard V2
       |
       +--> Secure DNS
       |
       +--> Phishing Detection
       |       |
       |       +--> Stage 1 URL classifier
       |       +--> Stage 2 verification
       |       +--> Warning / block / allow
       |
       +--> Security Audit
               |
               +--> Local blockchain anchoring
```

### Main components

- **Electron + Chromium** — desktop browser shell and web content isolation.
- **Main process** — application lifecycle, windows, sessions, routing, security controls and IPC.
- **Renderer** — tabs, address bar, Privacy Center and security UI.
- **IP privacy layer** — Standard Privacy relay and Anonymous Tab/Tor routing.
- **Tracker-blocking layer** — filter parsing, rule matching and request blocking.
- **Fingerprint Guard** — custom browser fingerprint protection.
- **Phishing service** — JavaScript orchestration around the packaged ML runtime.
- **Python/packaged ML runtime** — phishing model inference and secondary verification.
- **Security Audit** — event recording, blockchain adapter and verification.
- **Bundled runtimes** — Tor, phishing runtime and standalone Anvil runtime for Windows packaging.

---

## Phishing Detection V2

The V2 pipeline uses URL-only features and keeps training artifacts separate from the browser integration.

The dataset pipeline uses:

- Verified active PhishTank records
- OpenPhish records
- Tranco HTTPS homepages
- Programmatically validated legitimate path/query URLs
- Validated legitimate HTTPS subdomain homepages

The dataset is split by registered domain into training, validation and test sets so the same registered domain and normalized URL are not shared across splits.

### Models compared

- Logistic Regression
- Random Forest
- Gradient Boosting
- HistGradientBoosting
- Support Vector Machine

The saved primary model is a calibrated RandomForestClassifier.

The decision policy uses saved probability thresholds:

- allow — below the warning threshold
- warn — between warning and block thresholds
- block — at or above the block threshold

The browser integration invokes the phishing runtime without shell execution and passes navigation targets through an argument array.

### URL features

The reusable feature extractor includes:

- URL, hostname, path and query lengths
- dots, subdomains, hyphens and digits
- digit ratio and special-character counts
- path segment and query parameter counts
- entropy
- IP-host and explicit-port indicators
- HTTPS, punycode, @ and double-slash-in-path indicators
- suspicious TLD and URL-shortener indicators
- suspicious keyword and brand-like term counts
- encoded-character ratio
- repeated-character patterns
- hostname/path token counts

Runtime detection does not depend on WHOIS, DNS, live reputation lookups, page-content requests, heuristic score bonuses or forced probability floors.

---

## Fingerprint Guard V2

Fingerprint Guard V2 is implemented as a coherent profile rather than independent random spoofing of individual APIs.

The browser:

- Uses a session secret generated at browser startup.
- Derives deterministic per-origin/per-surface values.
- Keeps protected values stable during a session.
- Changes the session profile between browser sessions.
- Normalizes HTTP headers and JavaScript-visible identity so they remain consistent.

### Known limitations

Some fingerprint surfaces are outside the safe scope of JavaScript-level browser controls:

- TLS JA3/JA4
- HTTP/2 fingerprinting
- QUIC/HTTP/3
- TCP/IP/JA4T characteristics
- DNS resolver identity
- IPv6 routing behavior
- Full WebGPU adapter fingerprints
- Complete CSS installed-font isolation

BrowserLeaks and TraceReveal are external validation/reference tools only. SecureSphere does not require them to provide its fingerprint protection.

---

## Project Structure

The repository contains the main application, machine-learning pipeline, routing services, security-audit implementation and packaging resources.

```text
.
|-- blockchain/
|   |-- contracts/
|   |-- hardhat.config.js
|   +-- test/
|-- config/
|-- docs/
|-- ml/
|   |-- models/
|   |-- runtime/
|   |-- training/
|   +-- tests/
|-- scripts/
|   |-- packaging/
|   |-- phishing/
|   |-- security-audit/
|   +-- ...
|-- services/
|   +-- ip-relay/
|-- src/
|   |-- core/
|   |-- features/
|   |   |-- fingerprinting/
|   |   |-- ip-anonymity/
|   |   |-- phishing/
|   |   |-- security-audit/
|   |   +-- tracker-blocking/
|   |-- renderer/
|   |-- browserPreload*.js
|   |-- main.js
|   +-- preload.js
|-- vendor/
|   |-- phishing/
|   |-- relay/
|   |-- security-audit-anvil/
|   +-- tor/
|-- package.json
|-- .gitattributes
+-- README.md
```

The packaged phishing runtime under vendor/phishing/win32/SecureSpherePhishingRuntime is maintained using **Git LFS**.

---

## Requirements

### Development

- Windows 10/11
- Node.js and npm
- Python 3.x for development-time ML inference/training
- Git
- Git LFS
- Required Python packages from ml/requirements.txt when using the development Python pipeline

The production Windows package contains the required phishing runtime and does not require the end user to configure a Python environment for phishing detection.

---

## Clone the Repository

Git LFS is required because the packaged phishing runtime is stored as LFS-managed content.

```cmd
git lfs install
git clone https://github.com/suma3100/AI-Enhanced-Privacy-Browser.git
cd AI-Enhanced-Privacy-Browser
git lfs pull
```

Do not disable Git LFS when cloning this repository; the packaged phishing runtime contains the executable and model/runtime dependencies required by the Windows build.

---

## Development Installation

From the repository root:

```cmd
npm install
```

For development-time Python inference:

```cmd
python -m venv .venv
.venv\Scripts\activate
pip install -r ml\requirements.txt
```

Run the browser:

```cmd
npm start
```

> **Relay note:** the academic Standard Privacy relay uses private deployment credentials and configuration. Relay secrets are intentionally not committed to the repository. Do not add relay tokens, SAS URLs, private keys or other credentials to Git.

---

## Windows Packaging

The project uses Electron Builder.

Directory build:

```cmd
npm run pack
```

Windows installer:

```cmd
npm run dist
```

The Windows installer is generated as:

```text
SecureSphere-Setup-<version>.exe
```

The packaged build contains the Windows Tor runtime, packaged phishing runtime, relay CA/bootstrap resources used by the authorized academic deployment, and the standalone Anvil runtime used by the Security Audit feature.

Private relay credentials must never be committed to Git.

---

## Testing

### Syntax checks

```cmd
npm run lint:syntax
```

### Tracker blocking

```cmd
npm run test:blocker
```

### Phishing integration

```cmd
npm run test:phishing
```

### Standard Privacy relay

```cmd
npm run test:standard-privacy
npm run test:relay-bootstrap
```

### Tor

```cmd
npm run test:tor
```

### Fingerprint Guard

```cmd
npm run test:fingerprint
npm run test:fingerprint:electron
npm run test:fingerprint:browserleaks
npm run test:fingerprint:webgl
npm run test:fingerprint:fonts
npm run test:fingerprint:audio
npm run test:fingerprint:external
```

The strict font validation command is also available:

```cmd
npm run test:fingerprint:fonts:strict
```

The strict installed-font check is expected to expose a known limitation of stock Electron/Chromium font metrics; this does not mean that the entire Fingerprint Guard is disabled.

### Security Audit

The repository contains self-tests for the audit contract, adapter, anchoring, verification and UI integration. Development environments can run the corresponding `audit:*` from package.json.

---

## Security Design

SecureSphere applies several Electron hardening measures:

- `contextIsolation: true`
- `nodeIntegration: false`
- Sandboxed renderers/webviews where applicable
- Validated IPC boundaries
- Unsafe protocols restricted
- Python inference launched without shell execution
- TLS certificate validation for the Standard Privacy relay
- Fail-closed relay authentication
- Local/private destination restrictions in the relay
- Separate browser sessions for privacy-routing modes

The project is designed to make security boundaries explicit rather than relying on a single privacy mechanism.

---

## Limitations

SecureSphere is an **academic prototype**, not a production browser.

Important limitations include:

- URL-only phishing detection cannot detect every attack that depends on page content or post-load behavior.
- The phishing model can produce false positives and false negatives.
- Some suspicious URLs are warned rather than blocked.
- Tor introduces additional latency, particularly during first-time bootstrap.
- Fingerprint protection cannot fully control browser-engine, operating-system or network-stack fingerprint surfaces.
- Tracker/content-filter detection can reveal that blocking protection is active.
- Standard Privacy depends on availability of the relay service.
- The academic relay bootstrap uses deployment credentials that are intentionally kept outside the public Git repository.
- The current academic deployment is intended for controlled/trusted systems rather than unrestricted public enrollment.
- Blockchain audit storage is local and intended for academic demonstration rather than a public decentralized network.

---

## Future Work

Planned areas include:

- Public per-device relay enrollment and authentication
- Production-grade relay credential management
- More advanced phishing page/content analysis
- Redirect-chain analysis
- Domain reputation intelligence
- Additional deep-learning phishing models
- Background inference service to reduce process-start latency
- Signed model updates
- Further Chromium-level fingerprint isolation
- Broader deployment and public distribution infrastructure

---

## Academic Project

**Project:** SecureSphere — AI-Enhanced Privacy Browser

**Platform:** Windows desktop

**Technology:** Electron, Chromium, JavaScript/Node.js, Python, machine learning, ONNX Runtime, Tor, Azure relay infrastructure, Solidity/Hardhat/Anvil

The project combines privacy engineering, browser security, machine learning and blockchain-based audit concepts into a single academic prototype.

---

## License

This project is licensed under the MIT License.
