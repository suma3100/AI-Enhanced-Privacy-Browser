# SecureSphere IP Relay

This is the self-hostable remote relay for SecureSphere Standard Privacy mode.
SecureSphere replaces Tor as the default browsing route with a lower-latency
privacy relay while retaining embedded Tor as an optional strong-anonymity mode
through isolated Anonymous Tabs.

Standard Privacy is a fast single-hop IP-masking path:

```text
User
  |
  v
SecureSphere Relay
  |
  v
Website
```

The relay must be trusted. A relay operator can potentially observe connection
metadata, so this mode is not equivalent to Tor anonymity.

Strong Anonymity is available through New Anonymous Tab and uses Tor:

```text
User
  |
  v
Guard
  |
  v
Middle
  |
  v
Exit
  |
  v
Website
```

Tor provides stronger distributed anonymity at a higher latency cost.

This relay accepts authenticated TLS connections from the local SecureSphere
relay client and forwards outbound TCP traffic to the requested destination.

It is not an open proxy. Clients must know `SECURESPHERE_RELAY_AUTH_TOKEN`, and
TLS certificates are supplied outside the repository.

## Required Environment

- Node.js 20 or newer is recommended. Use the same major runtime family as the
  SecureSphere desktop build.
- `SECURESPHERE_RELAY_AUTH_TOKEN`: strong shared token, 24+ characters.
- `SECURESPHERE_RELAY_TLS_KEY`: path to the relay server private key.
- `SECURESPHERE_RELAY_TLS_CERT`: path to the relay server certificate.
- `SECURESPHERE_RELAY_PORT`: listening port, defaults to `9443`.
- `SECURESPHERE_RELAY_BIND_HOST`: listening address, defaults to `127.0.0.1`.
- `SECURESPHERE_RELAY_CONNECT_TIMEOUT_MS`: outbound TCP timeout, defaults to
  `8000`.

For production, run this behind normal host firewalling and process supervision.
Do not log browsing payloads or URLs. Rotate the token if it is exposed.

## Remote Relay Deployment

On the relay host or VPS:

```powershell
npm install
$env:SECURESPHERE_RELAY_AUTH_TOKEN = '<strong-random-token-24-plus-chars>'
$env:SECURESPHERE_RELAY_TLS_KEY = 'C:\path\to\relay.key'
$env:SECURESPHERE_RELAY_TLS_CERT = 'C:\path\to\relay.crt'
$env:SECURESPHERE_RELAY_BIND_HOST = '0.0.0.0'
$env:SECURESPHERE_RELAY_PORT = '9443'
node services/ip-relay/server.js
```

Open the selected TCP port, for example `9443`, in the VPS firewall/security
group. The certificate should be valid for the hostname used by the desktop
client. A public CA certificate is simplest. If you use a private CA, keep the
private key off client machines and give the desktop app only the CA certificate
with `SECURESPHERE_RELAY_CA_CERT`.

## Client Configuration

SecureSphere desktop reads relay client settings from environment variables:

- `SECURESPHERE_RELAY_ENABLED=1`
- `SECURESPHERE_RELAY_HOST=<relay-host>`
- `SECURESPHERE_RELAY_PORT=<relay-port>`
- `SECURESPHERE_RELAY_AUTH_TOKEN=<same-token>`
- `SECURESPHERE_RELAY_TLS_SERVER_NAME=<certificate-name>` when needed
- `SECURESPHERE_RELAY_CA_CERT=<path-to-private-ca-cert>` only when the relay
  certificate is not trusted by the OS/browser root store
- `SECURESPHERE_RELAY_TIMEOUT_MS=<milliseconds>` optional client timeout

Relay mode remains unavailable until these values point to a real relay.
SecureSphere Standard Privacy should fail closed when selected but unavailable;
Direct browsing is only for an explicit user-selected Off mode.

Do not disable TLS certificate validation. SecureSphere expects a valid relay
certificate or an explicit CA certificate file.

## Verification

Local tests can confirm TLS authentication, SOCKS5 CONNECT handling, relay TCP
forwarding, invalid-token rejection, and fail-closed behavior:

```powershell
npm run test:standard-privacy
```

A relay running on the same PC cannot prove public-IP masking. To verify real
Standard Privacy IP masking, deploy the relay on a separate VPS with a different
public IP, configure the desktop environment variables above, select Standard
Privacy, and run IP Privacy Check. The reported public IP should be the VPS or
relay egress IP, not the user's ISP IP.

## Tor Runtime

Do not commit a random Tor executable. The desktop app contains a managed Tor
runtime manager with configurable bundled-runtime paths. Production packaging
must place an official Tor runtime in the documented vendor/resource location
and should verify integrity before bundling. Development can still use an
existing local Tor SOCKS endpoint as a fallback.
