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

- `SECURESPHERE_RELAY_AUTH_TOKEN`: strong shared token, 24+ characters.
- `SECURESPHERE_RELAY_TLS_KEY`: path to the relay server private key.
- `SECURESPHERE_RELAY_TLS_CERT`: path to the relay server certificate.
- `SECURESPHERE_RELAY_PORT`: listening port, defaults to `9443`.
- `SECURESPHERE_RELAY_BIND_HOST`: listening address, defaults to `127.0.0.1`.

For production, run this behind normal host firewalling and process supervision.
Do not log browsing payloads or URLs. Rotate the token if it is exposed.

## Client Configuration

SecureSphere desktop reads relay client settings from environment variables:

- `SECURESPHERE_RELAY_ENABLED=1`
- `SECURESPHERE_RELAY_HOST=<relay-host>`
- `SECURESPHERE_RELAY_PORT=<relay-port>`
- `SECURESPHERE_RELAY_AUTH_TOKEN=<same-token>`
- `SECURESPHERE_RELAY_TLS_SERVER_NAME=<certificate-name>` when needed

Relay mode remains unavailable until these values point to a real relay.
SecureSphere Standard Privacy should fail closed when selected but unavailable;
Direct browsing is only for an explicit user-selected Off mode.

## Tor Runtime

Do not commit a random Tor executable. The desktop app contains a managed Tor
runtime manager with configurable bundled-runtime paths. Production packaging
must place an official Tor runtime in the documented vendor/resource location
and should verify integrity before bundling. Development can still use an
existing local Tor SOCKS endpoint as a fallback.
