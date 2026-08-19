# SecureSphere IP Relay

This is the self-hostable remote relay for SecureSphere Standard Privacy mode.
It accepts authenticated TLS connections from the local SecureSphere relay client
and forwards outbound TCP traffic to the requested destination.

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

Relay mode remains unavailable and falls back to Direct until these values point
to a real relay.
