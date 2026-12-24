# gorex-relay

Push relay for GoRex iOS Live Activities — the NET-003 design in
`si-mods/gorex` (`docs/NET-003-push-relay.md`). With the `DERP_*`
variables set, the same binary also runs the private DERP relay of
NET-004 (`docs/NET-004-public-relay.md`) on a second listener; without
them it is push-only.

Phones bind their ActivityKit push tokens here (signed by the phone's
device key); hosts POST signed push requests addressed by device key;
the relay holds the app's `.p8` and forwards to APNs. Hosts never see
tokens and hold no APNs credentials. Bindings live in a JSON file;
APNs `BadDeviceToken`/`Unregistered`/`410` responses drop the binding.

## API

| Route           | Body                                        | Signed by      |
|-----------------|---------------------------------------------|----------------|
| `POST /v1/bind`   | `{token, device, host, env}`                  | device key     |
| `POST /v1/unbind` | `{token}`                                     | device key     |
| `POST /v1/push`   | `{device, event, content_state, stale_date, dismissal_date, alert, priority}` | bound host key |
| `GET /v1/health`  | —                                           | —              |

Signature: `X-Gorex-Sig` = base64 ECDSA-P256 (ASN.1 DER) over the raw
body. Public keys are base64 X.509 SPKI. `env` is `production` or
`sandbox`.

## Configuration

```
LISTEN_ADDR            :8443
STORE_FILE             bindings.json
APNS_KEY_FILE          production .p8 path      (required)
APNS_KEY_ID            its key id               (required)
APNS_TEAM_ID           Apple team id            (required)
APNS_SANDBOX_KEY_FILE  sandbox .p8 path         (optional)
APNS_SANDBOX_KEY_ID    its key id
APNS_TOPIC             dev.gorex.ios.push-type.liveactivity
```

The `.p8` files must be scoped to the app's bundle id. Never commit
them; mount them into the container.

## DERP relay (optional)

A private DERP relay for the team (NET-004): hosts and clients meet on
it by node key instead of depending on the public tailcat fleet. It is
a *direct* listener — not behind the Cloudflare Tunnel, which cannot
carry its long-lived Upgrade connection or UDP STUN.

```
DERP_LISTEN_ADDR      :443             (unset keeps the service push-only)
DERP_HOSTNAME         derp.example.com → Let's Encrypt via autocert
DERP_CERT_FILE        TLS cert path    (with DERP_KEY_FILE, wins over hostname)
DERP_KEY_FILE         TLS key path
DERP_CERT_CACHE       data/derp-certs  autocert cache dir
DERP_HTTP_ADDR        :80              optional HTTP-01 endpoint (unset: TLS-ALPN-01 only)
DERP_STUN_ADDR        :3478            STUN on UDP; "off" disables
DERP_ALLOWED_FILE     data/derp-allowed.json
DERP_MAX_PER_SOURCE   64               connections per source IP
DERP_MAX_TOTAL        1024             connections in all
```

Exactly one TLS source is needed: `DERP_HOSTNAME` (autocert; the
TLS-ALPN-01 challenge answers on the DERP port itself, so
`DERP_LISTEN_ADDR` must be `:443`, or set `DERP_HTTP_ADDR=:80` for
HTTP-01) — or `DERP_CERT_FILE` + `DERP_KEY_FILE`. With none set the
DERP listener stays off and the log says why.

`derp-allowed.json` is the operator's allowlist, read on each
admission — edits need no restart:

```json
[{"key": "nodekey:<64 hex>", "name": "alice-laptop"}]
```

A missing or unparseable file admits **nobody** (the relay fails
closed and logs it). Setting `DERP_ALLOWED_FILE=` (explicitly empty)
runs the relay **open** — the self-host escape hatch.

## Self-hosting DERP

Run the same binary on a machine with a public address — a VPS, since
both ends must be able to dial the rendezvous. Give the machine a DNS
name (needed for a certificate clients trust), point `DERP_HOSTNAME`
at it, open the DERP port and UDP 3478, and put your node keys in
`derp-allowed.json`. On the GoRex host: `gorex remote relay HOST` (or
the relay row in Settings) with the host name. A machine behind NAT
cannot be its own public relay.

## Run

```
docker build -t gorex-relay .
docker run -v $PWD/data:/data -v $PWD/keys:/keys:ro \
  -e APNS_KEY_FILE=/keys/AuthKey_PROD.p8 -e APNS_KEY_ID=... \
  -e APNS_TEAM_ID=... -p 8443:8443 gorex-relay
```
