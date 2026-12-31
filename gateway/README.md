# Restricted test gateway (A1 reference, loopback by default, not deployed)

This **opt-in local test component** is an independent public implementation, not a copy of private research. It implements the same strict HTTP/1.1 CONNECT request shape as the dormant Android client. No production relay is provided, no credentials or certificates are bundled, and no Android app invokes it.

The listener binds **`127.0.0.1` by default**. A specific non-loopback IPv4 address is accepted only with `--bind ADDRESS --allow-non-loopback-bind`, for the owner's own Mini PC A1 test (DEC-027, see the [A1 Mini PC runbook](../docs/A1_MINIPC_RUNBOOK.md)); wildcard, broadcast, multicast, IPv6 and hostnames are always refused. It serves each TLS client on its own thread, up to `--max-clients` (default 8) at once with a `--backlog` of 16; further clients are closed at once rather than queued behind a long relay. It requires a TLS server certificate and a 16–256 character base64url bearer token supplied via `BETTERNET_TEST_GATEWAY_TOKEN`, and authorizes only `HTTPS_IP:443` (repeat `--https-ip` for each A/AAAA record of the one test host, at most 8) or `DNS_HOST:853` mapped to a preconfigured numeric `DNS_IP`. It never resolves a client-supplied hostname. Each CONNECT header is limited to 1 KiB. Defaults, each overridable within fixed bounds: TLS handshake, header and upstream connect 10 s (`--handshake-timeout`, `--header-timeout`, `--connect-timeout`), relay lifetime 120 s (`--session-seconds`) and 8 MiB per direction (`--max-bytes`). A relay stages at most one 4 KiB chunk per direction, so a peer that stops reading only pauses the tunnel until it drains or the session deadline ends it; no byte is lost to a partially accepted write. Each session prints one line to stderr with an outcome code (for example `403 forbidden`, `502 upstream dns connect failed: TimeoutError`, `200 https relay ended: upstream_eof`); never the token, request text or peer address. No client-supplied destination is used without exact bearer and authority checks. TLS certificate trust and hostname validation are the **client's** responsibility; never disable them.

For an operator-controlled, isolated Linux loopback test with an already prepared throwaway certificate/key and test-only token, run:

```sh
BETTERNET_TEST_GATEWAY_TOKEN='REPLACE_WITH_RANDOM_BASE64URL_TOKEN' \
python3 gateway/loopback_gateway.py \
  --cert /path/to/test-cert.pem --key /path/to/test-key.pem \
  --https-ip 127.0.0.1 --dns-host dns.example --dns-ip 127.0.0.1 --port 0
```

The example is intentionally local-only; port `0` chooses an ephemeral port. Apart from the owner's own time-limited A1 session in the runbook, do not publish, forward, tunnel or expose this listener, connect it to real endpoints, or use a production token without separate authorization, threat review, and deployment design. A loopback listener cannot be reached from an Android device on a different host. There is no persistent service management or rate limiting, Android VPN activation, or real selected-app Internet success. An isolated Linux namespace CI check now repeats the gateway loopback tests with 25ms ± 5ms delay and 3% configured packet loss; this is gateway-only impairment evidence, **not** an A2 OFF/ON comparison or a real Internet test. This is a bounded integration reference, not an Internet acceleration or censorship-bypass service.

Verify without external traffic:

```sh
python3 -m unittest discover -s gateway/tests -v
```

The tests generate a disposable TLS certificate, connect to an ephemeral loopback TLS listener, and mock the upstream socket with a local socket pair. They check accepted bytes, rejected bearer/authority, strict configuration, several approved HTTPS IPs, bounded timeout flags, that one stalled client does not block another or a reconnecting client, that clients beyond the limit are refused, and that the bind stays loopback unless a specific non-loopback address is explicitly acknowledged. A separate integration test uses independently generated gateway and HTTPS-origin certificates to complete an actual nested TLS handshake and HTTP request/response through the loopback relay; it is not Android or Internet evidence. Relay regressions use small kernel buffers so a peer that pauses longer than one send tick must still receive every byte, a client half-close must deliver its remaining request bytes before the origin sees EOF, a peer that never reads must end at the session deadline instead of raising, and the byte budget must stop the tunnel without over-delivering. No remote DNS, external network or public listener is used.

To repeat the isolated Linux gateway impairment check (requires `sudo`, `ip`, `tc`, and `runuser`):

```sh
bash scripts/verify-loopback-netem.sh
```

The script creates a disposable network namespace, modifies only its loopback qdisc, runs repository tests as the original non-root user, and removes the namespace on exit. It never changes the host qdisc or creates an external listener.
