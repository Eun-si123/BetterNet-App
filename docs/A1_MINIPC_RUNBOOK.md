# A1 physical test runbook: owner's Ubuntu Mini PC gateway + owner's phone

**Status: A1 NOT PASSED.** First owner attempt (2026-12-28): the full
gateway check passed on mobile data, then every 2-minute test stopped with
`WORKER_FAILED` within 4–8 s. The follow-up draft (see
[STATUS](STATUS.md#a1-owner-device-attempt-2026-12-28)) shows the cause in
the app and fixes likely causes; it needs a re-test. This
runbook exists because of [DEC-027](DECISIONS.md) (2026-12-28): the owner
chose their own Ubuntu Mini PC as the self-hosted gateway, reached through
their existing router port forward, and their own daily phone (expected
Android 16) as the handset. Only the owner runs these steps, by hand, during a
test session. It is not a deployment guide for a permanent or public relay,
and no agent deploys anything to the Mini PC.

Still open ([OPEN-005](DECISIONS.md)): the first public HTTPS destination and
DNS-over-TLS resolver, and the exact selected test app. Choose them before a
session and record them in the report.

## Risks to accept knowingly

**Internet-exposed port on a personal machine.**

- Anyone on the Internet can reach the forwarded port. Scanners will find it.
  Every request still needs the bearer token and can only reach the two
  configured destinations, but the [reference gateway](../gateway/README.md)
  is a small test component with **no independent security review** and no
  rate limiting. It logs one outcome line per session (no token or address).
- It serves up to 8 clients at once (`--max-clients`) and refuses the rest;
  a scanner holding connections uses slots until its 10 s handshake/header
  timeouts end them.
- The gateway process can read its TLS private key and sees which
  destinations the phone reaches. Run it as an unprivileged user, not root.
- Mitigation: open the port only during a session, stop the gateway right
  after, use a fresh random token every session, and keep the router forward
  and firewall rule limited to this one TCP port.

**Daily phone.**

- Android VPN permission is device-wide and may stay granted after the test.
  Another VPN (work, personal) must be off; an always-on VPN must be disabled.
- During the test the selected app may lose access to every destination except
  the approved one, for about 2 minutes. **Do not select a critical app**
  (banking, main messenger, authenticator). Prefer a secondary browser
  installed only for this test.
- The debug APK is unsigned for release, side-loaded, and pre-alpha. Install
  it only as `io.betternet.next`, never over a signed release, and uninstall
  it when you are done.
- On mobile data the test uses metered data. Copying debug events puts text
  on the clipboard, which other apps can read.

## 1. Prerequisites on the Mini PC

- A DNS hostname for the gateway (your own domain or a dynamic-DNS name) with
  an **A record** pointing at your public IPv4 address. Publish no AAAA record
  for it: this gateway listens on IPv4 only.
- The existing router forward: external TCP `PUBLIC_PORT` → Mini PC
  `LAN_IP:LAN_PORT`. TCP only, one port, a non-standard high port is fine.
- Python 3 and a checkout of this repository at the commit you test.
- Outbound access from the Mini PC to the destination IP on 443 and the DNS
  resolver IP on 853.

## 2. TLS certificate: how the Android client checks it

Read from `GatewayTls.kt` on `main`: the app opens TLS to the gateway with
Android's **default** `SSLSocketFactory`, TLS 1.2/1.3, and
`endpointIdentificationAlgorithm = "HTTPS"`. There is **no certificate pinning
and no `network_security_config`**, so the app trusts only Android's
**system** CA store and requires the certificate to name the gateway hostname
you type in the app. Consequences:

- A **self-signed or private-CA certificate fails** the app's gateway TLS
  check, even if you install it as a user CA on the phone. That is intended;
  do not weaken the client to accept it.
- For the phone you need a certificate from a publicly trusted CA for the
  gateway hostname, for example a short-lived Let's Encrypt certificate. The
  DNS-01 challenge avoids opening port 80:

      sudo certbot certonly --manual --preferred-challenges dns -d GATEWAY_HOST

  Public CAs log issued names in Certificate Transparency, so the hostname
  becomes publicly visible. Use a test-only name you can delete later.
- Copy the chain and key to a directory only the test user can read:

      mkdir -p ~/betternet-a1 && chmod 700 ~/betternet-a1
      sudo cp /etc/letsencrypt/live/GATEWAY_HOST/fullchain.pem ~/betternet-a1/cert.pem
      sudo cp /etc/letsencrypt/live/GATEWAY_HOST/privkey.pem ~/betternet-a1/key.pem
      sudo chown "$USER": ~/betternet-a1/*.pem && chmod 600 ~/betternet-a1/*.pem

- A throwaway self-signed certificate is useful only for a loopback rehearsal
  on the Mini PC itself (it cannot satisfy the phone):

      openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
        -keyout /tmp/a1-key.pem -out /tmp/a1-cert.pem

## 3. Test token

Generate a fresh base64url token for each session and keep it out of shell
history:

    python3 -c 'import secrets; print(secrets.token_urlsafe(32))'
    read -rs BETTERNET_TEST_GATEWAY_TOKEN && export BETTERNET_TEST_GATEWAY_TOKEN

Type the same token into the app's password-style credential field. The app
keeps it in memory only. Never commit, paste or screenshot it.

## 4. Firewall and gateway

If `ufw` already manages this server, add only this rule (do not run
`ufw enable` without first checking it keeps SSH and your other services):

    sudo ufw allow proto tcp to LAN_IP port LAN_PORT comment 'BetterNet A1 test'

Run the gateway in the foreground, bound to the LAN address behind the port
forward. A non-loopback `--bind` is refused unless
`--allow-non-loopback-bind` is given; wildcard `0.0.0.0` is always refused:

    python3 gateway/loopback_gateway.py \
      --cert ~/betternet-a1/cert.pem --key ~/betternet-a1/key.pem \
      --https-ip DEST_IP_1 --https-ip DEST_IP_2 --dns-host DOT_HOST --dns-ip DOT_IP \
      --bind LAN_IP --port LAN_PORT --allow-non-loopback-bind

Give one `--https-ip` per A record of the test host (up to 8). Resolve them
right before the session, for example `dig +short A example.com @8.8.8.8`
(on 2026-12-28 that returned two IPs, `172.66.147.243` and `104.20.23.154`;
a CDN may rotate them). Enter **the same list** in the app's *Website IPs*
field, or tap *Look up IPs* and compare. `DOT_HOST`/`DOT_IP` are the
DNS-over-TLS resolver the phone uses through the gateway (app default
`dns.google`, so `--dns-host dns.google --dns-ip 8.8.8.8`); the names must
match exactly or the gateway answers `403`.

Defaults: 8 clients, 10 s handshake/header/upstream connect, 120 s and
8 MiB per direction per tunnel, 1 KiB CONNECT header. Change them with
`--max-clients`, `--handshake-timeout`, `--header-timeout`,
`--connect-timeout`, `--session-seconds` and `--max-bytes` (bounded; see
`--help`). Keep the terminal visible: each session prints one line such as
`session 3: 200 dns relay ended: upstream_eof, up 180 B, down 412 B (0.6s)`
or `session 4: 403 forbidden (bad token, header or target) (0.1s)`. Copy
these lines into the report next to the app's debug log.

**When not testing:** stop the gateway with Ctrl+C, then

    sudo ufw delete allow proto tcp to LAN_IP port LAN_PORT
    ss -ltn | grep ':LAN_PORT' || echo 'nothing listening'

and consider disabling the router forward until the next session. Unset the
token (`unset BETTERNET_TEST_GATEWAY_TOKEN`).

## 5. Phone checklist (A1)

The Start button, about 120 s auto-stop and A1 debug events exist only in the
debug build of open [PR #20](https://github.com/Eun-si123/BetterNet-App/pull/20)
and the follow-up re-test draft based on it, **not** on `main`. For the
re-test use the follow-up draft's APK. A `main` debug APK only has the two
diagnostic probes.

1. **APK.** Open the Android CI run for the exact PR #20 head commit, download
   the `betternet-app-debug-<sha>` artifact (sign-in to GitHub required).
   Artifacts **expire after 7 days**; if it is gone, re-run that workflow.
   Check `SHA256SUMS` and that `BUILD_INFO.txt` names the commit you expect.
   Install by temporarily allowing unknown apps for your file manager, then
   turn that permission off again.
2. **Record** phone model, Android version and build number, APK commit, app
   package/version, gateway host:port, destination host/IP and resolver.
   Android 16 has not been verified with this app yet.
3. Turn off any other VPN. Use mobile data if your router does not support
   NAT loopback (reaching your own public IP from home Wi-Fi often fails).
4. **Select one app** (a non-critical browser).
5. **Set up gateway:** *Gateway address* `GATEWAY_HOST:PUBLIC_PORT`,
   *Access token*, *Test website* (default `example.com`) and *Website IPs*
   (the same list as `--https-ip`). *Advanced* holds the DNS-over-TLS server
   (default `dns.google`). Everything except the token is remembered.
6. **Check:** *Check TLS* must show `TLS: OK`; then *Full check* must show an
   HTTP status. On failure the screen shows the stage and a redacted error,
   e.g. `GATEWAY_TLS: SSLHandshakeException: ...` (certificate or hostname),
   `GATEWAY_TCP: ... timed out` (port forward or firewall), `GATEWAY_CONNECT:
   ... HTTP 403` (token or IP list mismatch).
7. *Allow VPN* and accept Android's dialog.
8. **Start** *Start 2-min test* within 60 s of the successful full check.
9. In the selected app, open `https://DEST_HOST/` in a fresh/private tab.
   Pass only if a **real page loads with a valid certificate**, not a cached
   copy or an error page.
10. **Other apps unaffected:** while the test runs, use an unselected app or
    browser to load a different site; it must work normally and not depend on
    the gateway.
11. **Auto-stop:** after about 120 s (or 8 MiB of TUN traffic) the VPN key
    icon and BetterNet notification disappear, or press Stop. Confirm in
    Android Settings that no VPN is active.
12. **Copy the debug log:** *Debug log*, review the text, *Copy*, and paste it
    into the test report with the gateway's session lines. `FLOW_FAILED`
    lines are single flows that failed while the test kept running;
    `WORKER_FAILED [STAGE] ...` says where the test stopped. The last error
    is also shown under the Start button. Clear the clipboard afterwards.
13. Stop the gateway and close the port (section 4). When finished with all
    sessions, remove BetterNet's VPN entry and uninstall the debug APK.

Report the result as PASS, FAIL or NOT RUN with the fields in
[status reporting](STATUS.md#reporting-and-acceptance). One session on one
phone is evidence for that device and build only; judge A1 against
[Milestone A](MILESTONE_A.md) and the [verification strategy](TEST_STRATEGY.md).
