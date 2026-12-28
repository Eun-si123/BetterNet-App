# A1 physical test runbook: owner's Ubuntu Mini PC gateway + owner's phone

**Status: preparation only. Nothing here has been run; A1 is NOT RUN.** This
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
  rate limiting or logging.
- It serves one client at a time; a scanner holding a connection can delay
  your test by a few seconds (handshake and header waits are bounded at 3 s).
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
      --https-ip DEST_IP --dns-host DOT_HOST --dns-ip DOT_IP \
      --bind LAN_IP --port LAN_PORT --allow-non-loopback-bind

`DEST_IP` is the numeric public IP of the approved HTTPS destination
(resolve it once, for example `dig +short A DEST_HOST`; a CDN may rotate it).
`DOT_HOST`/`DOT_IP` are the DNS-over-TLS resolver name and IP the phone will
use. Limits stay as on loopback: one client at a time, 1 KiB CONNECT header,
2 MiB per direction and 30 s per tunnel. A heavy page may hit those limits;
record that as an observation rather than raising limits.

**When not testing:** stop the gateway with Ctrl+C, then

    sudo ufw delete allow proto tcp to LAN_IP port LAN_PORT
    ss -ltn | grep ':LAN_PORT' || echo 'nothing listening'

and consider disabling the router forward until the next session. Unset the
token (`unset BETTERNET_TEST_GATEWAY_TOKEN`).

## 5. Phone checklist (A1)

The Start button, about 120 s auto-stop and A1 debug events exist only in the
debug build of open [PR #20](https://github.com/Eun-si123/BetterNet-App/pull/20),
**not** on `main`. A `main` debug APK only has the two diagnostic probes.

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
5. **Configure test path:** gateway hostname, `PUBLIC_PORT`, DNS TLS name,
   destination hostname, destination numeric IP, token.
6. **Probe:** "Check gateway TLS (no VPN)" must report identity verified; then
   "Check authenticated HTTPS gateway path (no VPN)" must report an HTTP status.
   A failure here usually means certificate, hostname, port forward or token.
7. Grant Android VPN permission when asked.
8. **Start** "Start 2-minute scoped VPN test (DEBUG)" within 60 s of the
   successful authenticated probe.
9. In the selected app, open `https://DEST_HOST/` in a fresh/private tab.
   Pass only if a **real page loads with a valid certificate**, not a cached
   copy or an error page.
10. **Other apps unaffected:** while the test runs, use an unselected app or
    browser to load a different site; it must work normally and not depend on
    the gateway.
11. **Auto-stop:** after about 120 s (or 8 MiB of TUN traffic) the VPN key
    icon and BetterNet notification disappear, or press Stop. Confirm in
    Android Settings that no VPN is active.
12. **Copy A1 debug events:** View A1 debug events, review the text, Copy, and
    paste it into the test report. Clear the clipboard afterwards.
13. Stop the gateway and close the port (section 4). When finished with all
    sessions, remove BetterNet's VPN entry and uninstall the debug APK.

Report the result as PASS, FAIL or NOT RUN with the fields in
[status reporting](STATUS.md#reporting-and-acceptance). One session on one
phone is evidence for that device and build only; judge A1 against
[Milestone A](MILESTONE_A.md) and the [verification strategy](TEST_STRATEGY.md).
