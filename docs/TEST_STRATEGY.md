# Validation, QA and release evidence

**No claim without a relevant test.** Documentation and unit tests are useful; none substitutes for a real Android selected-app HTTPS request. Each test report must distinguish local fixture, CI, emulator, real device and live network. See [status](STATUS.md) and [Milestone A](MILESTONE_A.md).

## Evidence ladder

| Level | What it proves | What it **does not** prove |
| --- | --- | --- |
| Static/code/document checks | Compilation, expected security checks, link integrity and structure | Runtime packet delivery, real network improvement |
| Unit tests | Parser, state transitions, refusal, failure handling and controlled fake components | Android lifecycle, real VPN consent or actual destination access |
| Isolated integration / localhost TLS | Verified TLS, CONNECT framing, DNS/TCP over controlled loopback, error/cleanup | Public Internet, volunteer node trust, mobile radio behavior |
| Android emulator | Selected API/OS integration under emulator limitations | OEM/background/physical radio and data-charge behavior |
| **Physical Android selected app** | Actual end-to-end app result, OS permission, TUN and route boundaries | Performance benefit across networks without comparisons |
| Matched real-workload OFF vs ON | Repeatable benefit or regression in a specified environment | General improvement for every app/network |
| Safe operator pilot | Authorized node authentication, revocation, quota and live robustness | Public free relay service readiness or anonymity |

## Gate-by-gate verification matrix

| Gate | Positive test | Must-fail / negative cases | Status |
| --- | --- | --- | --- |
| A0 | Build APK; launch, inspect local network/app status | Missing app, rejected permission, no accidental gateway or VPN start | `PARTIAL`; physical checks `NOT RUN` |
| A1 | Explicit app's real HTTPS request returns correct independent endpoint response through approved relay | Other app not captured, wrong TLS cert, revoked consent, disconnect, OS kill/reboot, TCP/IPv4/IPv6/MTU, wrong DNS, quota and stop race | `NOT RUN (DEVICE)` |
| A2 | Same browser/message/video task with BetterNet OFF vs ON over controlled impairment and ordinary network | Tunnel worse than direct; battery/data cost, packet loss burst, path switching; no fabricated speedup | `NOT RUN` |
| A3 | Auto route/transport choices recover better when justified | Flapping, direct fallback violating strict policy, user data cap, unknown relay, QUIC/UDP failure | `PLANNED` |
| Built-in sharing | Send/accept/verify a selected file inside two compatible BetterNet installs | No DataNetShare install, unauthorized receiver, wrong hash, interrupted/duplicate/resume, path traversal, no port exposure | `PLANNED` |
| User-controlled optional features | Enable/disable each feature and measure core-only vs installed footprint for the **actual distribution channel** | OFF must stop background work; invalid dependency, interrupted install, false space saving, uninstall during transfer, retained user files and reinstallation | `PLANNED` |
| Diagnostics | User chooses log → sees exact redacted payload and recipient → sends or declines | No upload on open/cancel/crash, removal of sensitive fields, retention limits and recipient mismatch | `PLANNED` |
| Community nodes | Signed verified list + manually added unverified node; operator permission and quotas | Forged directory, revoked node, unpaid surprise fees, abuse, resource exhaustion and expired identity | `PLANNED` |

These are criteria, **not a claim that tests currently exist**. Do not infer any percentage of completion from checked boxes.

## First physical Android A1 test procedure (do not run without approved endpoint)

1. Record device model, Android build, source SHA, debug/signature identity, selected app package/version, exact test URL and separately approved gateway address/trust mode. The tests must avoid personal server infrastructure unless explicitly authorized (DEC-027 authorizes only the owner's own Mini PC gateway and phone for A1; see the [runbook](A1_MINIPC_RUNBOOK.md)).
2. Capture a baseline without BetterNet: selected browser loads an independently verifiable HTTPS response; one unrelated app uses its normal path. Record DNS, TCP or HTTP/3 behavior actually used.
3. Explicitly select **one** app, choose supported non-VPN Android network, inspect cost/privacy policy, request OS VPN permission, and start supported scoped route. Verify owned TUN and gateway protection before treating any packet as routed.
4. Repeat the same endpoint request with BetterNet, verify source/destination response and successful browser display, independent upstream auth and certificate identity. Confirm a different app's traffic did not enter BetterNet.
5. Stop, revoke VPN, disconnect Wi-Fi/cellular, switch background/foreground, lose gateway mid-transfer and test bounded cleanup. When strict policy is claimed, additionally verify actual Android lockdown and no direct escape on crash and restart; **not proven at present**.
6. Record exact PASS/FAIL/BLOCKED with logs scrubbed locally and screenshots only when necessary. Include unintended traffic, hangs and metered-data cost. Roll back to no VPN after tests.

**First workload candidates:** controlled HTTPS browser (A1); browser and messenger actions next; YouTube playback, QUIC/UDP, DRM and adaptive bitrate separately, never assumed from a TCP-only success. No claim about unsupported games/voice.

## Read-only Android device availability preflight

Run python scripts/a1_android_preflight.py only after connecting a test
phone over authorized ADB. Windows Python or Linux can locate Android
platform-tools from PATH, ANDROID_HOME/ANDROID_SDK_ROOT or explicit --adb.
Exactly one authorized device is required (use --serial for more than one).
The preflight checks API 26+, installed BetterNet package and debug-only
run-as. It does not show serial values, read app files, request VPN consent,
install an APK, send traffic or verify the selected browser. If no phone
is connected, report NOT RUN (BLOCKED). The independent gateway and
unselected-app isolation checks remain additional hard requirements.

## Experimental debug A1 activation gate (not yet DEVICE PASS)

JVM checks on a never-started service seam: only an exact one-use in-memory
handle can claim a session, release builds and unknown actions refuse all
starts, no user credential is carried in the Intent, the recently verified
gateway lease is bound to exact app/config and underlying Network, stale/
reversed time invalidates the lease, and the TUN pump automatically exits after
the configured monotonic test duration. Verify English/Korean warnings and the
non-debug UI exclusion in the APK. JVM success cannot establish Android
foreground-service legality, OEM permission behavior or actual routing.

On an explicitly approved test Android device (and **only** after an authorized
independent gateway/HTTPS endpoint exists): exercise a chosen disposable app
and another unrelated app. Verify permission refusal leaves both untouched;
verified gateway HEAD does not start a VPN; time-limited debug start enables
only the two host routes; correct DNS→TCP→HTTPS response reaches the selected
app; the other app never enters the tunnel. Revoke/Stop/timeout/background
and OS process kill must tear down TUN and sockets and permit returning to
direct Internet. Repeat on dual-stack and loss/delay, record Android version,
SHA, exact expected/observed behavior and failure logs **without tokens**.
If the test cannot run, report A1 as `NOT RUN (DEVICE)`, not `PASS`.

## A1 owner re-test fixes (2026-12-28 draft)

JVM regressions (local harness and hosted CI): a gateway-side I/O failure of
one DNS or HTTPS flow is reported as `FLOW_FAILED` with its stage and the
test continues; a TUN write failure, non-I/O revalidation failure or four
consecutive failed flows still stop it (`RestrictedTestTunDispatcherTest`).
Multi-A-record DNS answers grant every approved IP and drop unapproved ones
from the delivered reply; EDNS padding options are accepted
(`DnsDestinationBindingTest`). Failure text is redacted (`A1FailureDetailTest`,
`RestrictedTestConfigurationTest`). Gateway tests cover repeated `--https-ip`,
bounded timeout flags, a stalled client not blocking a second or reconnecting
client, and refusal beyond `--max-clients`. Whether these remove the observed
`WORKER_FAILED` is a device question: **re-test required**.

## A1 opt-in diagnostic privacy and lifecycle regression

Check the debug-only View/Copy/Clear event UI. Only user-triggered preview
may expose the finite event ledger; the second Copy action writes only
reviewed text to clipboard. Neither recording nor viewing persists, uploads,
collects IPs/domains/tokens, accesses private logs or auto-copies.
Validate the pure JVM journal: fixed event enum, relative timestamps,
clock rollback, at most 64 retained entries, oldest eviction, clear reset,
concurrency and typed quota refusal with no numeric/session/secret payload.
Release builds must not show the diagnostic controls. A successful
START_ACCEPTED code never counts as real A1 browser connectivity evidence;
physical Android UI, clipboard and service-lifecycle observations remain
NOT RUN (DEVICE).

## A1 crossed TCP data/ACK ordering

For IPv4 and IPv6, exercise SYN/ACK setup, a pending server response, and an
in-order client payload carrying the unchanged cumulative ACK. The payload
must reach the upstream exactly once; its delivery ACK uses SND.NXT, even
at sequence-number wraparound. Replaying that client packet re-ACKs without
an upstream write, the pending response remains retriable, and only the
exact full response ACK retires it. Keep partial/future ACK, wrong tuple,
wrong sequence, checksum and receive-window negative tests. This is a
packet/stream fixture, not a selected Android app or WAN TLS success.

## A1 debug test dual-direction TUN byte quota

JVM regression tests verify a single 8 MiB (8 * 1024 * 1024 bytes) budget
for all TUN ingress and egress combined, not separate per-direction budgets.
A byte that crosses the ceiling must reject forwarding, discard that packet,
close the session and release the descriptor once. Exact-limit packets must
still work; malformed ingress packets count; outbound over-budget responses
must never be partially written. Concurrent counter operations cannot exceed
the limit and no integer wrap can increase it. The gateway and radio/TLS
overhead are not TUN bytes and are not claimed as a billing quota. Real mobile
data/battery measurements and test-phone shutdown remain NOT RUN (DEVICE).

## A1 debug timeout backstop and scope-change rollback

JVM tests exercise the pure single-use deadline scheduler: exactly 120 seconds,
expiry while a simulated packet owner is blocked, one callback only, cancellation
when the foreground service is destroyed/revoked, no rearming to prolong a user
grant, and refused/throwing scheduling failures with callback revocation.
Changing an approved gateway address, hostname, bearer credential or selected
application must clear the pending one-shot permission **before** requesting
a stop of the old service. Verify stop errors cannot make old handoffs
replayable. Actual Android Looper scheduling, service notifications, route
removal and OEM sleep/Doze remain **NOT RUN (DEVICE)**.

## A1 debug activation network-switch regression

Reproduce approval on Wi-Fi then switch the Android default Network to mobile
data or disconnected state before the service receives the one-use handle.
Refuse the test before foreground promotion, TUN establishment or bearer use.
Reject invalid and unknown handles and session replay. The pre-start Network
identity gate differs from the active-session gate because Android can make
the established VPN itself the default Network. JVM tests cover the pure
network-handle check, but actual switching, OS lifecycle and data billing
effects remain NOT RUN on a physical device.

## Dual-stack gateway regression (A1 draft)

For each restricted gateway path (read-only TLS probe, authenticated HTTPS
probe, dormant DNS-over-TLS and TCP CONNECT dispatcher), verify that a stalled
first IPv6/IPv4 TCP dial leaves time for a reachable alternate under the same
absolute timeout. A successful TCP connection must still have the original
remaining budget to verify TLS certificate/name and receive authenticated
CONNECT approval. Invalid TLS identity, post-connect timeouts, withdrawn VPN
scope and failed socket binding must **not** trigger another credential-bearing
attempt. Run both deterministic virtual-clock tests and bounded loopback TLS;
neither constitutes a physical-device A1 PASS.

## A1 browser A/AAAA ordering regression

Run both IPv4-approved A→AAAA→TCP and IPv6-approved AAAA→A→TCP
sequences through the same restricted dispatcher. The second query must
neither spend a new bearer credential nor erase the first, still-fresh
one-use grant. Check mismatched domain/QTYPE, expired grant, case-normalized
hostname and a retransmitted SYN; no arbitrary address may be authorized
and a grant must never be renewed. For *only* the approved hostname,
verify a locally synthesized NOERROR/NODATA response to the unsupported family,
with the original transaction ID and question, no resource records, no EDNS
echo, correct IPv4/IPv6 UDP/IP checksums, and **zero gateway socket/token use**.
Reject any other host, malformed packet, unsupported QTYPE or stale grant.
This deliberately filtered test answer must be disclosed to users; it is
not a real upstream DNS record assertion. The selected-browser DNS/TCP/HTTPS
result is still NOT RUN on a physical Android device.

## A2 performance design

- Record baseline network/path, geography, device/OS, selected app, server trust, Wi-Fi/mobile and cost constraints. Compare BetterNet OFF/direct vs ON using **same task** and network impairment; randomize AB/BA order and repeat enough to show variability.
- Include good networks, ordinary mobile, constrained rate, jitter, random and burst losses, high RTT, mid-session outage and route switching. An unavailable physical Internet path is a separately classified failure, not proof of a magical fallback.
- Report task success, p50/p95/p99 completion/stalls, jitter/RTT, time-to-recovery, video rebuffering, bytes overhead, CPU/wake time, energy and data cost. Include worsened cases and confidence/uncertainty; pre-define workload and success condition before testing.
- A latency-first profile should show lower **avoidable** delay without claiming to defeat propagation; a stability profile may trade throughput/energy for successful task completion. No single headline percent can substitute for per-condition evidence.

## APK footprint and user-choice evidence

For each future optional component measure **baseline signed APK/download size, on-device installed code/resources, cache/log/data, and peak install/update storage**, not just the build file size. Compare fresh core-only vs option installed on representative low-end Android and the chosen distribution channel. Verify each user-visible toggle only enables supported behavior and OFF stops its network/CPU/battery usage. On-demand downloadable files must have explicit consent, integrity/signature verification and an offline failure path. If a GitHub universal APK embeds optional code, label OFF accurately and do not count any reclaimed APK bytes until a real uninstaller/distribution demonstrates it. Validate preserving user-created files/settings on removal according to an explicit policy; never silently erase them.

## CI and change management

- Default branch: GitHub Actions compiles Android JVM tests, Lint and Debug APK with SHA/artifact checksums, and since [PR #7](https://github.com/Eun-si123/BetterNet-App/pull/7) merged it also runs the isolated loopback gateway tests, the Linux netem regression and the merged-VPN-manifest audit. Always check the exact workflow tied to the commit.
- Android CI restores Gradle dependencies with the official setup-gradle
  cache and retries ONLY observable Maven repository HTTP 429 rate limits,
  at most twice with bounded backoff. Non-429 build, Lint and test failures
  still fail immediately; retrying never waives test/provenance/APK checks.
  A successful cache hit is not test or device evidence.
- Documentation PRs run `python3 -m unittest discover -s scripts -p 'test_check_docs.py'` and `python3 scripts/check_docs.py` where available; link checks must also detect broken references and reject leaving the repository root.
- Keep release signing, secrets and third-party DNS/network requests out of documentation checks. A CI pass cannot establish user-device VPN behavior.
- Failures are useful evidence. Before retrying: record initial reproduction, isolate source/test/environment regression, fix the cause, repeat at the same gate and link new exact-head CI.

## Release evidence template

`Date | repo ref + full SHA | app version/OS/device | test stage | selected app and protocol | fixture or genuine endpoint | expected result | observed result | PASS/FAIL/BLOCKED/NOT RUN | privacy/traffic boundary | known limitations | rollback`.

A public experimental APK may be **diagnostic-only** while A1 forwarding is unverified; never turn its presence into a claim of full Internet optimization. Signed beta and stable require separately documented user/security acceptance.

## Separate-server A1 acceptance preparation (DEC-026)

The owner selected a separate test server; handset, server identity, operator authorization and independent HTTPS origin are not selected. The loopback reference remains local-only. Do not expose it by merely changing its bind address.

Before an approved field run, record a dedicated disposable server, its DNS name and publicly trusted TLS certificate, exact numeric HTTPS target and DNS-over-TLS resolver, source-client access restriction, disposable authentication, bounded test window, quotas and teardown. The origin should return a distinctive non-personal response independently verifiable. Validate selected-app versus unrelated-app isolation, OFF/ON result, denied bearer/target, Stop/revoke/timeout and no residual route. Do not persist actual tokens or network identities in public evidence. No purchase, deployment or network activation is approved by this document; report BLOCKED until specific operator/device/endpoints are authorized.

### Debug/release packaging guard

Android CI builds both the debug APK and an unsigned release APK (the latter is not uploaded). It verifies the merged manifests for both variants: VPN binding permission, exact intent action, foreground type, always-on opt-out, disabled backup and non-debuggable release application. Eight Python fixture tests exercise positive and negative cases; the APK secret scanner inspects both archives. This complements the existing JVM release-start refusal test; it is not proof of runtime Android consent or VPN isolation.
