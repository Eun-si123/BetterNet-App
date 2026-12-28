# Architecture and technical boundaries

**Design review document, 2026-11-08; branch and merge state rechecked 2026-12-09.** Separate what actually exists on `main` — including the dormant A1 code merged from [PR #7](https://github.com/Eun-si123/BetterNet-App/pull/7) — what remains under review in [open PR #20](https://github.com/Eun-si123/BetterNet-App/pull/20), and proposed future interfaces. Do not read a diagram as an active Android service.

## Existing Android default branch (`MAIN`)

- [`MainActivity.kt`](../app/src/main/java/io/betternet/next/MainActivity.kt): local network-state display, test-app selection, read-only VPN readiness, an explicitly confirmed gateway TLS readiness probe and one authenticated CONNECT diagnostic; no production traffic forwarding, no VPN start and no service start.
- [`AppChoice.kt`](../app/src/main/java/io/betternet/next/AppChoice.kt), [`VpnReadiness.kt`](../app/src/main/java/io/betternet/next/VpnReadiness.kt), [`ConnectionState.kt`](../app/src/main/java/io/betternet/next/ConnectionState.kt): local selection, readonly readiness and status primitives.
- [`AndroidManifest.xml`](../app/src/main/AndroidManifest.xml): `ACCESS_NETWORK_STATE`, plus `INTERNET` for a future consented gateway dial and `FOREGROUND_SERVICE`/`FOREGROUND_SERVICE_SYSTEM_EXEMPTED` for future foreground ownership of the restricted test path, and the dormant `.SelectedAppVpnService` (`BIND_VPN_SERVICE`, `foregroundServiceType="systemExempted"`, `SUPPORTS_ALWAYS_ON=false`). A declaration starts nothing: it initiates no VPN consent, TUN, capture or network request.
- Dormant A1 components, merged from PR #7 and already in the default branch: the fail-closed `SelectedAppVpnService` builder/activation boundary, `RestrictedTun*` ownership/lifecycle/pump/session, per-packet ingress and DNS/TCP primitives, verified gateway TLS and scoped HTTP CONNECT clients, diagnostic probes, and the **loopback-by-default** Python reference gateway (non-loopback bind only with explicit acknowledgement, DEC-027) in [`gateway/`](../gateway/loopback_gateway.py) with its tests. No code starts the service or invokes activation, so they forward nothing; `MAIN` status does not imply a device pass.
- [Android CI](../.github/workflows/android.yml): JVM tests, Lint and debug APK with SHA/artifact checksums, plus the isolated loopback gateway tests, the Linux netem regression and the merged-manifest always-on audit. Neither an APK nor a CI pass establishes selected-app connectivity.

## Under review in open PR #20 (not default-branch code)

[PR #20](https://github.com/Eun-si123/BetterNet-App/pull/20), which absorbed #22 and the TCP fix from #19, proposes a debug-only, explicit one-use activation handoff after an approved HTTPS probe: scoped DNS/HTTPS host routes, notification Stop, an independent 120s watchdog, an 8 MiB combined TUN budget and a local opt-in diagnostic event preview. Release builds refuse activation. It is not part of the default-branch APK, and a real device's selected-app HTTPS response is **NOT RUN**. No home-server deployment or general Internet relay is in use.

## Intended high-level path — after consent and A1 proof

```text
User / Android UI  -- explicit app + network + fallback choice -->  Scoped Android VPN controller
        |                                                            |
  local privacy/report preview                              Android VpnService permission
        |                                                            |
        +---- optional user-confirmed report                 TUN / packet owner (one app)
                                                                     |
                                                         validated DNS/TCP/UDP dispatch
                                                                     |
                                                         protected + bound socket
                                                                     |
                                                           authenticated TLS/CONNECT
                                                                     |
                                                        approved gateway / exit policy
                                                                     |
                                                             remote HTTPS destination
```

The TUN controller must *never* connect its own gateway through its own VPN recursion. The actual user app's HTTPS destination identity must be checked by its endpoint TLS, separate from authenticating the gateway. Some HTTPS variants use QUIC/UDP and need new approval/testing, not hidden fallback to arbitrary interception.

## Proposed design boundaries — **not implemented**

| Boundary | Responsibility | Safeguard / failure behavior |
| --- | --- | --- |
| Android UI and consent | App selection, profile, operator/cost display, Stop, log review | Never infer OS VPN approval; no one-click hidden full-device interception |
| Capability registry (internal, static/versioned) | Track **installed/available** separately from **enabled/disabled** and enforce dependencies before any optional task | No arbitrary third-party code loading, no implicit permission escalation, no false APK-size claims |
| Route policy | Evaluate direct vs authenticated relay, battery/data budgets, configured strictness | Strict block policy is never silently downgraded; direct fallback clearly surfaced |
| Path adapter | Android protected/bound sockets, TCP/UDP where actually supported | Respect chosen non-VPN underlying network; changes revalidated |
| Gateway/volunteer client | Authenticate selected operator, authorize destination, quotas and protocol | Fail on invalid trust, expired credentials, quota, or host mismatch; don't use unknown fallback |
| Optional sharing feature | Built-in send/receive with independent sessions and integrity | Explicit peer/recipient, grants, revocation, consent, no broad access to local storage |
| Telemetry/reporting | Local bounded diagnostic stream and opt-in preview/export | No remote collector by default; scrub and separate explicit send confirmation |

The default APK should remain small. Future installation/removal strategies must be designed for the actual channel: GitHub APKs lack automatic Play Feature Delivery; possible future Play App Bundles can use audited on-demand dynamic modules. See [feature packaging and lifecycle](FEATURE_MODULES.md). This is a **design** and does not mean modules can currently be removed.

Avoid a universal packet/plugin interface until an actual accepted feature requires one. Modules may share a small validated transport/identity API, but package and permission boundaries must follow the actual implementation and Android restrictions.

## Connection lifecycle and failure path (proposed)

`OFF → USER_SELECTED → OS_CONSENTED → NETWORK_PRECHECK → AUTHENTICATED → ACTIVE → STOPPING → OFF`.

A failed prerequisite returns a visible failure without starting capture. Revoke, underlying network loss, app uninstall/identity change, socket-protection failure and process restarts must stop the owned session. Do not revive a TUN worker after its cancellation without a new explicit, validated transition. The path's deadline must cover sequential authorization steps; timeouts do not prove a hard interruption of a blocking OS call.

**Important Android risk:** a claimed strict/block mode cannot promise zero-leak behavior if the VPN process crashes and the operating system routes outside the tunnel. It needs a real-device-supported Android lockdown/always-on policy, OS/version matrix and explicit disclosure. The dormant `SelectedAppVpnService` on `main` deliberately sets `SUPPORTS_ALWAYS_ON` to `false`. Treat strict as **design-only / unavailable for public claim** until OS behavior is independently proven. Daily direct fallback also must respect the explicitly chosen per-app scope and any external VPN.

## Network and server protocol evolution

Initial A1 is a narrow selected-app HTTPS proof. Transport adaptations, volunteer discovery, multiple hops, transfer scheduling, or a broader UDP/QUIC path have independent gates; do not add a remote-access server or expose a listener because the architecture diagram mentions one. Volunteer node role/cost/identity policy belongs in [server nodes](SERVER_NODES.md), security issues in [security and privacy](SECURITY_PRIVACY.md), completion claims in [verification](TEST_STRATEGY.md).

**Independent codebases:** BetterNet-private is a separately held experimental research area with a similar broad purpose. BetterNet-App does not build against it. Built-in sharing can pursue goals similar to DataNetShare but does not require DataNetShare's code, protocol, install or server. See [feature modules](FEATURE_MODULES.md).
