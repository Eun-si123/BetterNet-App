# Security and privacy boundaries

**Scope:** prospective Android client, first-party built-in sharing, authenticated Linux gateway, optional volunteer nodes and user-controlled diagnostics. **This document does not grant permission to collect traffic, publish a service or activate a VPN.** Current implementation evidence is in [status](STATUS.md).

## Threat model and trust boundaries

| Boundary / threat | Minimum response and evidence |
| --- | --- |
| User-selected vs unrelated Android app | One explicit app scope, Android OS permission, no whole-device fallback, separate unselected-app capture check on physical hardware |
| VPN socket recursion and network switch | Protect and bind underlying sockets to the intended non-VPN network; recheck network and app identity across asynchronous operations; stop safely on revoke |
| Gateway impostor / malicious volunteer exit | Authenticate server identity and TLS, separate directory verification from node self-registration, revocation; disclose destination metadata visible to operators |
| DNS and destination substitution | Check question identity, approved address/host/port, bounded TTL/lease and independent HTTPS destination TLS; no arbitrary unchecked relay destination |
| Partial packet/write, replay, crash | Bounded state, idempotent cleanup and no unsafe replay of an uncertain write; tests for STOP, reinstall, lost gateway and process exit |
| Untrusted sharing peer/file name | Explicit receiver approval, authenticated scope, safe filesystem grant, integrity verification, path traversal defense, no default public shares |
| Diagnostic/report leak | No background upload; preview/redact/select exact fields, show recipient and allow no-send; redact before export |
| Paid/volunteer node misuse | Operator consent, limits/quotas, abuse reports, directory revocation; fees never imply security verification |
| Malformed data or resource exhaustion | Length/count/time quotas, parser rejection, bounded CPU/memory/bandwidth, cancellation and cleanup; unknown packets rejected by default |

Exit nodes and network providers can still observe IP addresses, DNS metadata, connection timing and transferred bytes. Transport TLS protects appropriately encrypted payloads, **not** every metadata field or the trustworthiness of the receiving operator. Do not promise anonymity, universal censorship bypass, zero tracking or access when no reachable physical network exists.

## Proposed Android safety policy

1. Request consent for the specific scoped function. No automatic whole-phone capture or background service started by reading a roadmap or opening diagnostics.
2. Choose a known safe underlying Android `Network`; bind/protect gateway sockets and fail closed on unavailable or changed network identity, missing consent or invalid credentials. Revalidation must happen after blocking work.
3. On gateway outage: **daily use** may knowingly fall back to direct access, visibly; **strict** asks for a verified OS-supported block/lockdown behavior and never silently falls back. No strict security claim until real-device crash/reboot/leak tests are done. The dormant `SelectedAppVpnService` on `main` deliberately sets Android `SUPPORTS_ALWAYS_ON` to `false`.
4. No blanket bypass of other VPNs. Unexpected starts/restarts, revoke, stopped app, stale server trust and failed cleanup must not leave a hidden forwarding session active.
5. Network probes can cost money and leak destination metadata. Require explicit request for optional external probes and show the affected network and endpoint category.

## Debug-only session expiry and configuration isolation

Changing the user-approved gateway, test destination or bearer credential
requests shutdown of any earlier in-process restricted VPN and invalidates
pending approval. A separate, one-shot **120-second main-looper watchdog**
stops the service and cancels its TUN descriptor even if the packet owner is
stuck waiting for the next iteration; its independent monotonic pump limit
is retained. Android process suspension or an uninterruptible OS call can
still postpone exact cleanup, so this is a best-effort bounded stop request,
not guaranteed strict no-leak or an OS-enforced wall-clock limit. Physical
Android testing of service Stop, revocation and per-app isolation remains
required.

## Optional user-reviewed debug events (local memory only)

The A1 debug Activity has a deliberately opt-in **View debug events** dialog
and separate Copy/Clear controls. Only a closed Kotlin enum of status codes
can be recorded, with approximate time since the first event and a strict
64-entry cap. There is no arbitrary message/exception overload and no
credential, URL, host/IP, package identifier, TUN contents, crash trace,
persisted file or network submission. Events disappear when the app process
dies or the user clears them. Viewing does not alter clipboard state.
The Copy button exports **only the previewed text** to Android's system
clipboard after explicit user action; other apps may see clipboard content,
so the preview prominently warns about that exposure. App and service
recording is locally observable but does not constitute VPN or HTTPS proof.

## Debug-only combined TUN packet traffic budget

An experimental A1 debug session limits **combined TUN ingress and egress**
to 8 MiB. The packet-read and packet-write wrappers debit a shared atomic
counter before forwarding and fail/close the entire restricted session on
exhaustion. This is not a carrier/mobile-data budget: encrypted gateway
overhead, DNS, radio retransmission and billing may exceed it. Do not claim
strict no-charge, perfect cutoff time or unmetered safety without device
measurements. The user sees this limitation in the opt-in warning.

## Experimental debug VPN handoff (unmerged A1 prototype)

- **Release builds stay closed:** the service accepts explicit restricted
  start only in debuggable builds. An unrecognized, duplicated, stale or
  reconstructed Intent cannot initiate capture; Android and service STOP,
  process recreation, and permission revoke must fail closed.
- **Two separate approvals:** OS VPN permission and explicit debug-test warning
  are independent. A successful user-triggered authenticated HTTPS gateway
  diagnostic is required on the same Network within 60 seconds before the UI
  can offer an activation. It does not prove the gateway will remain reachable.
- **No bearer credential in Intent:** an opaque, single-use process-memory
  handle retrieves the already chosen app and configuration. No token is
  logged or written to preferences; process death invalidates the grant.
  The setup form remembers only the non-secret fields (gateway address,
  test website, its IPs, DNS-over-TLS server) in app-private preferences.
- **Redacted failure text:** debug failure events and probe results show the
  failing stage plus exception class/message with the token, configured host
  names and IP literals replaced (`A1FailureDetail`); the same line goes to
  logcat in debug builds only.
- **Exact scope:** the app's current UID/signers, absence of another visible
  VPN, non-VPN network, approved public HTTPS IPs (one host, up to 8) and virtual DNS host routes
  are rechecked in the service. Android VPN consent is always revocable.
- **Bounded rollback:** user Stop, selection clear, revoke, network loss,
  worker failure and a monotonic ~2-minute runtime cap request shutdown.
  Exact wall-clock cutoff, cleanup races and unselected-app isolation require
  device verification. No strict lockdown/zero-leak promise is made.

This is a reviewable code path, not permission to route user traffic on any
physical phone or deploy a gateway without an explicit test environment.

## Debug test-only local DNS address-family policy

The explicit, selected-app A1 test routes **only the independently approved
destination IPs of one host** (one IP family, at most 8). DNS answers for that
host that are not on the list are dropped from the reply before it reaches the
app, so the app can only choose a routed, approved IP. For that exact approved hostname alone, the unsupported
A/AAAA query gets a synthetic local **NOERROR/NODATA** reply so parallel
browser DNS queries need not wait for a non-routed family. This is a
**local policy decision**, not an assertion that the upstream authoritative
DNS has no records. The virtual DNS endpoint never returns a second IP grant
or contacts a gateway for that negative response. All unrelated, malformed
or non-approved name/type queries remain rejected without DNS modification.
Do not describe this as a general-purpose DNS resolver, an anonymity feature
or a physical Android A1 PASS.

## Diagnostic data: preview-before-send contract

**Default:** no upload, no centrally hosted collector and no network-activity recording unless a bounded local diagnostic is user-enabled. When enabled, show the user the contents and recipients **before** any optional send.

- **Local review:** structured categories (device/OS version, app version, network category, duration, error codes, per-path aggregates), field-level deletion, selective export and obvious cancel/no-send. Keep local collection bounded, temporary and deletable. Allow offline report copy.
- **Minimization:** no full URLs, request/response bodies, credentials, Authorization headers, chat messages, files, plaintext contents or user identities by default. IP, DNS names, timestamps and stable device identifiers can still reveal sensitive information, so offer redaction and warning even for supposedly anonymized logs. No debug log can accidentally print bearer tokens.
- **Separate confirmation:** reveal the exact outgoing report (including attachments), recipient/service, policy and likely data cost. A second explicit confirmation sends; exporting to a local file alone never uploads. Failure/retry requires maintaining consent boundaries, with a visible cancel action.
- **Lifecycle:** define on-device retention, encryption/storage controls and recipient retention **before implementing** upload. Delete/clear operations must be tested; transmitted data cannot be promised to disappear from third-party operators on command.
- **Operator logs:** independently governed and disclosed; a client's choice to report a crash is not consent for a volunteer server to retain payload or extend log retention.

No actual report collector, credential provisioner, email receiver or cloud endpoint is selected or deployed by this draft.

## Built-in sharing trust policy

Sharing lives **inside BetterNet**, but is off until its own approval. Use user-selected Android document grants, authenticated receiver identity, per-session authorization, integrity checks, size/concurrency quotas and expiry. Do not auto-serve a personal folder, turn on peer discovery, expose NAT ports or seed content on volunteers. Protect receiver privacy, local storage paths, interrupted-file cleanup and fail-closed cancel. Research/experiments in BetterNet-private and feature ideas from DataNetShare do not authorize copying private source or live identifiers into public code.

## Gate to more privileges

Any expansion to whole-device routing, UDP services, additional Android permissions, remote listener, sharing discovery, volunteer node or diagnostics collector needs a new documented trust/data-flow change, reviewable consent UI, negative tests, on-device evidence and explicit approval where real systems/data are affected. Use [the test strategy](TEST_STRATEGY.md) and [operator policy](SERVER_NODES.md); never weaken gates merely to pass CI.
