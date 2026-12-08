# BetterNet App — verified implementation snapshot

**As of:** 2026-12-09 (KST); A1 branch and merge state were rechecked against
GitHub on that date. This is a dated evidence ledger, **not** a live dashboard.
GitHub branch heads, Actions and physical device evidence take precedence over
this snapshot.

## Branch separation and source truth

| Location | State | Verified limitations |
| --- | --- | --- |
| Public main at afcb924 (2026-12-02 KST) | Pre-alpha baseline plus dormant A1 code | A1 VPN/TUN/TLS/CONNECT/DNS-TCP components and the loopback-only gateway are in the default branch but inert; Android CI, CodeQL and Gitleaks PASS; no release |
| [A1 implementation #7](https://github.com/Eun-si123/BetterNet-App/pull/7) | Merged into main, squashed as afcb924 (2026-12-02 KST) | Restricted gateway, TUN, TLS/CONNECT and DNS/TCP components are `MAIN` but dormant; not device-proven |
| [Explicit debug start #20](https://github.com/Eun-si123/BetterNet-App/pull/20) | Open, retargeted at main; absorbed #22 and #19's TCP fix | Debug-only, consent-based one-use test start, 120s watchdog, 8 MiB TUN budget and local event preview; no device proof |
| [A1 stability #22](https://github.com/Eun-si123/BetterNet-App/pull/22) | Merged into #20 | Network pin, dual-stack TCP, browser DNS, 120s/8 MiB limits, and opt-in local event diagnostics; at abece748: 357 local JVM PASS and exact-head hosted Android CI PASS; device NOT RUN |
| [TCP-focused #19](https://github.com/Eun-si123/BetterNet-App/pull/19) | Closed; its fix is integrated into #22 | Historical focused review; do not separately double-merge |

Only #20 remains pending. It is **not** on main and is **not** a release. The exact
latest SHA and GitHub CI must be rechecked before claiming any new pass.

## Milestone acceptance ledger

| Milestone | Status | Missing acceptance proof |
| --- | --- | --- |
| A0 — Android foundation | PARTIAL | Physical install/UI and no-implicit-VPN |
| A1 — selected-app real HTTPS | NOT RUN (DEVICE) | Approved gateway, actual browser HTTPS reply, unrelated app not captured, Stop/revoke/timeout |
| A2 — measurable network improvement | NOT RUN | Matched repeated OFF/ON workload in good and impaired networks |
| A3 — adaptive paths and fallback | PLANNED | User-controlled decision, failure behavior and non-regression |
| Built-in sharing and optional modules | PLANNED | Permission, compatibility and data integrity checks |
| Community relays | PLANNED | Trust, opt-in, quotas, authentication and abuse protection |
| User-reviewed diagnostic submission | PLANNED | Local preview/redaction and explicit send consent |

## Reproducible A1 draft evidence

At previously verified source abece748 in the controlled Ubuntu mini-PC environment:
- 357 Android JVM tests PASS, 0 failures/skips (reported in PR #22)
- Android Lint and debug/unsigned release APK build PASS
- VPN merged manifest and APK high-confidence secret scan PASS
- Documentation checks and 28 Python script unit tests PASS; gateway tests 9 PASS
- Disposable Linux loopback tests 9/9 baseline + 9/9 under 25±5 ms
  delay and 3% loss PASS
- [GitHub Android CI](https://github.com/Eun-si123/BetterNet-App/actions/runs/45400677401) and [feature-contract CI](https://github.com/Eun-si123/BetterNet-App/actions/runs/45400677397) passed on abece748; subsequent heads need independent verification

**No connected Android test handset, no approved external gateway test,
no real HTTPS browser traffic, and no unrelated-app isolation proof.**
All these results remain local fixture or static/build evidence. A passing
GitHub Actions run would not establish A1 DEVICE PASS.

## Optional A1 debug event evidence (open PR #20 review)

Open PR #20 (with #22 merged in) also proposes a process-only 64-code event journal with
manual View, Copy and Clear controls in **debug builds**. Every entry is an
enum code and approximate relative seconds, not a token, endpoint, app name
or packet. Nothing is automatically sent, saved or copied. The user can
inspect the exact text before deciding to copy it to the Android clipboard.
This is review/fixture evidence only, **not** hardware verification of the
real browser/tunnel lifecycle.

## Read-only test-phone preflight

From the PR #20 checkout (not yet on main), on Windows or Linux with Python and Android platform-tools:

    python scripts/a1_android_preflight.py

Pass --adb for an explicit platform-tools binary or --serial when multiple
devices are attached. This command checks the authorized ADB device count,
Android API level (26+), installed BetterNet package and debug-package
eligibility via Android run-as. It redacts the device serial, reads no private
files and never starts VPN/traffic, installs an app or sends tokens. A
preflight PASS is **not A1 PASS**; without a connected phone it reports
NOT RUN (BLOCKED). After a connected test phone and an independently
authorized gateway exist, use [the A1 protocol](TEST_STRATEGY.md).

## Reporting and acceptance

Include exact source/build SHA, OS/device, authorized destination, local vs
device environment, expected and observed results, sanitized failure logs,
PASS/FAIL/NOT RUN, and whether any traffic or credential left the device.
Never infer a released feature from a Draft PR or a network speedup from a
successful parser/localhost unit test.

## Integration and governance

Before the A1 integration at main 9775f8e, PR #7 and #18 had merge conflicts; both are now merged (#18 as 44a3fd1, #7 squashed as afcb924), #20 is now based on main, #22 is merged into it, and #19's TCP fix is in #22. Main was initially unprotected; owner-selected policy A is now active in [ruleset 28496507](https://github.com/Eun-si123/BetterNet-App/rules/28496507), with PRs, required up-to-date CI/security checks, no external review requirement, no bypass actors, no force-push/deletion. PR #49 was merged normally under the ruleset. Issue #29 records nine remaining build-tool advisories as of 2026-11-25; the 2026-12-02 API check returned eight (1 critical, 3 high, 4 medium). No physical device or active VPN result is inferred from these records.

Owner decision (2026-12-02): separate A1 test server, handset undecided; no deployment or device activation authorized by this choice. PR #7/#20/#22 conflicts were resolved and #7 plus #22 merged; latest hosted checks passed on 821c9ac / 4e4bb28 / ad1574db before the #49 main merge. #20 remains open on main; revalidate on the current combined source before any integration. Mini-PC local Android 357/357 JVM, lint, debug APK, manifest and APK secret checks passed; 52 script tests and 9 gateway tests passed. Physical A1 remains NOT RUN.
