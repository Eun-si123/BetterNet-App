# BetterNet App — verified implementation snapshot

**As of:** 2026-12-22 (KST; branch, PR, issue and Actions state rechecked
against GitHub on that date). This is a dated evidence ledger, **not** a live
dashboard. GitHub branch heads, Actions and physical device evidence take
precedence over this snapshot.

## Branch separation and source truth

| Location | State | Verified limitations |
| --- | --- | --- |
| Public main at `5d22549` (2026-12-22 02:22 KST) | Pre-alpha baseline, dormant A1 code and 2026-12-22 fixes | A1 VPN/TUN/TLS/CONNECT/DNS-TCP components and the loopback-only gateway are in the default branch but inert; hosted push checks on `5d22549` (Android CI, CodeQL, Gitleaks, Agent standards integrity) PASS; no release |
| [A1 implementation #7](https://github.com/Eun-si123/BetterNet-App/pull/7) | Merged into main, squashed as `afcb924` (2026-12-02 KST) | Restricted gateway, TUN, TLS/CONNECT and DNS/TCP components are `MAIN` but dormant; not device-proven |
| [Explicit debug start #20](https://github.com/Eun-si123/BetterNet-App/pull/20) | **OPEN — the only remaining open PR**; base `main`, head `9131893` (last updated 2026-12-01); absorbed #22 and #19's TCP fix | Debug-only, consent-based one-use test start, 120s watchdog, 8 MiB TUN budget and local event preview; check roll-up is green only on the old `9131893` head and was not re-run on current main; mergeability UNKNOWN at this check; **A1 DEVICE: NOT RUN** |
| [A1 stability #22](https://github.com/Eun-si123/BetterNet-App/pull/22) | Merged into #20 (not on main) | Historical branch evidence at `abece748`: 357 local JVM PASS and exact-head hosted Android CI PASS; device NOT RUN |
| [TCP-focused #19](https://github.com/Eun-si123/BetterNet-App/pull/19) | Closed; its fix is integrated into #22 | Historical focused review; do not separately double-merge |

**Open PR inventory (2026-12-22 KST):** one open PR, #20. Every other PR is
merged or closed. #20 is **not** on main and is **not** a release; its exact
head, mergeability and GitHub CI must be rechecked on current main before any
integration.

## 2026-12-22 KST merge and close ledger

Seven PRs merged into `main` in this order (UTC 2026-12-21 evening / KST
2026-12-22 early morning):

| PR | Merge commit | Change | Exact-head evidence |
| --- | --- | --- | --- |
| [#64](https://github.com/Eun-si123/BetterNet-App/pull/64) | `a8ba7f2` | Dependabot `github-actions-minor-patch`: gradle/actions wrapper-validation, setup-gradle and dependency-submission 6.4.1 → 6.5.0 | Required PR checks PASS |
| [#50](https://github.com/Eun-si123/BetterNet-App/pull/50) | `f6476b5` | Dependabot `codeql-actions`: codeql-action init/analyze to 4.39.7 (`ae92842`) | Required PR checks PASS |
| [#56](https://github.com/Eun-si123/BetterNet-App/pull/56) | `42c0328` | Docs: align A1 status with merged main and open PR #20; **closed #55** | Docs-only lane and required PR checks PASS |
| [#58](https://github.com/Eun-si123/BetterNet-App/pull/58) | `b6305ef` | Build: AGP 9.5.3, Gradle 9.9.3 and Kotlin 2.4.21 under strict dependency verification (99/99 added artifact checksums independently re-hashed); **supersedes closed #53 and #54** | Android CI, CodeQL and Gradle classpath/SBOM/dependency checks PASS |
| [#65](https://github.com/Eun-si123/BetterNet-App/pull/65) | `049b1cc` | Fix(app): re-enable diagnostic probe buttons after stale or failed probes; **closed #61** | [Android CI run 50849619943](https://github.com/Eun-si123/BetterNet-App/actions/runs/50849619943) PASS; PR reports 319 JVM tests PASS locally at `86e02c6` |
| [#66](https://github.com/Eun-si123/BetterNet-App/pull/66) | `6691db7` | Fix(app,gateway): keep caller-owned tunnel socket open on EOF, accept combined `FIN` and `ACK` flags in one packet, canonical IPv6 CONNECT authority | [Android CI run 50854568986](https://github.com/Eun-si123/BetterNet-App/actions/runs/50854568986) PASS; PR reports 322 JVM tests and 14 gateway tests PASS locally at `ab7df41`; device NOT RUN |
| [#67](https://github.com/Eun-si123/BetterNet-App/pull/67) | `5d22549` (current main) | Fix(scripts): close fail-open gaps in CI scope (`--no-renames`), Netty classpath parser and docs checker (images, nested links, root docs) | [Android CI run 50856103872](https://github.com/Eun-si123/BetterNet-App/actions/runs/50856103872) and push [run 50856972510](https://github.com/Eun-si123/BetterNet-App/actions/runs/50856972510) PASS; PR reports 62 script tests PASS locally at `18f209b`; device NOT RUN |

**Closed in the same window:** issues [#55](https://github.com/Eun-si123/BetterNet-App/issues/55)
(fixed by #56) and [#61](https://github.com/Eun-si123/BetterNet-App/issues/61)
(fixed by #65); PRs [#53](https://github.com/Eun-si123/BetterNet-App/pull/53)
and [#54](https://github.com/Eun-si123/BetterNet-App/pull/54), closed as
superseded by [#58](https://github.com/Eun-si123/BetterNet-App/pull/58) right
after it merged (#58 states it contains both the wrapper/Kotlin checksums of
#53 and the AGP bump of #54). Remaining open issues: #1, #9, #16, #17, #29.

## Milestone acceptance ledger

| Milestone | Status | Missing acceptance proof |
| --- | --- | --- |
| A0 — Android foundation | PARTIAL | Physical install/UI and no-implicit-VPN |
| A1 — selected-app real HTTPS | NOT PASSED — first device attempt FAIL 2026-12-28 ([details](#a1-owner-device-attempt-2026-12-28)); re-test NOT RUN | Actual browser HTTPS reply, unrelated app not captured, Stop/revoke/timeout |
| A2 — measurable network improvement | NOT RUN | Matched repeated OFF/ON workload in good and impaired networks |
| A3 — adaptive paths and fallback | PLANNED | User-controlled decision, failure behavior and non-regression |
| Built-in sharing and optional modules | PLANNED | Permission, compatibility and data integrity checks |
| Community relays | PLANNED | Trust, opt-in, quotas, authentication and abuse protection |
| User-reviewed diagnostic submission | PLANNED | Local preview/redaction and explicit send consent |

The 2026-12-22 merges were documentation, toolchain/dependency, CI-script and
unit-tested app/gateway fixes; none changes the milestone statuses above.

## A1 owner device attempt (2026-12-28)

**Result: FAIL (A1 not passed).** Owner's phone on mobile data, owner's Mini
PC gateway (NAT-PMP port 59443), PR #20 debug APK (`abd79ee`) with PR #71's
`--bind`. Observed on the device: `HTTPS_PREFLIGHT_PASSED` (real
authenticated HEAD through the gateway); after Start, `WORKER_FAILED`
within 4–8 s on every attempt. The app recorded no cause.

Diagnosis from code (no device logs existed; confidence: likely, not proven):

1. Any gateway-side I/O error on one DNS or HTTPS flow stopped the whole
   worker (the dispatcher rethrew it), so one slow or refused flow was fatal.
2. The gateway served one client at a time with `listen(1)` and held that
   client for up to 30 s; a second app dial during a relay would stall in
   TLS until the app's 3 s budget expired.
3. The app gave each gateway transaction 3 s (TCP, TLS, CONNECT and inner
   TLS), and the gateway 3 s for handshake, header and upstream connect —
   tight for mobile data to a home gateway plus the gateway's own upstream.
4. The DNS binding accepted exactly one answer. `example.com` returns two A
   records via 8.8.8.8 (`172.66.147.243`, `104.20.23.154`), so no DNS reply
   ever reached the browser; padded EDNS replies were also rejected.
5. A `--dns-host` that differs from the app's DNS server gets `403`, which
   (by 1) was also fatal and invisible.

The 4–8 s timing fits 4 → Android resolver retry → 2/3 → 1, but only a
re-test can say which happened. Socket protection and binding are applied
before every gateway connect; nothing found there.

Follow-up draft PR (based on PR #20 head with PR #71 merged): per-flow
failures are reported as `FLOW_FAILED` and the test continues (four in a row
still stop it); `WORKER_FAILED`/`FLOW_FAILED`/`START_REFUSED` and probe
failures show the stage and a redacted exception summary; app budget 8 s;
gateway threaded with 8 clients, backlog 16 and 10 s timeouts (flags);
multi-IP allowlist for one host in app and gateway; simpler setup screen.
JVM (382) and gateway (22) tests PASS locally for that draft; its hosted CI
result is recorded on the PR. **A1 re-test: NOT RUN.** CI green is not
device evidence.

## Verified main evidence (2026-12-22 KST, `main` at `5d22549`)

| Suite | Verified count | Evidence |
| --- | --- | --- |
| Android JVM unit tests | **322 tests, 0 failures, 0 errors, 0 skipped across 29 suites** | Local `./gradlew --no-daemon --offline :app:testDebugUnitTest` at `5d22549` (JUnit XML tally). First reported in PR #66 at `ab7df41` (baseline 319 at `049b1cc`). Hosted Android CI executed `:app:testDebugUnitTest :app:lintDebug :app:assembleDebug` green on PR #66 [run 50854568986](https://github.com/Eun-si123/BetterNet-App/actions/runs/50854568986) and main push [run 50856972510](https://github.com/Eun-si123/BetterNet-App/actions/runs/50856972510); hosted logs do not print the JVM test count, so the count is from the JUnit XML report. |
| Python script tests | **62 tests, 0 failures** | Local `python3 -m unittest discover -s scripts -p 'test_*.py'` at `5d22549`; PR #67 reports 62 tests at `18f209b` (baseline 50). Hosted CI runs script suites in its lanes, not the whole discovery: [Android CI 50856103872](https://github.com/Eun-si123/BetterNet-App/actions/runs/50856103872) and [50856972510](https://github.com/Eun-si123/BetterNet-App/actions/runs/50856972510) passed 6 SDK, 14 docs, 6 dependency-verification, 6 runtime-dependency and 4 APK-secret tests, plus separate classpath checks. |
| Loopback gateway tests | **14 tests, 0 failures** | Local `python3 -m unittest discover -s gateway/tests` at `5d22549`; PR #66 reports 14 at `ab7df41` (1 new IPv6 authority test). Hosted [run 50856972510](https://github.com/Eun-si123/BetterNet-App/actions/runs/50856972510) reports `Ran 14 tests` for isolated loopback PASS, and `verify-loopback-netem.sh` reports 14 tests PASS at baseline and 14 tests PASS under 25±5 ms delay and 3% loss. |

Additional verified checks on `5d22549`:

- `python3 scripts/check_docs.py` → `PASS: local links in 22 Markdown files`
  (was 18 in #56/#66; #67 added `CLAUDE.md`, `GEMINI.md`, `TRADEMARK.md`,
  `AUTHORS.md` and image/nested-image link coverage).
- `python3 scripts/agent_feature_map.py validate` → `PASS` (3 features;
  advisory map, not executed-test or device proof).
- Hosted push checks on `5d22549`: [Android CI 50856972510](https://github.com/Eun-si123/BetterNet-App/actions/runs/50856972510),
  [CodeQL 50856972613](https://github.com/Eun-si123/BetterNet-App/actions/runs/50856972613),
  [Gitleaks 50856972519](https://github.com/Eun-si123/BetterNet-App/actions/runs/50856972519)
  and [Agent standards integrity 50856972507](https://github.com/Eun-si123/BetterNet-App/actions/runs/50856972507)
  all completed successfully.
- The Android CI build lane also passed Gradle wrapper validation, the merged
  VPN manifest not-always-on audit, Gradle dependency SHA-256 policy,
  debug/release runtime dependency verification, the APK secret scan and
  compile-only cache restore.

**No connected Android test handset (owner phone chosen, DEC-027, not yet tested), no external gateway test,
no real HTTPS browser traffic, and no unrelated-app isolation proof.**
All these results remain local fixture or static/build evidence. A passing
GitHub Actions run does not establish A1 DEVICE PASS.

## Optional A1 debug event evidence (open PR #20 review)

Open PR #20 (head `9131893`, with #22 merged in and not on main) also proposes
a process-only 64-code event journal with manual View, Copy and Clear controls
in **debug builds**. Every entry is an enum code and approximate relative
seconds, not a token, endpoint, app name or packet. Nothing is automatically
sent, saved or copied. The user can inspect the exact text before deciding to
copy it to the Android clipboard. This is review/fixture evidence only,
**not** hardware verification of the real browser/tunnel lifecycle.

## Read-only test-phone preflight

From the PR #20 checkout (head `9131893`, not yet on main), on Windows or Linux with Python and Android platform-tools:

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

## Integration and governance (2026-12-02)

A1 integration history: before main `9775f8e`, PR #7 and #18 had merge
conflicts; both are now merged (#18 as `44a3fd1`, #7 squashed as `afcb924`),
#20 is based on main, #22 is merged into it, and #19's TCP fix is in #22. On
2026-12-22 KST, #64, #50, #56, #58, #65, #66 and #67 merged; #53/#54 were
closed as superseded by #58, #55/#61 were closed by #56/#65, and #20 remains
the only open PR. Main was initially unprotected; owner-selected policy A is
active in [ruleset 28496507](https://github.com/Eun-si123/BetterNet-App/rules/28496507)
(`BetterNet main — owner PR and verified checks`, verified active on
2026-12-22 KST), with PRs, required up-to-date CI/security checks, no external
review requirement, no bypass actors, no force-push/deletion. Issue #29
remains open: it records nine remaining build-tool advisories as of
2026-11-25; the 2026-12-02 API check returned eight (1 critical, 3 high,
4 medium), and PR #58 notes AGP 9.5.3 still resolves
`org.bouncycastle:bcprov-jdk18on:1.80.2` on the build classpath, so #29 is not
cleared. No physical device or active VPN result is inferred from these
records.

Owner decision (2026-12-28, DEC-027, superseding the 2026-12-02 DEC-026
separate-server choice): the owner's own Ubuntu Mini PC is the A1 gateway and
the owner's own phone (expected Android 16) the handset. A draft PR adds an
acknowledged non-loopback `--bind` and the
[A1 Mini PC runbook](A1_MINIPC_RUNBOOK.md); nothing is deployed, the
destination and test app are still open, and A1 remains NOT RUN. Current main
`5d22549` (2026-12-22 KST): 322 JVM, 62 script and 14 gateway tests PASS
locally; hosted Android CI, CodeQL, Gitleaks and Agent standards integrity
PASS on the main push; `check_docs.py` and `agent_feature_map.py validate`
PASS. PR #20 remains open on main; revalidate on the current combined source
before any integration. Physical A1 remains NOT RUN.
