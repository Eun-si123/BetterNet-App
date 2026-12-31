# Product and engineering decision register

**Updated:** 2026-12-28 (DEC-027 supersedes DEC-026; earlier: 2026-11-24 interview and 2026-11-26 client license decision reconciled). `CONFIRMED` means the user selected a direction, **not** that code or a deployment exists. `PROPOSED` is a recommendation only. Keep this short: detailed requirement belongs in [the specification](PRODUCT_SPEC.md), evidence in [status](STATUS.md), and test criteria in [verification](TEST_STRATEGY.md).

## Confirmed by the project owner

| ID | Decision | Rationale / scope |
| --- | --- | --- |
| DEC-001 | **Android first**, desktop later | Deliver usable phone experience before broad platform work |
| DEC-002 | Broad Internet capability product | Bad networks matter, but also optimize ordinary/good networks; gaming, messaging, browsing, streaming and future tools are legitimate candidates |
| DEC-003 | Simple automatic + guided + expert configuration | Users and server operators choose desired complexity; profile examples are not a fixed feature limit |
| DEC-004 | Direct fallback for daily mode; block for strict mode | User can choose; blocked mode cannot be promised leakproof without real Android OS verification |
| DEC-005 | Curated/verified **and** community/self-registered/manual node paths | Trust is independent from registration; project/community reviews and revocation required for curated mark |
| DEC-006 | Free volunteer, optional donation-supported and optional paid nodes | Disclose cost and quotas; no paid server purchase or billing launched by this decision |
| DEC-007 | Diagnostics are optional, previewable and user-editable before send | Default no external telemetry; separate confirmation of exact recipient and report contents |
| DEC-008 | Early public GitHub experimental APK | Clearly mark pre-alpha/unsupported functions, never auto-start unfinished VPN |
| DEC-009 | User-selectable battery, data and optimization trade-offs | No forced extra background/mobile spending; latency-only is one possible policy |
| DEC-010 | Initial real-world Android workloads: browsers, messengers, YouTube | HTTP/3/UDP/DRM/other protocols require independent tests |
| DEC-011 | **Built-in optional sharing/transfer inside BetterNet** | No separate DataNetShare app/server dependency; maintain independent public implementation and modular boundaries |
| DEC-012 | BetterNet-private = separate research/experiments; BetterNet-App = public product | Similar broad purpose; no automatic copying private code, settings, identities, logs, protocols or test evidence |
| DEC-013 | **User-controlled feature enable/disable and storage footprint** | Do not force everyone to install or run every optional capability. Separate runtime OFF from physical component removal; only promise space savings when delivery can actually omit/remove installed bytes |
| DEC-014 | **Client app licensed Apache-2.0; project name and logos reserved by a trademark policy** | Owner-approved 2026-11-26. Goals: wide adoption, modification welcome, revenue from operated services (hosting, verified directory, trust) rather than license restriction. Alternatives considered: MPL-2.0, AGPL-3.0, source-available. Applies to this client repository only; paid features not yet published are not covered |


## Additional owner-confirmed directions from the 2026-11-24 interview

DEC-024 replaces the interview draft's conflicting DEC-014 dashboard identifier; DEC-014 remains the later merged client license decision. Other identifiers are unchanged. These entries refine the existing decisions; they are **not approvals to activate VPN forwarding, public gateways, logging, paid processing, or release**. Full Q&A, caveats, decision rationale and staged dependencies: [23-question interview specification](spec-betternet-owner-interview-2026-11-24.md).

| ID | Decision | Rationale / scope |
| --- | --- | --- |
| DEC-024 | **Customizable dashboard**, with a functional default | Users value different information and capabilities; mandatory Stop, connection/privacy state and cost warnings must stay reachable |
| DEC-015 | **GitHub APK is the present distribution channel** | Keep core lightweight. Actual executable-module removal is a future packaging decision; OFF is not uninstall |
| DEC-016 | **Online and genuine browser HTTPS first**, advanced offline later | Finish A1 then A2 before broad optional features; preserve safe resume boundaries for BetterNet-owned work |
| DEC-017 | **Choice of stable/balanced/aggressive and resource profiles**, plus scoped per-app settings | User-selected hard budgets, permissions and privacy policy override Auto; automatic experimentation must rollback |
| DEC-018 | **Phased opt-in official node verification**, no guarantee of malware-free operation | External checks, owner-run integrity/config tool, optional limited monitor; never covert remote administration |
| DEC-019 | **Operator-scoped service roles and user-visible minimal logging policy** | Safe auth/quotas and disclosed aggregate/bounded security data; client diagnostics remain separately consented |
| DEC-020 | **Privacy routing / Tor-like integration is an optional research direction** | Different threats (exit, ISP, destination, restriction) need separate verification; no anonymity or anti-censorship promises |
| DEC-021 | **Safe active-routing release bar plus staged GitHub previews** | Diagnostic-only previews may precede physical A1 PASS; active routing must meet feature-specific on-device safety and evidence gates |
| DEC-022 | **Real user outcomes, measurable value, customization and trust define success** | Aspire to global accessibility, particularly severely constrained networks and low-resource users |
| DEC-023 | **Third-party VPN coexistence where compatible** | Preserve useful non-VPN functions without silent VPN takeover or bypass |

| DEC-025 | **Owner-managed protected main (solo maintainer)** | Owner selected policy A on 2026-12-02: PRs, up-to-date required CI/security checks, no force push/deletion, no mandatory external reviewer; owner controls final merge. |
| DEC-026 | ~~Use a separate server for physical A1 testing~~ **Superseded by DEC-027 (2026-12-28)** | Owner selected a separate server (not the personal Mini PC/LAN relay) on 2026-12-02. Replaced by the owner on 2026-12-28; kept for history. |
| DEC-027 | **Physical A1 test: owner's own Ubuntu Mini PC as the self-hosted gateway, owner's own daily phone (expected Android 16)** | Owner (Eun) chose this in chat on 2026-12-28 11:05–11:06 KST, replacing DEC-026. Reason: the Mini PC already runs as a server and router port forwarding is already set up; no spare handset exists. Alternatives: separate server (DEC-026), spare handset (none available). Scope: the owner may run the bounded test gateway there by hand, bound to the Mini PC LAN address behind the existing port forward, only during A1 test sessions ([runbook](A1_MINIPC_RUNBOOK.md)). Not approved: a permanent/public relay, agent-run deployment, other users' traffic or extra data collection. Gate unchanged: A1 still needs the device evidence in [Milestone A](MILESTONE_A.md). No deployment has happened and A1 is NOT RUN. |

Selections of A+B+C+D in the interview describe **available choices, future scope, or complementary outcomes**, not concurrent activation or authorization to override safety. Q7 selected both self-hosted/public nodes while explicitly leaving operational details uncertain.

## Recommended engineering defaults (not owner approvals to deploy)

- Preserve smallest coherent A1 implementation first; first prove a real selected Android app's HTTPS response, not merely packet parsing.
- Use strict per-app permission and authenticated transport; unverified volunteer nodes are opt-in. Do not automatically enroll any personal infrastructure.
- Prefer direct when measured better. No guaranteed ping improvement; prioritize actual p95 reliability and user outcome.
- Build a limited first-party capability module only once there is a real supported use case; no arbitrary third-party code execution by default.
- Separate preview, beta and stable releases; maintain accessible signed artifacts, privacy policy and rollback criteria.

## Open decisions (must not be inferred)

| ID | Question / decision maker | Work that must wait |
| --- | --- | --- |
| OPEN-001 | Volunteer gateway / operator-server license (client app decided in DEC-014); owner | Server OSS claims, licensing and relicensing obligations |
| OPEN-002 | User-visible terms, payment processor, fees/refunds and regions; owner + operator policy | Billing and paid node transaction code |
| OPEN-003 | Exact community verifier roles, appeals, directory keys/hosting, moderation retention; owner + community governance | Trust badges and production public node directory |
| OPEN-004 | Diagnostics schema, maximum on-device/remote retention and exact optional recipient/collector; owner + privacy review | Any telemetry receiving endpoint or automatic upload |
| OPEN-005 | Physical A1 setup. **Chosen (DEC-027, 2026-12-28):** handset = owner's own daily phone (expected Android 16, not yet recorded on device); gateway = owner's own Ubuntu Mini PC via the existing port forward. **Still open:** first public HTTPS destination host/IP and DNS-over-TLS resolver, the exact selected test app, and supported OS range beyond this one phone; owner/testers | A1 device PASS, live relay deployment or public active VPN preview |
| OPEN-006 | Prioritized sharing first release: same-LAN, authenticated remote relay, or both; owner/user research | First sharing transfer protocol design and network privileges |
| OPEN-007 | GitHub-native executable feature packaging/removal strategy and migration path; product/Android maintainer | Claims that optional code can be individually uninstalled or genuinely free installed APK bytes |
| OPEN-008 | Privacy-routing/Tor-like module threat model, supported OS/protocol matrix, risk disclosure; privacy/security reviewer | Public anonymity, censorship-avoidance, or no-metadata claims |

## How to change a decision

Record who approved it and when, affected privacy/cost/security scope, alternatives considered, change to the acceptance gate and evidence needed. Keep unresolved choices explicitly **OPEN**. If a new choice conflicts with a confirmed one, ask the owner before altering behavior; a speculative PR or scheduled agent is not a user approval.
