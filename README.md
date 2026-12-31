# BetterNet App

Public, Android-first application for usable everyday Internet on slow, unstable, congested and expensive networks, with future research into restricted connectivity.

**Pre-alpha — not a production VPN or Internet accelerator.** No automatic forwarding or background connection is enabled. Physical Android A1 and performance benefit are not established.

## What this source supports

- Local network-state display, one launcher-visible app selection, and read-only VPN readiness.
- Optional user-confirmed gateway TLS diagnostic and authenticated HTTPS HEAD diagnostic. These are separate from VPN activation; the gateway can observe destination metadata and probes may consume metered data.
- A **debug-only** restricted A1 test start after recent successful authenticated diagnostic on the same Android Network, explicit OS VPN permission and a separate positive consent. Only the selected app, the virtual DNS endpoint and the owner-approved public IPs (up to 8, e.g. every A record) of one test host are in scope. Release starts refuse activation.
- A one-use memory-only activation handle, pinned app identity and underlying network, notification Stop, approximately 120-second stop request and an 8 MiB combined TUN packet budget (not a carrier data cap). No strict no-leak or exact wall-clock guarantee is claimed.
- A bounded, local-memory debug event preview with explicit Copy/Clear; failure events carry the stage and a redacted exception summary (no token, host names or IPs). No automatic upload.
- A loopback-by-default reference CONNECT gateway in [gateway/](gateway/README.md), for isolated tests. Binding one specific non-loopback address needs an explicit acknowledgement flag and is only for the owner's own Mini PC A1 test (DEC-027, [runbook](docs/A1_MINIPC_RUNBOOK.md)); it is not deployed.

Physical A1 uses the owner's own Ubuntu Mini PC gateway and own phone (DEC-027). Only the owner runs that gateway, by hand and only during tests. Neither a successful build nor a diagnostic HEAD response proves browser traffic traversed the VPN.

## Build

Requires JDK 17 and Android SDK 36.

```sh
./gradlew :app:testDebugUnitTest :app:lintDebug :app:assembleDebug
```

The package is `io.betternet.next`, independent of BetterNet Developer installations. Never install a debug APK over a differently signed release. No production gateway or public active-VPN release is provided.

## Documentation

Start with the [documentation hub](docs/README.md), [product roadmap](docs/PRODUCT_ROADMAP.md), [detailed milestones and phases](docs/DEVELOPMENT_MILESTONES_PHASES.md), [Milestone A](docs/MILESTONE_A.md), [test strategy](docs/TEST_STRATEGY.md), and [dated evidence](docs/STATUS.md). Optional built-in sharing is planned independently of DataNetShare. BetterNet-private is separate research, not a source mirror.

The client app is licensed under [Apache-2.0](LICENSE) (see [NOTICE](NOTICE)). The BetterNet name and logos are reserved; see [TRADEMARK.md](TRADEMARK.md). The volunteer gateway/operator-server license remains undecided.
