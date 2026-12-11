---
name: reserve-mobile
description: Android or iOS native application development, lifecycle, permissions, background execution, app installation and device verification.
---

# Mobile engineering

Inspect actual SDK, target/minimum OS, build system, app identity and supported devices. Verify official version-specific platform rules for permissions, foreground/background work, lifecycle, storage and networking. Prefer existing native APIs and lifecycle-aware cancellation; do not assume a background service survives process death or OS restrictions. For Android VPN work verify consent, route selection, protected transport, teardown and exclusion semantics from actual platform contracts.
Use focused JVM/native tests, instrumented UI or emulator tests, then real-device tests for OS/vendor/network behavior when needed. Distinguish debug and production builds and signing identities. Verify rotation, process recreation, permission denial/revocation, backgrounding, loss of network and recovery as relevant. Use existing test tools; do not add an E2E framework merely because a guide recommends it. Do not install apps, change device settings or grant permissions outside authorization.
