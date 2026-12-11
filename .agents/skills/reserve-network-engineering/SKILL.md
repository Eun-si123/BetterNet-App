---
name: reserve-network-engineering
description: Network protocols, socket lifecycle, routing, loss, congestion, path selection and network interoperability.
---

# Network engineering

Define the actual user traffic, topology, transport and authority boundaries; identify interface and route selection, DNS, IPv4/IPv6, NAT, authentication, encryption and OS restrictions as relevant. Read applicable protocol specifications and platform documentation; verify behavior with existing code and packet-safe diagnostics. Specify framing, timeouts, cancellation, flow control, buffering, retry and resource limits. Do not equate reachability with correct application traffic.
Test normal, degraded and interrupted paths using authorized local or synthetic fixtures, matched baseline traffic, realistic RTT/loss/jitter and bounded load. Distinguish throughput, goodput, tail latency, reconnect time and data integrity. Verify fallback, duplicated/reordered input, partial transfer and resource cleanup. Preserve privacy and do not expose endpoints or capture unrelated traffic without authorization. Keep simulator, LAN, WAN and physical mobile evidence separate; do not claim universal network improvement from one scenario.
