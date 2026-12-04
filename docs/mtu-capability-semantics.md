# MTU Capability Semantics & Encapsulation Overhead (`internal/capability/mtu.go`)

## Why There Is No Universal Inbound MTU Setting

Xray-core and sing-box do **not** expose a universal per-inbound Layer-3 MTU knob
across TCP/TLS, WebSocket, gRPC, HTTPUpgrade, XHTTP, or Hysteria2:

- **`VLESS`, `VMess`, `Trojan`, `Shadowsocks` over TCP/WS/gRPC/HTTPUpgrade/XHTTP**: `ExistsInImplementation = false`, `State = UNSUPPORTED` (Layer-4/Layer-7 streams rely on TCP MSS clamping and host interface MTU).
- **`WireGuard` (Xray-core & sing-box)**: `ExistsInImplementation = true`, `Category = tunnel_mtu`, `Scope = tunnel`, `MinBytes = 1280`, `MaxBytes = 1500`, `RequiresClientSupport = true` (`State = REQUIRES_VALIDATION`).
- **`sing-box` `tun` inbound MTU**: `Scope = interface` / `affects_entire_host = true`, requires peer/host validation.
- **`host/interface_mtu` (Linux `ip link` / sysctl)**: `Scope = host`, `AffectsEntireHost = true`, `ProductionMutationAllowed = false`.
- **`benchmark/application_payload_size`**: governs userspace read/write chunk sizes only (`Scope = application`), never Layer-3 MTU.

## Diagnostic Encapsulation Overhead Estimates

`capability.EstimateEncapsulationOverhead` calculates outer header overhead against
an assumed 1500-byte Ethernet link for diagnostic awareness only (NOT an observed
ISP path MTU or recommended preset):

| Outer IP | Outer Transport / Tunnel | Approx Header Bytes | Max Inner Payload Estimate (1500B link) |
|---|---|---|---|
| IPv4 (20B) | WireGuard / UDP (8B + 32B) | ~60B | ~1440B |
| IPv4 (20B) | Hysteria2 / QUIC (8B + 38B) | ~66B | ~1434B |
| IPv4 (20B) | VLESS / XHTTP / TCP (20B + 40B) | ~80B | ~1420B |
| IPv6 (40B) | WireGuard / UDP (8B + 32B) | ~80B | ~1420B |
| IPv6 (40B) | VLESS / XHTTP / TCP (20B + 40B) | ~100B | ~1400B |

All MTU controls enforce `production_mutation_allowed = false`.
