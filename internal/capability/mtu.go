package capability

import (
	"fmt"
	"strings"
)

// MTUCategory distinguishes network-layer, tunnel-layer, transport-layer,
// application-payload, overhead estimation, and unsupported controls.
type MTUCategory string

const (
	MTUCategoryInterface             MTUCategory = "interface_mtu"
	MTUCategoryPath                  MTUCategory = "path_mtu"
	MTUCategoryTunnel                MTUCategory = "tunnel_mtu"
	MTUCategoryAppPayload            MTUCategory = "application_payload_size"
	MTUCategoryEncapsulationOverhead MTUCategory = "encapsulation_overhead"
	MTUCategoryTransportPacketSizing MTUCategory = "transport_packet_sizing"
	MTUCategoryUnsupported           MTUCategory = "unsupported_control"
)

// MTUScope defines the exact blast radius of an MTU-related control.
type MTUScope string

const (
	ScopeInterface   MTUScope = "interface"
	ScopeTunnel      MTUScope = "tunnel"
	ScopeTransport   MTUScope = "transport"
	ScopeApplication MTUScope = "application"
	ScopeHost        MTUScope = "host"
)

// MTUControl describes whether an MTU control exists in a given implementation,
// what layer it governs, and its operational safety constraints.
// There is intentionally NO universal inbound MTU configuration field.
type MTUControl struct {
	ControlID                 string          `json:"control_id"`
	CoreFamily                CoreFamily      `json:"core_family"`
	Protocol                  ProtocolFamily  `json:"protocol"`
	Transport                 TransportFamily `json:"transport,omitempty"`
	Category                  MTUCategory     `json:"category"`
	Scope                     MTUScope        `json:"scope"`
	ExistsInImplementation    bool            `json:"exists_in_implementation"`
	State                     CapabilityState `json:"state"`
	RequiresClientSupport     bool            `json:"requires_client_support"`
	AffectsEntireHost         bool            `json:"affects_entire_host"`
	LabValidatable            bool            `json:"lab_validatable"`
	ProductionMutationAllowed bool            `json:"production_mutation_allowed"` // always false in Milestone 3
	MinBytes                  int             `json:"min_bytes,omitempty"`
	MaxBytes                  int             `json:"max_bytes,omitempty"`
	Unit                      string          `json:"unit,omitempty"`
	Note                      string          `json:"note"`
}

// OverheadEstimate summarizes documented header encapsulation overhead for
// diagnostic budgeting without inventing per-ISP "optimal MTU" presets.
type OverheadEstimate struct {
	OuterIPLayer       string `json:"outer_ip_layer"`
	OuterTransport     string `json:"outer_transport"`
	Protocol           string `json:"protocol"`
	ApproxHeaderBytes  int    `json:"approx_header_bytes"`
	AssumedLinkMTU     int    `json:"assumed_link_mtu"`
	MaxPayloadEstimate int    `json:"max_payload_estimate"`
	Disclaimer         string `json:"disclaimer"`
}

// DefaultMTUControls returns the typed inventory of MTU-related controls and
// explicitly unsupported inbound MTU assumptions.
func DefaultMTUControls() []MTUControl {
	return []MTUControl{
		{
			ControlID:                 "xray/wireguard/tunnel_mtu",
			CoreFamily:                CoreXray,
			Protocol:                  ProtoWireGuard,
			Transport:                 TransQUIC,
			Category:                  MTUCategoryTunnel,
			Scope:                     ScopeTunnel,
			ExistsInImplementation:    true,
			State:                     StateRequiresValidation,
			RequiresClientSupport:     true,
			AffectsEntireHost:         false,
			LabValidatable:            true,
			ProductionMutationAllowed: false,
			MinBytes:                  1280,
			MaxBytes:                  1500,
			Unit:                      "bytes",
			Note:                      "WireGuard protocol supports a per-tunnel interface MTU (1280..1500 bytes); peer coordination required",
		},
		{
			ControlID:                 "sing-box/wireguard/tunnel_mtu",
			CoreFamily:                CoreSingBox,
			Protocol:                  ProtoWireGuard,
			Transport:                 TransQUIC,
			Category:                  MTUCategoryTunnel,
			Scope:                     ScopeTunnel,
			ExistsInImplementation:    true,
			State:                     StateRequiresValidation,
			RequiresClientSupport:     true,
			AffectsEntireHost:         false,
			LabValidatable:            true,
			ProductionMutationAllowed: false,
			MinBytes:                  1280,
			MaxBytes:                  1500,
			Unit:                      "bytes",
			Note:                      "sing-box WireGuard endpoint exposes tunnel MTU (1280..1500 bytes); does not alter host physical NIC MTU",
		},
		{
			ControlID:                 "xray/stream_proxy/universal_inbound_mtu",
			CoreFamily:                CoreXray,
			Protocol:                  ProtoVLESS,
			Category:                  MTUCategoryUnsupported,
			Scope:                     ScopeTransport,
			ExistsInImplementation:    false,
			State:                     StateUnsupported,
			RequiresClientSupport:     false,
			AffectsEntireHost:         false,
			LabValidatable:            false,
			ProductionMutationAllowed: false,
			Note:                      "TCP/WebSocket/gRPC/HTTPUpgrade/XHTTP proxy inbounds do NOT expose a universal L3 MTU field; packet segmentation obeys OS TCP stack and PMTUD",
		},
		{
			ControlID:                 "sing-box/hysteria2/quic_packet_sizing",
			CoreFamily:                CoreSingBox,
			Protocol:                  ProtoHysteria2,
			Transport:                 TransQUIC,
			Category:                  MTUCategoryTransportPacketSizing,
			Scope:                     ScopeTransport,
			ExistsInImplementation:    true,
			State:                     StateRequiresValidation,
			RequiresClientSupport:     true,
			AffectsEntireHost:         false,
			LabValidatable:            true,
			ProductionMutationAllowed: false,
			Note:                      "QUIC/Hysteria2 datagram sizing depends on client/server QUIC initial/max datagram negotiation rather than a universal inbound MTU parameter",
		},
		{
			ControlID:                 "host/kernel/interface_mtu",
			CoreFamily:                CoreUnknown,
			Category:                  MTUCategoryInterface,
			Scope:                     ScopeHost,
			ExistsInImplementation:    true,
			State:                     StateUnsupported,
			RequiresClientSupport:     false,
			AffectsEntireHost:         true,
			LabValidatable:            false,
			ProductionMutationAllowed: false,
			Note:                      "OS NIC interface MTU affects the entire host and all production traffic; CLIVPN forbids modifying host MTU or kernel firewall/MSS settings",
		},
		{
			ControlID:                 "network/pmtud/path_mtu",
			CoreFamily:                CoreUnknown,
			Category:                  MTUCategoryPath,
			Scope:                     ScopeTransport,
			ExistsInImplementation:    false,
			State:                     StateUnknown,
			RequiresClientSupport:     false,
			AffectsEntireHost:         false,
			LabValidatable:            false,
			ProductionMutationAllowed: false,
			Note:                      "Path MTU varies dynamically along ISP paths; requires live path observation rather than static config assumptions",
		},
		{
			ControlID:                 "benchmark/application_payload_size",
			CoreFamily:                CoreUnknown,
			Category:                  MTUCategoryAppPayload,
			Scope:                     ScopeApplication,
			ExistsInImplementation:    true,
			State:                     StateSupported,
			RequiresClientSupport:     false,
			AffectsEntireHost:         false,
			LabValidatable:            true,
			ProductionMutationAllowed: false,
			Note:                      "Benchmark read/write chunk sizes govern application goodput buffers only and never alter L3 network MTU",
		},
	}
}

// LookupMTUControl looks up explicit MTU capability semantics for a core and
// protocol/transport tuple. Unrecognized controls fail closed cleanly.
func LookupMTUControl(core CoreFamily, proto ProtocolFamily, trans TransportFamily) MTUControl {
	c := NormalizeCore(string(core))
	p := NormalizeProtocol(string(proto))
	t := NormalizeTransport(string(trans))
	for _, ctrl := range DefaultMTUControls() {
		if ctrl.CoreFamily == c && ctrl.Protocol == p && (ctrl.Transport == "" || ctrl.Transport == t) {
			return ctrl
		}
	}
	if p == ProtoVLESS || p == ProtoVMess || p == ProtoTrojan || p == ProtoShadowsocks {
		return MTUControl{
			ControlID:                 fmt.Sprintf("%s/%s/%s/mtu", c, strings.ToLower(string(p)), strings.ToLower(string(t))),
			CoreFamily:                c,
			Protocol:                  p,
			Transport:                 t,
			Category:                  MTUCategoryUnsupported,
			Scope:                     ScopeTransport,
			ExistsInImplementation:    false,
			State:                     StateUnsupported,
			ProductionMutationAllowed: false,
			Note:                      fmt.Sprintf("%s/%s does not define a per-inbound L3 MTU setting", p, t),
		}
	}
	return MTUControl{
		ControlID:                 fmt.Sprintf("%s/%s/%s/mtu", c, strings.ToLower(string(p)), strings.ToLower(string(t))),
		CoreFamily:                c,
		Protocol:                  p,
		Transport:                 t,
		Category:                  MTUCategoryUnsupported,
		Scope:                     ScopeTransport,
		ExistsInImplementation:    false,
		State:                     StateUnknown,
		ProductionMutationAllowed: false,
		Note:                      "unknown MTU control; fail closed",
	}
}

// EstimateEncapsulationOverhead computes documented outer IP + transport +
// protocol encapsulation header byte overhead assuming a 1500-byte Ethernet link
// for diagnostic reasoning only (never as an ISP tuning preset).
func EstimateEncapsulationOverhead(ipv6 bool, proto ProtocolFamily, trans TransportFamily) OverheadEstimate {
	ipBytes := 20
	ipLabel := "IPv4 (20B)"
	if ipv6 {
		ipBytes = 40
		ipLabel = "IPv6 (40B)"
	}
	p := NormalizeProtocol(string(proto))
	t := NormalizeTransport(string(trans))
	trBytes := 20
	trLabel := "TCP (20B)"
	protoBytes := 40 // approximate TLS record + proxy framing
	switch {
	case p == ProtoWireGuard:
		trBytes = 8
		trLabel = "UDP (8B)"
		protoBytes = 32 // WireGuard header + AEAD tag
	case t == TransQUIC || p == ProtoHysteria2:
		trBytes = 8
		trLabel = "UDP (8B)"
		protoBytes = 38 // QUIC short header + AEAD tag
	}
	tot := ipBytes + trBytes + protoBytes
	assumed := 1500
	return OverheadEstimate{
		OuterIPLayer:       ipLabel,
		OuterTransport:     trLabel,
		Protocol:           string(p),
		ApproxHeaderBytes:  tot,
		AssumedLinkMTU:     assumed,
		MaxPayloadEstimate: assumed - tot,
		Disclaimer:         "diagnostic header estimate assuming 1500B Ethernet link; not an observed ISP path MTU or production setting",
	}
}
