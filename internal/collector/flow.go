package collector

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"clivpn/internal/geoip"
	"clivpn/internal/stats"
)

// Tunables (Phase 1 heuristics + Phase 6/v1.1.7 + v1.3.0 symmetric upload & UDP RTT).
const (
	EarlyDropWindow        = 5 * time.Second
	EarlyDropMaxBytes      = 2048
	HandshakeTimeout       = 10 * time.Second
	UDPHandshakeTimeout    = 5 * time.Second
	MinValidUDPRTT         = 5 * time.Millisecond
	MaxValidUDPRTT         = 5000 * time.Millisecond
	FlowTTL                = 30 * time.Second
	BurstWindowEnd         = 3 * time.Second
	SustainedWindowEnd     = 20 * time.Second
	MinActiveDuration      = 5 * time.Second
	MinGoodputDuration     = 2 * time.Second
	MinGoodputBytes        = 64 * 1024
	MinSustainedGoodput    = 16 * 1024
	MinSustainedThrottle   = 4096
	MinThrottleRetrans     = 2
	BurstThrottleMinKBps   = 150.0
	SustainedThrottleMax   = 40.0
	HeavyRetransMinPkts    = 20
	HeavyRetransMinRatio   = 0.08
	MinUpGoodputBytes      = 32 * 1024
	MinUpSustainedGoodput  = 8 * 1024
	UpMinSustainedThrottle = 4096
	UpMinThrottleRetrans   = 2
	UpBurstThrottleMinKBps = 100.0
	UpSustainedThrottleMax = 25.0
	UpHeavyRetransMinPkts  = 20
	UpHeavyRetransMinRatio = 0.08
	maxFilteredFlows       = 16384
)

// InboundMeta describes one observed 3x-ui inbound port.
type InboundMeta struct {
	NodeID    string `json:"node_id"`
	InboundID int    `json:"inbound_id"`
	Port      uint16 `json:"port"`
	Protocol  string `json:"protocol"`
	Transport string `json:"transport"`
	Security  string `json:"security"`
	// Attribution records whether the inbound-to-node mapping is measured from
	// authoritative metadata or explicitly unresolved. NodeID is the local collector's
	// node identity (an independently verified local fact), never a guessed owner.
	Attribution string `json:"attribution,omitempty"`
}

// RouteKey identifies one telemetry route. It contains NO IP address —
// only anonymized geo attributes derived from masked prefixes in memory.
type RouteKey struct {
	NodeID    string `json:"node_id"`
	InboundID int    `json:"inbound_id"`
	Port      uint16 `json:"port"`
	Protocol  string `json:"protocol"`
	Transport string `json:"transport"`
	Security  string `json:"security"`
	// Attribution carries the inbound-attribution state from the collector metadata
	// into storage so an unresolved observation is never read as verified ownership.
	Attribution string `json:"attribution,omitempty"`
	ASN         uint   `json:"asn"`
	ISP         string `json:"isp"`
	Province    string `json:"province"`
}

// BucketSnapshot is one flushed 1-minute route bucket.
type BucketSnapshot struct {
	Route               RouteKey  `json:"route"`
	WindowStart         time.Time `json:"window_start"`
	Attempts            int       `json:"total_attempts"`
	HandshakeOK         int       `json:"handshake_ok"`
	HandshakeFail       int       `json:"handshake_fail"`
	EarlyDrops          int       `json:"early_drops"`
	P50                 float64   `json:"rtt_ms_p50"`
	P95                 float64   `json:"rtt_ms_p95"`
	Samples             []float64 `json:"rtt_samples"`
	HandshakeSamples    []float64 `json:"handshake_samples,omitempty"`
	SessionDurations    []float64 `json:"session_durations_s,omitempty"`
	PeakConcurrentConns *int      `json:"peak_concurrent_conns,omitempty"`
	DataPkts            int       `json:"data_pkts"`
	RetransPkts         int       `json:"retrans_pkts"`
	ActiveFlows         int       `json:"active_flows"`
	ThrottledFlows      int       `json:"throttled_flows"`
	GoodputKBps         float64   `json:"goodput_kbps"`
	UpDataPkts          int       `json:"up_data_pkts"`
	UpRetransPkts       int       `json:"up_retrans_pkts"`
	UpThrottledFlows    int       `json:"up_throttled_flows"`
	UpGoodputKBps       float64   `json:"up_goodput_kbps"`
	UDPAttempts         int       `json:"udp_attempts,omitempty"`
	UDPOK               int       `json:"udp_ok,omitempty"`
	UDPEarlyDrops       int       `json:"udp_early_drops,omitempty"`
	QUICInitialPkts     int       `json:"quic_initial_pkts,omitempty"`
	GoodputSamples      int       `json:"goodput_samples,omitempty"`
	UpGoodputSamples    int       `json:"up_goodput_samples,omitempty"`
}

type bucket struct {
	attempts, ok, fail, early   int
	samples                     []float64
	handshakeSamples            []float64
	sessionDurations            []float64
	peakConcurrent              int
	dataPkts, retransPkts       int
	activeFlows, throttledFlows int
	goodputSamples              []float64
	upDataPkts, upRetransPkts   int
	upThrottledFlows            int
	upGoodputSamples            []float64
	udpAttempts, udpOK          int
	udpEarly, quicInitialPkts   int
}

type protoPortKey struct {
	proto L4Proto
	port  uint16
}

type flowKey struct {
	clientPrefix string // masked /24 or /48, memory only
	clientPort   uint16
	serverPort   uint16
	proto        L4Proto
}

const (
	seqRingSize         = 64
	MaxSeqRetransWindow = 4 << 20
)

type seqSpan struct {
	start uint32
	end   uint32
}

func appendSeqSpan(ring *[seqRingSize]seqSpan, head, count *int, sp seqSpan) {
	ring[*head] = sp
	*head = (*head + 1) % seqRingSize
	if *count < seqRingSize {
		*count++
	}
}

func spansOverlap(a, b seqSpan) bool {
	return int32(a.start-b.end) < 0 && int32(b.start-a.end) < 0
}

// recordTCPSegment tracks seen TCP sequence spans within a bounded ring so
// harmless out-of-order fills, 1-byte keepalive probes, and unrelated CGNAT /24
// port-reuse sequence jumps are not misclassified as retransmissions.
func recordTCPSegment(seq uint32, payloadLen int, seqInit *bool, maxSeq *uint32, ring *[seqRingSize]seqSpan, head, count *int) bool {
	if payloadLen <= 0 {
		return false
	}
	endSeq := seq + uint32(payloadLen)
	if !*seqInit {
		*seqInit = true
		*maxSeq = endSeq
		appendSeqSpan(ring, head, count, seqSpan{start: seq, end: endSeq})
		return false
	}
	if payloadLen == 1 && endSeq == *maxSeq {
		return false
	}
	delta := int32(seq - *maxSeq)
	if delta >= 0 {
		if delta > MaxSeqRetransWindow {
			*maxSeq = endSeq
			*head = 0
			*count = 0
			appendSeqSpan(ring, head, count, seqSpan{start: seq, end: endSeq})
			return false
		}
		appendSeqSpan(ring, head, count, seqSpan{start: seq, end: endSeq})
		if int32(endSeq-*maxSeq) > 0 {
			*maxSeq = endSeq
		}
		return false
	}
	behind := int32(*maxSeq - seq)
	if behind < 0 || behind > MaxSeqRetransWindow {
		return false
	}
	cand := seqSpan{start: seq, end: endSeq}
	retrans := false
	hasEarliest := false
	var earliestStart uint32
	for i := 0; i < *count; i++ {
		sp := ring[i]
		if !hasEarliest || int32(sp.start-earliestStart) < 0 {
			earliestStart = sp.start
			hasEarliest = true
		}
		if spansOverlap(cand, sp) {
			retrans = true
			break
		}
	}
	if !retrans && *count == seqRingSize && hasEarliest && int32(endSeq-earliestStart) <= 0 {
		retrans = true
	}
	if !retrans {
		appendSeqSpan(ring, head, count, cand)
	} else if int32(endSeq-*maxSeq) > 0 {
		*maxSeq = endSeq
		appendSeqSpan(ring, head, count, cand)
	}
	return retrans
}

func (k flowKey) tuple() string {
	return fmt.Sprintf("%s:%d->%d", k.clientPrefix, k.clientPort, k.serverPort)
}

type flowState uint8

const (
	stSyn flowState = iota
	stSynAck
	stAwaitTLS
	stEstablished
)

type flow struct {
	state                flowState
	route                RouteKey
	filtered             bool
	udp                  bool
	synTime              time.Time
	synAckTime           time.Time
	firstServerReplyTime time.Time
	estTime              time.Time
	lastSeen             time.Time
	lastDownTime         time.Time
	lastUpTime           time.Time
	payloadBytes         int
	postEstBytes         int // payload exchanged AFTER establishment (silent-drop heuristic)
	rttDone              bool
	attemptCounted       bool
	failCounted          bool
	earlyCounted         bool
	finSeen              bool
	rstInPhaseB          bool
	seqInit              bool
	maxSeqSent           uint32
	downSeqRing          [seqRingSize]seqSpan
	downSeqHead          int
	downSeqCount         int
	downDataPkts         int
	downRetransPkts      int
	downBytes            int
	burstBytes           int
	sustainedBytes       int
	upSeqInit            bool
	maxUpSeq             uint32
	upSeqRing            [seqRingSize]seqSpan
	upSeqHead            int
	upSeqCount           int
	upDataPkts           int
	upRetransPkts        int
	upBytes              int
	upBurstBytes         int
	upSustainedBytes     int
	flowRecorded         bool
	countedConcurrent    bool
	sessionRecorded      bool
}

// FlowTracker is the passive per-flow state machine. All timestamps come
// from packet capture time, making it fully deterministic and testable.
type FlowTracker struct {
	mu              sync.Mutex
	metas           map[uint16]InboundMeta
	protoMetas      map[protoPortKey]InboundMeta
	resolve         func(prefix string) geoip.Info
	probes          *ProbeDetector
	flows           map[flowKey]*flow
	buckets         map[RouteKey]*bucket
	liveEst         map[RouteKey]int
	windowStart     time.Time
	targetCountries []string
	includeAll      bool
	scannerFiltered uint64
	filteredCount   int
}

func NewFlowTracker(metas []InboundMeta, resolve func(string) geoip.Info, probes *ProbeDetector) *FlowTracker {
	ft := &FlowTracker{
		metas:      make(map[uint16]InboundMeta),
		protoMetas: make(map[protoPortKey]InboundMeta),
		resolve:    resolve,
		probes:     probes,
		flows:      make(map[flowKey]*flow),
		buckets:    make(map[RouteKey]*bucket),
		liveEst:    make(map[RouteKey]int),
		includeAll: true,
	}
	ft.UpdateInbounds(metas)
	return ft
}

// ConcurrentConns returns the count of currently established non-filtered flows.
func (ft *FlowTracker) ConcurrentConns() int {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	total := 0
	for _, c := range ft.liveEst {
		total += c
	}
	return total
}

// SetCountryFilter configures target countries for ISP matrix isolation.
// Non-target and unknown-GeoIP packets still feed ProbeDetector and increment
// scanner_packets_filtered, but never enter route buckets.
func (ft *FlowTracker) SetCountryFilter(targetCountries []string, includeAll bool) {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	if len(targetCountries) > 0 {
		cp := make([]string, len(targetCountries))
		copy(cp, targetCountries)
		ft.targetCountries = cp
	} else {
		ft.targetCountries = nil
	}
	ft.includeAll = includeAll
}

// ScannerPacketsFiltered returns the cumulative count of non-target packets
// excluded from ISP matrix buckets.
func (ft *FlowTracker) ScannerPacketsFiltered() uint64 {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	return ft.scannerFiltered
}

func (ft *FlowTracker) UpdateInbounds(metas []InboundMeta) {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	ft.metas = make(map[uint16]InboundMeta, len(metas))
	ft.protoMetas = make(map[protoPortKey]InboundMeta, len(metas))
	for _, m := range metas {
		ft.metas[m.Port] = m
		switch inferInboundL4Proto(m) {
		case ProtoTCP, ProtoUDP:
			ft.protoMetas[protoPortKey{proto: inferInboundL4Proto(m), port: m.Port}] = m
		}
	}
}

func inferInboundL4Proto(m InboundMeta) L4Proto {
	proto := strings.ToLower(strings.TrimSpace(m.Protocol))
	tr := strings.ToLower(strings.TrimSpace(m.Transport))
	if proto == "wireguard" || proto == "hysteria" || proto == "hysteria2" || proto == "tuic" ||
		tr == "quic" || tr == "kcp" || tr == "mkcp" || tr == "udp" {
		return ProtoUDP
	}
	if tr == "tcp" || tr == "ws" || tr == "grpc" || tr == "http" || tr == "httpupgrade" || tr == "splithttp" {
		return ProtoTCP
	}
	return 0
}

func (ft *FlowTracker) lookupMeta(proto L4Proto, port uint16) (InboundMeta, bool) {
	if m, ok := ft.protoMetas[protoPortKey{proto: proto, port: port}]; ok {
		return m, true
	}
	m, ok := ft.metas[port]
	return m, ok
}

func (ft *FlowTracker) bucketFor(route RouteKey) *bucket {
	b := ft.buckets[route]
	if b == nil {
		b = &bucket{}
		ft.buckets[route] = b
	}
	return b
}

func isWireGuardInbound(meta InboundMeta) bool {
	return strings.EqualFold(meta.Protocol, "wireguard")
}

// HandlePacket feeds one anonymized packet into the state machine.
func (ft *FlowTracker) HandlePacket(p *Packet) {
	ft.mu.Lock()
	defer ft.mu.Unlock()

	var meta InboundMeta
	var clientToServer bool
	if m, ok := ft.lookupMeta(p.Proto, p.DstPort); ok {
		meta, clientToServer = m, true
	} else if m, ok := ft.lookupMeta(p.Proto, p.SrcPort); ok {
		meta, clientToServer = m, false
	} else {
		return
	}

	var clientPrefix string
	var clientPort uint16
	if clientToServer {
		clientPrefix, clientPort = p.Src.String(), p.SrcPort
	} else {
		clientPrefix, clientPort = p.Dst.String(), p.DstPort
	}
	key := flowKey{clientPrefix, clientPort, meta.Port, p.Proto}
	f := ft.flows[key]
	now := p.Time

	route := RouteKey{
		NodeID: meta.NodeID, InboundID: meta.InboundID, Port: meta.Port,
		Protocol: meta.Protocol, Transport: meta.Transport, Security: meta.Security,
		Attribution: meta.Attribution,
	}
	gi := ft.resolve(clientPrefix)
	route.ASN, route.ISP, route.Province = gi.ASN, gi.ISP, gi.Province

	filterActive := !ft.includeAll && len(ft.targetCountries) > 0
	isUnknownGeo := gi.Country == "" || gi.Country == "??" || geoip.IsUnknownISP(gi.ISP)
	if filterActive && (isUnknownGeo || !geoip.IsTargetCountry(gi.Country, ft.targetCountries, ft.includeAll)) {
		ft.handleFilteredPacket(key, f, p, meta, route, clientToServer, now)
		return
	}

	isTLS := meta.Security == "tls" || meta.Security == "reality"

	if clientToServer {
		switch {
		case p.Proto == ProtoTCP && p.Flags&SYN != 0 && p.Flags&ACK == 0:
			if f != nil && (f.finSeen || now.Sub(f.lastSeen) >= 2*time.Second) {
				ft.finalizeFlow(f)
				ft.releaseFlow(f, now)
				delete(ft.flows, key)
				if f.filtered {
					ft.filteredCount--
				}
				f = nil
			}
			if f == nil {
				f = &flow{state: stSyn, synTime: now, attemptCounted: true, route: route}
				ft.flows[key] = f
				ft.bucketFor(route).attempts++
			}
		case p.Proto == ProtoUDP && isWireGuardInbound(meta):
			if p.WGType == 1 && f == nil {
				f = &flow{state: stSyn, synTime: now, udp: true, attemptCounted: true, route: route}
				ft.flows[key] = f
				b := ft.bucketFor(route)
				b.attempts++
				b.udpAttempts++
			} else if f != nil && f.udp && !f.rttDone && !f.firstServerReplyTime.IsZero() && p.WGType != 1 && now.After(f.firstServerReplyTime) {
				delta := now.Sub(f.firstServerReplyTime)
				if delta >= MinValidUDPRTT && delta <= MaxValidUDPRTT {
					ft.bucketFor(route).samples = append(ft.bucketFor(route).samples, delta.Seconds()*1000)
					f.rttDone = true
				} else if delta > MaxValidUDPRTT {
					f.rttDone = true
				}
			}
		case p.Proto == ProtoUDP:
			// Bidirectional passive UDP tracking for Hysteria/Hysteria2/TUIC/QUIC.
			// True network RTT is measured from FirstServerReply (S->C) to the
			// next client packet (C->S), matching TCP SYN-ACK -> ACK semantics.
			if f == nil {
				f = &flow{state: stSyn, synTime: now, udp: true, attemptCounted: true, route: route}
				ft.flows[key] = f
				b := ft.bucketFor(route)
				b.attempts++
				b.udpAttempts++
			} else if f.udp && !f.rttDone && !f.firstServerReplyTime.IsZero() && now.After(f.firstServerReplyTime) {
				delta := now.Sub(f.firstServerReplyTime)
				if delta >= MinValidUDPRTT && delta <= MaxValidUDPRTT {
					ft.bucketFor(route).samples = append(ft.bucketFor(route).samples, delta.Seconds()*1000)
					f.rttDone = true
				} else if delta > MaxValidUDPRTT {
					f.rttDone = true
				}
			}
		case p.Proto == ProtoTCP && p.Flags&RST != 0:
			ft.terminate(f, route, now, true)
			ft.releaseFlow(f, now)
			delete(ft.flows, key)
			return
		case p.Proto == ProtoTCP && p.Flags&ACK != 0:
			if f != nil && f.state == stSynAck && !f.rttDone {
				rtt := now.Sub(f.synAckTime).Seconds() * 1000
				ft.bucketFor(route).samples = append(ft.bucketFor(route).samples, rtt)
				f.rttDone = true
				if isTLS {
					f.state = stAwaitTLS
				} else {
					ft.complete(f, route, now)
				}
			}
		}
		if p.ClientHelloFP != "" {
			if f == nil {
				f = &flow{state: stAwaitTLS, route: route}
				ft.flows[key] = f
			}
			ft.probes.ObserveClientHello(meta.InboundID, p.ClientHelloFP, key.tuple(), now)
		}
	} else {
		switch {
		case p.Proto == ProtoTCP && p.Flags&SYN != 0 && p.Flags&ACK != 0:
			if f == nil {
				f = &flow{state: stSynAck, synAckTime: now, route: route}
				ft.flows[key] = f
			} else if f.state == stSyn {
				f.state = stSynAck
				f.synAckTime = now
			}
		case p.Proto == ProtoTCP && p.Flags&RST != 0:
			ft.terminate(f, route, now, true)
			ft.releaseFlow(f, now)
			delete(ft.flows, key)
			return
		case p.TLSHandshakeType == 2 || p.TLSContentType == 23:
			if f != nil && f.state == stAwaitTLS {
				ft.complete(f, route, now)
			}
		case p.Proto == ProtoUDP && isWireGuardInbound(meta):
			if p.WGType == 2 && f != nil && f.state == stSyn {
				f.udp = true
				f.firstServerReplyTime = now
				ft.complete(f, route, now)
			}
		case p.Proto == ProtoUDP:
			if f != nil && f.state == stSyn {
				if now.Sub(f.synTime) <= UDPHandshakeTimeout {
					f.firstServerReplyTime = now
					ft.complete(f, route, now)
				} else if f.attemptCounted && !f.failCounted {
					ft.bucketFor(route).fail++
					f.failCounted = true
					ft.probes.ObserveHandshakeFail(route.InboundID, now)
				}
			}
		}
	}

	if f != nil {
		if p.Proto == ProtoUDP && p.QUICInitial {
			ft.bucketFor(route).quicInitialPkts++
		}
		payloadLen := p.PayloadLen
		if payloadLen == 0 && len(p.Payload) > 0 {
			payloadLen = len(p.Payload)
		}
		if payloadLen > 0 {
			if clientToServer {
				if p.Proto == ProtoTCP {
					b := ft.bucketFor(route)
					b.upDataPkts++
					f.upDataPkts++
					if recordTCPSegment(p.Seq, payloadLen, &f.upSeqInit, &f.maxUpSeq, &f.upSeqRing, &f.upSeqHead, &f.upSeqCount) {
						f.upRetransPkts++
						b.upRetransPkts++
					}
				}
				if f.state == stEstablished {
					f.upBytes += payloadLen
					f.lastUpTime = now
					elapsed := now.Sub(f.estTime)
					if elapsed >= 0 && elapsed <= BurstWindowEnd {
						f.upBurstBytes += payloadLen
					} else if elapsed > BurstWindowEnd && elapsed <= SustainedWindowEnd {
						f.upSustainedBytes += payloadLen
					}
				}
			} else {
				if p.Proto == ProtoTCP {
					b := ft.bucketFor(route)
					b.dataPkts++
					f.downDataPkts++
					if recordTCPSegment(p.Seq, payloadLen, &f.seqInit, &f.maxSeqSent, &f.downSeqRing, &f.downSeqHead, &f.downSeqCount) {
						f.downRetransPkts++
						b.retransPkts++
					}
				}
				if f.state == stEstablished {
					f.downBytes += payloadLen
					f.lastDownTime = now
					elapsed := now.Sub(f.estTime)
					if elapsed >= 0 && elapsed <= BurstWindowEnd {
						f.burstBytes += payloadLen
					} else if elapsed > BurstWindowEnd && elapsed <= SustainedWindowEnd {
						f.sustainedBytes += payloadLen
					}
				}
			}
		}
		f.lastSeen = now
		f.payloadBytes += payloadLen
		if f.state == stEstablished && now.After(f.estTime) {
			f.postEstBytes += payloadLen
		}
		if p.Flags&FIN != 0 {
			f.finSeen = true
		}
	}
}

func (ft *FlowTracker) handleFilteredPacket(key flowKey, f *flow, p *Packet, meta InboundMeta, route RouteKey, clientToServer bool, now time.Time) {
	ft.scannerFiltered++
	isTLS := meta.Security == "tls" || meta.Security == "reality"
	if clientToServer {
		switch {
		case p.Proto == ProtoTCP && p.Flags&SYN != 0 && p.Flags&ACK == 0:
			if f != nil && (f.finSeen || now.Sub(f.lastSeen) >= 2*time.Second) {
				delete(ft.flows, key)
				if f.filtered {
					ft.filteredCount--
				}
				f = nil
			}
			if f == nil && ft.filteredCount < maxFilteredFlows {
				f = &flow{state: stSyn, synTime: now, lastSeen: now, attemptCounted: true, filtered: true, route: route}
				ft.flows[key] = f
				ft.filteredCount++
			}
		case p.Proto == ProtoUDP && isWireGuardInbound(meta):
			if p.WGType == 1 && f == nil && ft.filteredCount < maxFilteredFlows {
				f = &flow{state: stSyn, synTime: now, lastSeen: now, udp: true, attemptCounted: true, filtered: true, route: route}
				ft.flows[key] = f
				ft.filteredCount++
			}
		case p.Proto == ProtoUDP:
			if f == nil && ft.filteredCount < maxFilteredFlows {
				f = &flow{state: stSyn, synTime: now, lastSeen: now, udp: true, attemptCounted: true, filtered: true, route: route}
				ft.flows[key] = f
				ft.filteredCount++
			}
		case p.Proto == ProtoTCP && p.Flags&RST != 0:
			if f != nil {
				if f.state != stEstablished && f.attemptCounted && !f.failCounted {
					ft.probes.ObserveHandshakeFail(route.InboundID, now)
				}
				delete(ft.flows, key)
				if f.filtered {
					ft.filteredCount--
				}
			}
			return
		case p.Proto == ProtoTCP && p.Flags&ACK != 0:
			if f != nil && f.state == stSynAck {
				if isTLS {
					f.state = stAwaitTLS
				} else {
					f.state = stEstablished
				}
			}
		}
		if p.ClientHelloFP != "" {
			ft.probes.ObserveClientHello(meta.InboundID, p.ClientHelloFP, key.tuple(), now)
		}
	} else {
		switch {
		case p.Proto == ProtoTCP && p.Flags&SYN != 0 && p.Flags&ACK != 0:
			if f != nil && f.state == stSyn {
				f.state = stSynAck
				f.synAckTime = now
			}
		case p.Proto == ProtoTCP && p.Flags&RST != 0:
			if f != nil {
				if f.state != stEstablished && f.attemptCounted && !f.failCounted {
					ft.probes.ObserveHandshakeFail(route.InboundID, now)
				}
				delete(ft.flows, key)
				if f.filtered {
					ft.filteredCount--
				}
			}
			return
		case p.TLSHandshakeType == 2 || p.TLSContentType == 23:
			if f != nil && f.state == stAwaitTLS {
				f.state = stEstablished
			}
		case p.Proto == ProtoUDP && isWireGuardInbound(meta):
			if p.WGType == 2 && f != nil && f.state == stSyn {
				f.state = stEstablished
			}
		case p.Proto == ProtoUDP:
			if f != nil && f.state == stSyn {
				if now.Sub(f.synTime) <= UDPHandshakeTimeout {
					f.state = stEstablished
				} else if f.attemptCounted && !f.failCounted {
					f.failCounted = true
					ft.probes.ObserveHandshakeFail(route.InboundID, now)
				}
			}
		}
	}
	if f != nil {
		f.lastSeen = now
	}
}

func (ft *FlowTracker) complete(f *flow, route RouteKey, now time.Time) {
	wasEstablished := f.state == stEstablished
	f.state = stEstablished
	f.estTime = now
	b := ft.bucketFor(route)
	b.ok++
	if f.udp {
		b.udpOK++
	}
	if !f.synTime.IsZero() && now.After(f.synTime) {
		if hsMs := now.Sub(f.synTime).Seconds() * 1000; hsMs >= 0 && hsMs <= float64(HandshakeTimeout/time.Millisecond) && len(b.handshakeSamples) < 1024 {
			b.handshakeSamples = append(b.handshakeSamples, hsMs)
		}
	}
	if !wasEstablished && !f.filtered && !f.countedConcurrent {
		f.countedConcurrent = true
		ft.liveEst[route]++
		if ft.liveEst[route] > b.peakConcurrent {
			b.peakConcurrent = ft.liveEst[route]
		}
	}
	ft.probes.ObserveHandshakeOK(route.InboundID, now)
}

func (ft *FlowTracker) releaseFlow(f *flow, now time.Time) {
	if f == nil || f.filtered {
		return
	}
	if f.state == stEstablished && !f.estTime.IsZero() && !f.sessionRecorded {
		endAt := f.lastSeen
		if endAt.Before(now) && now.Sub(endAt) < FlowTTL {
			endAt = now
		}
		if !endAt.Before(f.estTime) {
			durSec := endAt.Sub(f.estTime).Seconds()
			if durSec >= 0 {
				b := ft.bucketFor(f.route)
				if len(b.sessionDurations) < 1024 {
					b.sessionDurations = append(b.sessionDurations, durSec)
				}
			}
		}
		f.sessionRecorded = true
	}
	if f.countedConcurrent {
		f.countedConcurrent = false
		if ft.liveEst[f.route] > 1 {
			ft.liveEst[f.route]--
		} else {
			delete(ft.liveEst, f.route)
		}
	}
}

func (ft *FlowTracker) terminate(f *flow, route RouteKey, now time.Time, rst bool) {
	if f == nil || f.filtered {
		return
	}
	b := ft.bucketFor(route)
	if f.state != stEstablished {
		if f.attemptCounted && !f.failCounted {
			b.fail++
			f.failCounted = true
			ft.probes.ObserveHandshakeFail(route.InboundID, now)
		}
		return
	}
	if rst && !f.earlyCounted && now.Sub(f.estTime) < EarlyDropWindow && f.payloadBytes < EarlyDropMaxBytes {
		b.early++
		f.earlyCounted = true
	}
	if rst {
		elapsed := now.Sub(f.estTime)
		if elapsed > BurstWindowEnd && elapsed <= SustainedWindowEnd {
			f.rstInPhaseB = true
		}
	}
	if f.lastSeen.Before(now) {
		f.lastSeen = now
	}
	ft.finalizeFlow(f)
}

func (ft *FlowTracker) finalizeFlow(f *flow) {
	if f == nil || f.filtered || f.flowRecorded || f.state != stEstablished {
		return
	}
	activeDur := f.lastSeen.Sub(f.estTime)
	var downDataDur, upDataDur time.Duration
	if !f.lastDownTime.IsZero() && f.lastDownTime.After(f.estTime) {
		downDataDur = f.lastDownTime.Sub(f.estTime)
	}
	if !f.lastUpTime.IsZero() && f.lastUpTime.After(f.estTime) {
		upDataDur = f.lastUpTime.Sub(f.estTime)
	}

	qualifiesDownGoodput := f.downBytes >= MinGoodputBytes && downDataDur >= MinGoodputDuration
	qualifiesDownRetrans := f.downDataPkts >= HeavyRetransMinPkts
	qualifiesDownBurst := f.burstBytes > 0 && f.sustainedBytes >= MinSustainedThrottle && activeDur > BurstWindowEnd

	qualifiesUpGoodput := f.upBytes >= MinUpGoodputBytes && upDataDur >= MinGoodputDuration
	qualifiesUpRetrans := f.upDataPkts >= UpHeavyRetransMinPkts
	qualifiesUpBurst := f.upBurstBytes > 0 && f.upSustainedBytes >= UpMinSustainedThrottle && activeDur > BurstWindowEnd

	if !qualifiesDownGoodput && !qualifiesDownRetrans && !qualifiesDownBurst &&
		!qualifiesUpGoodput && !qualifiesUpRetrans && !qualifiesUpBurst {
		return
	}

	f.flowRecorded = true
	b := ft.bucketFor(f.route)
	b.activeFlows++

	if qualifiesDownGoodput {
		var goodput float64
		if f.sustainedBytes >= MinSustainedGoodput && downDataDur > BurstWindowEnd {
			sustainedEnd := downDataDur
			if sustainedEnd > SustainedWindowEnd {
				sustainedEnd = SustainedWindowEnd
			}
			if sustainedSec := (sustainedEnd - BurstWindowEnd).Seconds(); sustainedSec > 0 {
				goodput = float64(f.sustainedBytes) / sustainedSec / 1024.0
			}
		} else {
			goodput = float64(f.downBytes) / downDataDur.Seconds() / 1024.0
		}
		if goodput > 0 {
			b.goodputSamples = append(b.goodputSamples, goodput)
		}
	}

	if qualifiesUpGoodput {
		var upGoodput float64
		if f.upSustainedBytes >= MinUpSustainedGoodput && upDataDur > BurstWindowEnd {
			sustainedEnd := upDataDur
			if sustainedEnd > SustainedWindowEnd {
				sustainedEnd = SustainedWindowEnd
			}
			if sustainedSec := (sustainedEnd - BurstWindowEnd).Seconds(); sustainedSec > 0 {
				upGoodput = float64(f.upSustainedBytes) / sustainedSec / 1024.0
			}
		} else {
			upGoodput = float64(f.upBytes) / upDataDur.Seconds() / 1024.0
		}
		if upGoodput > 0 {
			b.upGoodputSamples = append(b.upGoodputSamples, upGoodput)
		}
	}

	downThrottled := false
	if qualifiesDownRetrans && float64(f.downRetransPkts)/float64(f.downDataPkts) >= HeavyRetransMinRatio {
		downThrottled = true
	}
	if !downThrottled && f.burstBytes > 0 && f.sustainedBytes >= MinSustainedThrottle && (f.downRetransPkts >= MinThrottleRetrans || f.rstInPhaseB) {
		burstKBps := float64(f.burstBytes) / BurstWindowEnd.Seconds() / 1024.0
		phaseBEnd := downDataDur
		if f.rstInPhaseB && activeDur > phaseBEnd {
			phaseBEnd = activeDur
		}
		if phaseBEnd > SustainedWindowEnd {
			phaseBEnd = SustainedWindowEnd
		}
		if sustainedSec := (phaseBEnd - BurstWindowEnd).Seconds(); sustainedSec > 0 {
			sustainedKBps := float64(f.sustainedBytes) / sustainedSec / 1024.0
			if burstKBps >= BurstThrottleMinKBps && sustainedKBps < SustainedThrottleMax {
				downThrottled = true
			}
		}
	}
	if downThrottled {
		b.throttledFlows++
	}

	upThrottled := false
	if qualifiesUpRetrans && float64(f.upRetransPkts)/float64(f.upDataPkts) >= UpHeavyRetransMinRatio {
		upThrottled = true
	}
	if !upThrottled && f.upBurstBytes > 0 && f.upSustainedBytes >= UpMinSustainedThrottle && (f.upRetransPkts >= UpMinThrottleRetrans || f.rstInPhaseB) {
		upBurstKBps := float64(f.upBurstBytes) / BurstWindowEnd.Seconds() / 1024.0
		phaseBEnd := upDataDur
		if f.rstInPhaseB && activeDur > phaseBEnd {
			phaseBEnd = activeDur
		}
		if phaseBEnd > SustainedWindowEnd {
			phaseBEnd = SustainedWindowEnd
		}
		if sustainedSec := (phaseBEnd - BurstWindowEnd).Seconds(); sustainedSec > 0 {
			upSustainedKBps := float64(f.upSustainedBytes) / sustainedSec / 1024.0
			if upBurstKBps >= UpBurstThrottleMinKBps && upSustainedKBps < UpSustainedThrottleMax {
				upThrottled = true
			}
		}
	}
	if upThrottled {
		b.upThrottledFlows++
	}
}

// Flush closes the current 1-minute window when due, sweeps stale flows and
// returns the bucket snapshots plus drained probe events.
func (ft *FlowTracker) Flush(now time.Time) ([]BucketSnapshot, []ProbeEvent) {
	ft.mu.Lock()
	defer ft.mu.Unlock()

	if ft.windowStart.IsZero() {
		ft.windowStart = now.Truncate(time.Minute)
	}
	ft.sweep(now)
	if now.Sub(ft.windowStart) < time.Minute {
		return nil, ft.probes.DrainEvents()
	}

	for rk, cnt := range ft.liveEst {
		if cnt > 0 {
			b := ft.bucketFor(rk)
			if cnt > b.peakConcurrent {
				b.peakConcurrent = cnt
			}
		}
	}

	out := make([]BucketSnapshot, 0, len(ft.buckets))
	for route, b := range ft.buckets {
		peak := b.peakConcurrent
		if cur := ft.liveEst[route]; cur > peak {
			peak = cur
		}
		peakPtr := &peak
		out = append(out, BucketSnapshot{
			Route: route, WindowStart: ft.windowStart,
			Attempts: b.attempts, HandshakeOK: b.ok, HandshakeFail: b.fail, EarlyDrops: b.early,
			P50: stats.Percentile(b.samples, 50), P95: stats.Percentile(b.samples, 95),
			Samples:             b.samples,
			HandshakeSamples:    b.handshakeSamples,
			SessionDurations:    b.sessionDurations,
			PeakConcurrentConns: peakPtr,
			DataPkts:            b.dataPkts,
			RetransPkts:         b.retransPkts,
			ActiveFlows:         b.activeFlows,
			ThrottledFlows:      b.throttledFlows,
			GoodputKBps:         stats.Percentile(b.goodputSamples, 50),
			UpDataPkts:          b.upDataPkts,
			UpRetransPkts:       b.upRetransPkts,
			UpThrottledFlows:    b.upThrottledFlows,
			UpGoodputKBps:       stats.Percentile(b.upGoodputSamples, 50),
			UDPAttempts:         b.udpAttempts,
			UDPOK:               b.udpOK,
			UDPEarlyDrops:       b.udpEarly,
			QUICInitialPkts:     b.quicInitialPkts,
			GoodputSamples:      len(b.goodputSamples),
			UpGoodputSamples:    len(b.upGoodputSamples),
		})
	}
	ft.buckets = make(map[RouteKey]*bucket)
	ft.windowStart = now.Truncate(time.Minute)
	return out, ft.probes.DrainEvents()
}

func (ft *FlowTracker) sweep(now time.Time) {
	for key, f := range ft.flows {
		idle := now.Sub(f.lastSeen)
		hsTimedOut := idle > HandshakeTimeout
		if f.udp {
			hsTimedOut = now.Sub(f.synTime) > UDPHandshakeTimeout
		}
		if f.filtered {
			if f.state != stEstablished && f.attemptCounted && !f.failCounted && hsTimedOut {
				f.failCounted = true
				ft.probes.ObserveHandshakeFail(f.route.InboundID, now)
			}
			if idle > FlowTTL || (f.state == stEstablished && idle > HandshakeTimeout) {
				delete(ft.flows, key)
				ft.filteredCount--
			}
			continue
		}
		if f.state != stEstablished && f.attemptCounted && !f.failCounted && hsTimedOut {
			ft.bucketFor(f.route).fail++
			f.failCounted = true
			ft.probes.ObserveHandshakeFail(f.route.InboundID, now)
		}
		// Silent early drop: some post-handshake data was exchanged, then the
		// flow went silent within the early window with no FIN (DPI drop).
		// Pure idle connections (no data attempt) are NOT counted.
		if f.state == stEstablished && !f.finSeen && !f.earlyCounted &&
			f.postEstBytes > 0 && f.postEstBytes < EarlyDropMaxBytes &&
			now.Sub(f.estTime) >= EarlyDropWindow && idle >= EarlyDropWindow {
			b := ft.bucketFor(f.route)
			b.early++
			if f.udp {
				b.udpEarly++
			}
			f.earlyCounted = true
		}
		if f.state == stEstablished && !f.flowRecorded {
			activeDur := f.lastSeen.Sub(f.estTime)
			var downDataDur, upDataDur time.Duration
			if !f.lastDownTime.IsZero() && f.lastDownTime.After(f.estTime) {
				downDataDur = f.lastDownTime.Sub(f.estTime)
			}
			if !f.lastUpTime.IsZero() && f.lastUpTime.After(f.estTime) {
				upDataDur = f.lastUpTime.Sub(f.estTime)
			}
			if f.finSeen || idle > FlowTTL || activeDur >= SustainedWindowEnd ||
				(downDataDur >= MinGoodputDuration && idle >= EarlyDropWindow) ||
				(upDataDur >= MinGoodputDuration && idle >= EarlyDropWindow) {
				ft.finalizeFlow(f)
			}
		}
		if idle > FlowTTL {
			ft.releaseFlow(f, now)
			delete(ft.flows, key)
		}
	}
}
