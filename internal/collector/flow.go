package collector

import (
	"strings"
	"sync"
	"time"

	"clivpn/internal/geoip"
	"clivpn/internal/stats"
)

// Tunables (Phase 1 heuristics + Phase 6/v1.1.7 DPI retransmission & throttling).
const (
	EarlyDropWindow      = 5 * time.Second
	EarlyDropMaxBytes    = 2048
	HandshakeTimeout     = 10 * time.Second
	UDPHandshakeTimeout  = 5 * time.Second
	FlowTTL              = 30 * time.Second
	BurstWindowEnd       = 3 * time.Second
	SustainedWindowEnd   = 20 * time.Second
	MinActiveDuration    = 5 * time.Second
	MinGoodputDuration   = 2 * time.Second
	MinGoodputBytes      = 64 * 1024
	MinSustainedGoodput  = 16 * 1024
	MinSustainedThrottle = 4096
	MinThrottleRetrans   = 2
	BurstThrottleMinKBps = 150.0
	SustainedThrottleMax = 40.0
	HeavyRetransMinPkts  = 20
	HeavyRetransMinRatio = 0.08
	maxFilteredFlows     = 16384
)

// InboundMeta describes one observed 3x-ui inbound port.
type InboundMeta struct {
	NodeID    string `json:"node_id"`
	InboundID int    `json:"inbound_id"`
	Port      uint16 `json:"port"`
	Protocol  string `json:"protocol"`
	Transport string `json:"transport"`
	Security  string `json:"security"`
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
	ASN       uint   `json:"asn"`
	ISP       string `json:"isp"`
	Province  string `json:"province"`
}

// BucketSnapshot is one flushed 1-minute route bucket.
type BucketSnapshot struct {
	Route          RouteKey  `json:"route"`
	WindowStart    time.Time `json:"window_start"`
	Attempts       int       `json:"total_attempts"`
	HandshakeOK    int       `json:"handshake_ok"`
	HandshakeFail  int       `json:"handshake_fail"`
	EarlyDrops     int       `json:"early_drops"`
	P50            float64   `json:"rtt_ms_p50"`
	P95            float64   `json:"rtt_ms_p95"`
	Samples        []float64 `json:"rtt_samples"`
	DataPkts       int       `json:"data_pkts"`
	RetransPkts    int       `json:"retrans_pkts"`
	ActiveFlows    int       `json:"active_flows"`
	ThrottledFlows int       `json:"throttled_flows"`
	GoodputKBps    float64   `json:"goodput_kbps"`
}

type bucket struct {
	attempts, ok, fail, early   int
	samples                     []float64
	dataPkts, retransPkts       int
	activeFlows, throttledFlows int
	goodputSamples              []float64
}

type flowKey struct {
	clientPrefix string // masked /24 or /48, memory only
	clientPort   uint16
	serverPort   uint16
}

type flowState uint8

const (
	stSyn flowState = iota
	stSynAck
	stAwaitTLS
	stEstablished
)

type flow struct {
	state           flowState
	route           RouteKey
	filtered        bool
	udp             bool
	synTime         time.Time
	synAckTime      time.Time
	estTime         time.Time
	lastSeen        time.Time
	lastDownTime    time.Time
	payloadBytes    int
	postEstBytes    int // payload exchanged AFTER establishment (silent-drop heuristic)
	rttDone         bool
	attemptCounted  bool
	failCounted     bool
	earlyCounted    bool
	finSeen         bool
	rstInPhaseB     bool
	seqInit         bool
	maxSeqSent      uint32
	downDataPkts    int
	downRetransPkts int
	downBytes       int
	burstBytes      int
	sustainedBytes  int
	flowRecorded    bool
}

// FlowTracker is the passive per-flow state machine. All timestamps come
// from packet capture time, making it fully deterministic and testable.
type FlowTracker struct {
	mu              sync.Mutex
	metas           map[uint16]InboundMeta
	resolve         func(prefix string) geoip.Info
	probes          *ProbeDetector
	flows           map[flowKey]*flow
	buckets         map[RouteKey]*bucket
	windowStart     time.Time
	targetCountries []string
	includeAll      bool
	scannerFiltered uint64
	filteredCount   int
}

func NewFlowTracker(metas []InboundMeta, resolve func(string) geoip.Info, probes *ProbeDetector) *FlowTracker {
	ft := &FlowTracker{
		metas:      make(map[uint16]InboundMeta),
		resolve:    resolve,
		probes:     probes,
		flows:      make(map[flowKey]*flow),
		buckets:    make(map[RouteKey]*bucket),
		includeAll: true,
	}
	ft.UpdateInbounds(metas)
	return ft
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
	for _, m := range metas {
		ft.metas[m.Port] = m
	}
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
	if m, ok := ft.metas[p.DstPort]; ok {
		meta, clientToServer = m, true
	} else if m, ok := ft.metas[p.SrcPort]; ok {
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
	key := flowKey{clientPrefix, clientPort, meta.Port}
	f := ft.flows[key]
	now := p.Time

	route := RouteKey{
		NodeID: meta.NodeID, InboundID: meta.InboundID, Port: meta.Port,
		Protocol: meta.Protocol, Transport: meta.Transport, Security: meta.Security,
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
			if f == nil {
				f = &flow{state: stSyn, synTime: now, attemptCounted: true, route: route}
				ft.flows[key] = f
				ft.bucketFor(route).attempts++
			}
		case p.Proto == ProtoUDP && isWireGuardInbound(meta):
			if p.WGType == 1 && f == nil {
				f = &flow{state: stSyn, synTime: now, attemptCounted: true, route: route}
				ft.flows[key] = f
				ft.bucketFor(route).attempts++
			}
		case p.Proto == ProtoUDP:
			// Bidirectional passive UDP tracking for Hysteria/Hysteria2/TUIC/QUIC.
			if f == nil {
				f = &flow{state: stSyn, synTime: now, udp: true, attemptCounted: true, route: route}
				ft.flows[key] = f
				ft.bucketFor(route).attempts++
			}
		case p.Proto == ProtoTCP && p.Flags&RST != 0:
			ft.terminate(f, route, now, true)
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
			ft.probes.ObserveClientHello(meta.InboundID, p.ClientHelloFP, now)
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
			delete(ft.flows, key)
			return
		case p.TLSHandshakeType == 2 || p.TLSContentType == 23:
			if f != nil && f.state == stAwaitTLS {
				ft.complete(f, route, now)
			}
		case p.Proto == ProtoUDP && isWireGuardInbound(meta):
			if p.WGType == 2 && f != nil && f.state == stSyn {
				rtt := now.Sub(f.synTime).Seconds() * 1000
				ft.bucketFor(route).samples = append(ft.bucketFor(route).samples, rtt)
				f.rttDone = true
				ft.complete(f, route, now)
			}
		case p.Proto == ProtoUDP:
			if f != nil && f.state == stSyn {
				if now.Sub(f.synTime) <= UDPHandshakeTimeout {
					rtt := now.Sub(f.synTime).Seconds() * 1000
					ft.bucketFor(route).samples = append(ft.bucketFor(route).samples, rtt)
					f.rttDone = true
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
		payloadLen := p.PayloadLen
		if payloadLen == 0 && len(p.Payload) > 0 {
			payloadLen = len(p.Payload)
		}
		if !clientToServer && payloadLen > 0 {
			if p.Proto == ProtoTCP {
				b := ft.bucketFor(route)
				b.dataPkts++
				f.downDataPkts++
				endSeq := p.Seq + uint32(payloadLen)
				if !f.seqInit {
					f.maxSeqSent = endSeq
					f.seqInit = true
				} else {
					// RFC 1982 wrap-around safe sequence comparison.
					if int32(p.Seq-f.maxSeqSent) < 0 {
						f.downRetransPkts++
						b.retransPkts++
					}
					if int32(endSeq-f.maxSeqSent) > 0 {
						f.maxSeqSent = endSeq
					}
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
			if f == nil && ft.filteredCount < maxFilteredFlows {
				f = &flow{state: stSyn, synTime: now, lastSeen: now, attemptCounted: true, filtered: true, route: route}
				ft.flows[key] = f
				ft.filteredCount++
			}
		case p.Proto == ProtoUDP && isWireGuardInbound(meta):
			if p.WGType == 1 && f == nil && ft.filteredCount < maxFilteredFlows {
				f = &flow{state: stSyn, synTime: now, lastSeen: now, attemptCounted: true, filtered: true, route: route}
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
			ft.probes.ObserveClientHello(meta.InboundID, p.ClientHelloFP, now)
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
	f.state = stEstablished
	f.estTime = now
	ft.bucketFor(route).ok++
	ft.probes.ObserveHandshakeOK(route.InboundID, now)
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
	var dataDur time.Duration
	if !f.lastDownTime.IsZero() && f.lastDownTime.After(f.estTime) {
		dataDur = f.lastDownTime.Sub(f.estTime)
	}

	qualifiesGoodput := f.downBytes >= MinGoodputBytes && dataDur >= MinGoodputDuration
	qualifiesRetrans := f.downDataPkts >= HeavyRetransMinPkts
	qualifiesBurstCheck := f.burstBytes > 0 && f.sustainedBytes >= MinSustainedThrottle && activeDur > BurstWindowEnd
	if !qualifiesGoodput && !qualifiesRetrans && !qualifiesBurstCheck {
		return
	}

	f.flowRecorded = true
	b := ft.bucketFor(f.route)
	b.activeFlows++

	if qualifiesGoodput {
		var goodput float64
		if f.sustainedBytes >= MinSustainedGoodput && dataDur > BurstWindowEnd {
			sustainedEnd := dataDur
			if sustainedEnd > SustainedWindowEnd {
				sustainedEnd = SustainedWindowEnd
			}
			if sustainedSec := (sustainedEnd - BurstWindowEnd).Seconds(); sustainedSec > 0 {
				goodput = float64(f.sustainedBytes) / sustainedSec / 1024.0
			}
		} else {
			goodput = float64(f.downBytes) / dataDur.Seconds() / 1024.0
		}
		if goodput > 0 {
			b.goodputSamples = append(b.goodputSamples, goodput)
		}
	}

	throttled := false
	if qualifiesRetrans && float64(f.downRetransPkts)/float64(f.downDataPkts) >= HeavyRetransMinRatio {
		throttled = true
	}
	if !throttled && f.burstBytes > 0 && f.sustainedBytes >= MinSustainedThrottle && (f.downRetransPkts >= MinThrottleRetrans || f.rstInPhaseB) {
		burstKBps := float64(f.burstBytes) / BurstWindowEnd.Seconds() / 1024.0
		phaseBEnd := dataDur
		if f.rstInPhaseB && activeDur > phaseBEnd {
			phaseBEnd = activeDur
		}
		if phaseBEnd > SustainedWindowEnd {
			phaseBEnd = SustainedWindowEnd
		}
		if sustainedSec := (phaseBEnd - BurstWindowEnd).Seconds(); sustainedSec > 0 {
			sustainedKBps := float64(f.sustainedBytes) / sustainedSec / 1024.0
			if burstKBps >= BurstThrottleMinKBps && sustainedKBps < SustainedThrottleMax {
				throttled = true
			}
		}
	}
	if throttled {
		b.throttledFlows++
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

	out := make([]BucketSnapshot, 0, len(ft.buckets))
	for route, b := range ft.buckets {
		out = append(out, BucketSnapshot{
			Route: route, WindowStart: ft.windowStart,
			Attempts: b.attempts, HandshakeOK: b.ok, HandshakeFail: b.fail, EarlyDrops: b.early,
			P50: stats.Percentile(b.samples, 50), P95: stats.Percentile(b.samples, 95),
			Samples:        b.samples,
			DataPkts:       b.dataPkts,
			RetransPkts:    b.retransPkts,
			ActiveFlows:    b.activeFlows,
			ThrottledFlows: b.throttledFlows,
			GoodputKBps:    stats.Percentile(b.goodputSamples, 50),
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
			ft.bucketFor(f.route).early++
			f.earlyCounted = true
		}
		if f.state == stEstablished && !f.flowRecorded {
			activeDur := f.lastSeen.Sub(f.estTime)
			var dataDur time.Duration
			if !f.lastDownTime.IsZero() && f.lastDownTime.After(f.estTime) {
				dataDur = f.lastDownTime.Sub(f.estTime)
			}
			if f.finSeen || idle > FlowTTL || activeDur >= SustainedWindowEnd || (dataDur >= MinGoodputDuration && idle >= EarlyDropWindow) {
				ft.finalizeFlow(f)
			}
		}
		if idle > FlowTTL {
			delete(ft.flows, key)
		}
	}
}
