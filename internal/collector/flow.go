package collector

import (
	"sync"
	"time"

	"xui-insight/internal/geoip"
	"xui-insight/internal/stats"
)

// Tunables (Phase 1 heuristics).
const (
	EarlyDropWindow   = 5 * time.Second
	EarlyDropMaxBytes = 2048
	HandshakeTimeout  = 10 * time.Second
	FlowTTL           = 30 * time.Second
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
	ASN       uint   `json:"asn"`
	ISP       string `json:"isp"`
	Province  string `json:"province"`
}

// BucketSnapshot is one flushed 1-minute route bucket.
type BucketSnapshot struct {
	Route         RouteKey    `json:"route"`
	WindowStart   time.Time   `json:"window_start"`
	Attempts      int         `json:"total_attempts"`
	HandshakeOK   int         `json:"handshake_ok"`
	HandshakeFail int         `json:"handshake_fail"`
	EarlyDrops    int         `json:"early_drops"`
	P50           float64     `json:"rtt_ms_p50"`
	P95           float64     `json:"rtt_ms_p95"`
	Samples       []float64   `json:"rtt_samples"`
}

type bucket struct {
	attempts, ok, fail, early int
	samples                   []float64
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
	state         flowState
	route         RouteKey
	synTime       time.Time
	synAckTime    time.Time
	estTime       time.Time
	lastSeen      time.Time
	payloadBytes  int
	postEstBytes  int // payload exchanged AFTER establishment (silent-drop heuristic)
	rttDone       bool
	attemptCounted bool
	failCounted   bool
	earlyCounted  bool
	finSeen       bool
}

// FlowTracker is the passive per-flow state machine. All timestamps come
// from packet capture time, making it fully deterministic and testable.
type FlowTracker struct {
	mu          sync.Mutex
	metas       map[uint16]InboundMeta
	resolve     func(prefix string) geoip.Info
	probes      *ProbeDetector
	flows       map[flowKey]*flow
	buckets     map[RouteKey]*bucket
	windowStart time.Time
}

func NewFlowTracker(metas []InboundMeta, resolve func(string) geoip.Info, probes *ProbeDetector) *FlowTracker {
	ft := &FlowTracker{
		metas:   make(map[uint16]InboundMeta),
		resolve: resolve,
		probes:  probes,
		flows:   make(map[flowKey]*flow),
		buckets: make(map[RouteKey]*bucket),
	}
	ft.UpdateInbounds(metas)
	return ft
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
		Protocol: meta.Protocol, Transport: meta.Transport,
	}
	gi := ft.resolve(clientPrefix)
	route.ASN, route.ISP, route.Province = gi.ASN, gi.ISP, gi.Province

	isTLS := meta.Security == "tls" || meta.Security == "reality"

	if clientToServer {
		switch {
		case p.Proto == ProtoTCP && p.Flags&SYN != 0 && p.Flags&ACK == 0:
			if f == nil {
				f = &flow{state: stSyn, synTime: now, attemptCounted: true, route: route}
				ft.flows[key] = f
				ft.bucketFor(route).attempts++
			}
		case p.Proto == ProtoUDP && (p.QUICInitial || p.WGType == 1):
			if f == nil {
				f = &flow{state: stSyn, synTime: now, attemptCounted: true, route: route}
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
		case p.QUICLongHeader || p.WGType == 2:
			if f != nil && f.state == stSyn {
				rtt := now.Sub(f.synTime).Seconds() * 1000
				ft.bucketFor(route).samples = append(ft.bucketFor(route).samples, rtt)
				f.rttDone = true
				ft.complete(f, route, now)
			}
		}
	}

	if f != nil {
		f.lastSeen = now
		f.payloadBytes += len(p.Payload)
		if f.state == stEstablished && now.After(f.estTime) {
			f.postEstBytes += len(p.Payload)
		}
		if p.Flags&FIN != 0 {
			f.finSeen = true
		}
	}
}

func (ft *FlowTracker) complete(f *flow, route RouteKey, now time.Time) {
	f.state = stEstablished
	f.estTime = now
	ft.bucketFor(route).ok++
	ft.probes.ObserveHandshakeOK(route.InboundID, now)
}

func (ft *FlowTracker) terminate(f *flow, route RouteKey, now time.Time, rst bool) {
	if f == nil {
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
			Samples: b.samples,
		})
	}
	ft.buckets = make(map[RouteKey]*bucket)
	ft.windowStart = now.Truncate(time.Minute)
	return out, ft.probes.DrainEvents()
}

func (ft *FlowTracker) sweep(now time.Time) {
	for key, f := range ft.flows {
		idle := now.Sub(f.lastSeen)
		if f.state != stEstablished && f.attemptCounted && !f.failCounted && idle > HandshakeTimeout {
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
		if idle > FlowTTL {
			delete(ft.flows, key)
		}
	}
}