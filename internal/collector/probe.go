package collector

import (
	"sync"
	"time"
)

// Probe detection tunables.
const (
	ProbeWindow      = 6 * time.Hour
	FingerprintTTL   = 10 * time.Minute
	BurstWindow      = 60 * time.Second
	BurstFailCount   = 3
	ReplayPoints     = 20
	ReplayCap        = 80
	BurstPoints      = 20
	BurstCap         = 20
	WarningThreshold = 40
	fpPruneInterval  = 30 * time.Second
	fpPruneSizeLimit = 4096
)

// ProbeEvent is one anonymized detection record (no IPs, no payloads).
type ProbeEvent struct {
	Time      time.Time `json:"time"`
	NodeID    string    `json:"node_id"`
	InboundID int       `json:"inbound_id"`
	Kind      string    `json:"kind"` // "replay" | "burst"
	Score     int       `json:"score"`
}

type fpEntry struct {
	lastSeen time.Time
	tuples   map[string]struct{}
}

// ProbeDetector implements the strictly passive Active-Probing detector:
// ClientHello replay fingerprinting (+20 each, capped 80) and post-client
// failed-handshake bursts (+20, capped 20) over a rolling 6-hour window.
type ProbeDetector struct {
	mu         sync.Mutex
	nodeID     string
	fp         map[int]map[string]*fpEntry
	lastPrune  map[int]time.Time
	replays    map[int][]time.Time
	bursts     map[int][]time.Time
	lastValid  map[int]time.Time
	failStreak map[int]int
	armed      map[int]bool
	pending    []ProbeEvent
}

func NewProbeDetector(nodeID string) *ProbeDetector {
	return &ProbeDetector{
		nodeID:     nodeID,
		fp:         make(map[int]map[string]*fpEntry),
		lastPrune:  make(map[int]time.Time),
		replays:    make(map[int][]time.Time),
		bursts:     make(map[int][]time.Time),
		lastValid:  make(map[int]time.Time),
		failStreak: make(map[int]int),
		armed:      make(map[int]bool),
	}
}

// ObserveClientHello records a full ClientHello fingerprint for a connection
// 4-tuple (clientPrefix:clientPort->serverPort). TCP retransmissions on the
// exact same 4-tuple are ignored; an identical ClientHello arriving on a new
// connection within FingerprintTTL counts as a replay (+20, cap 80).
func (d *ProbeDetector) ObserveClientHello(inboundID int, fp, connTuple string, now time.Time) {
	if fp == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	m := d.fp[inboundID]
	if m == nil {
		m = make(map[string]*fpEntry)
		d.fp[inboundID] = m
	}
	if len(m) > fpPruneSizeLimit || now.Sub(d.lastPrune[inboundID]) >= fpPruneInterval {
		for k, e := range m {
			if now.Sub(e.lastSeen) > FingerprintTTL {
				delete(m, k)
			}
		}
		d.lastPrune[inboundID] = now
	}
	entry, ok := m[fp]
	if !ok || now.Sub(entry.lastSeen) > FingerprintTTL {
		fresh := &fpEntry{
			lastSeen: now,
			tuples:   make(map[string]struct{}),
		}
		if connTuple != "" {
			fresh.tuples[connTuple] = struct{}{}
		}
		m[fp] = fresh
		return
	}
	// Exact same 4-tuple within TTL is a TCP retransmission, not a DPI replay.
	if connTuple != "" {
		if _, seen := entry.tuples[connTuple]; seen {
			entry.lastSeen = now
			return
		}
		entry.tuples[connTuple] = struct{}{}
	}
	entry.lastSeen = now
	d.replays[inboundID] = append(d.replays[inboundID], now)
	score, _, _ := d.scoreLocked(inboundID, now)
	d.pending = append(d.pending, ProbeEvent{
		Time: now, NodeID: d.nodeID, InboundID: inboundID,
		Kind: "replay", Score: score,
	})
}

// ObserveHandshakeOK arms the post-client burst detector.
func (d *ProbeDetector) ObserveHandshakeOK(inboundID int, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lastValid[inboundID] = now
	d.failStreak[inboundID] = 0
	d.armed[inboundID] = true
}

// ObserveHandshakeFail counts suspicious failures right after a valid client
// handshake; BurstFailCount failures within BurstWindow fire one burst event.
func (d *ProbeDetector) ObserveHandshakeFail(inboundID int, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.armed[inboundID] {
		return
	}
	if now.Sub(d.lastValid[inboundID]) > BurstWindow {
		return
	}
	d.failStreak[inboundID]++
	if d.failStreak[inboundID] >= BurstFailCount {
		d.bursts[inboundID] = append(d.bursts[inboundID], now)
		d.armed[inboundID] = false
		score, _, _ := d.scoreLocked(inboundID, now)
		d.pending = append(d.pending, ProbeEvent{
			Time: now, NodeID: d.nodeID, InboundID: inboundID,
			Kind: "burst", Score: score,
		})
	}
}

// Score returns the current 0..100 probe score and window counters.
func (d *ProbeDetector) Score(inboundID int, now time.Time) (score, replays, bursts int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.scoreLocked(inboundID, now)
}

func (d *ProbeDetector) scoreLocked(inboundID int, now time.Time) (int, int, int) {
	d.replays[inboundID] = pruneTimes(d.replays[inboundID], now, ProbeWindow)
	d.bursts[inboundID] = pruneTimes(d.bursts[inboundID], now, ProbeWindow)
	r, b := len(d.replays[inboundID]), len(d.bursts[inboundID])
	rs := r * ReplayPoints
	if rs > ReplayCap {
		rs = ReplayCap
	}
	bs := b * BurstPoints
	if bs > BurstCap {
		bs = BurstCap
	}
	score := rs + bs
	if score > 100 {
		score = 100
	}
	return score, r, b
}

// DrainEvents returns and clears pending probe events.
func (d *ProbeDetector) DrainEvents() []ProbeEvent {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := d.pending
	d.pending = nil
	return out
}

func pruneTimes(ts []time.Time, now time.Time, window time.Duration) []time.Time {
	i := 0
	for _, t := range ts {
		if now.Sub(t) <= window {
			ts[i] = t
			i++
		}
	}
	return ts[:i]
}
