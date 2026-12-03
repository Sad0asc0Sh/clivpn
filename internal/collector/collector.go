package collector

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"clivpn/internal/geoip"
)

// Stats describes collector liveness for node heartbeats.
type Stats struct {
	PPS                    float64 `json:"pps"`
	PortsObserved          int     `json:"ports_observed"`
	Status                 string  `json:"collector_status"`
	ScannerPacketsFiltered uint64  `json:"scanner_packets_filtered,omitempty"`
}

// FlushFunc receives 1-minute bucket snapshots and probe events.
type FlushFunc func(buckets []BucketSnapshot, events []ProbeEvent, st Stats)

// Collector wires the raw socket to the flow tracker. Passive only: it never
// writes to the socket.
type Collector struct {
	nodeID   string
	resolver *geoip.Resolver
	tracker  *FlowTracker
	probes   *ProbeDetector
	OnFlush  FlushFunc

	mu    sync.Mutex
	metas []InboundMeta
	sock  packetSocket

	packets atomic.Uint64
}

func New(nodeID string, resolver *geoip.Resolver, metas []InboundMeta) *Collector {
	probes := NewProbeDetector(nodeID)
	c := &Collector{
		nodeID:   nodeID,
		resolver: resolver,
		probes:   probes,
		metas:    metas,
	}
	c.tracker = NewFlowTracker(metas, resolver.Resolve, probes)
	return c
}

// SetCountryFilter enables target-country isolation on the flow tracker when
// GeoIP data is available. Without GeoIP MMDB files, filtering stays disabled
// so packets are not misclassified as non-target scanners.
func (c *Collector) SetCountryFilter(targetCountries []string, includeAll bool) {
	if c.resolver == nil || !c.resolver.HasData() {
		c.tracker.SetCountryFilter(nil, true)
		return
	}
	c.tracker.SetCountryFilter(targetCountries, includeAll)
}

// UpdateInbounds swaps the observed port set (panel sync or node config pull).
func (c *Collector) UpdateInbounds(metas []InboundMeta) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.metas = metas
	c.tracker.UpdateInbounds(metas)
	if c.sock != nil {
		_ = c.sock.SetPorts(portsOf(metas))
	}
}

// ProbeScore exposes the current detector score for an inbound.
func (c *Collector) ProbeScore(inboundID int, now time.Time) (score, replays, bursts int) {
	return c.probes.Score(inboundID, now)
}

func portsOf(metas []InboundMeta) []uint16 {
	ps := make([]uint16, 0, len(metas))
	for _, m := range metas {
		ps = append(ps, m.Port)
	}
	return ps
}

// Run opens the AF_PACKET socket and processes packets until ctx is done.
func (c *Collector) Run(ctx context.Context) error {
	sock, err := openSocket(portsOf(c.metas))
	if err != nil {
		return fmt.Errorf("passive collector: %w", err)
	}
	c.mu.Lock()
	c.sock = sock
	c.mu.Unlock()
	defer sock.Close()

	buf := make([]byte, 65536)
	readErr := make(chan error, 1)
	go func() {
		for {
			n, err := sock.Read(buf)
			if err != nil {
				readErr <- err
				return
			}
			if p, ok := Parse(buf[:n], time.Now()); ok {
				c.packets.Add(1)
				c.tracker.HandlePacket(p)
			}
		}
	}()

	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	start := time.Now()
	for {
		select {
		case <-ctx.Done():
			c.flush(time.Now(), start)
			return nil
		case err := <-readErr:
			return fmt.Errorf("packet read: %w", err)
		case now := <-ticker.C:
			c.flush(now, start)
			start = now
		}
	}
}

func (c *Collector) flush(now, start time.Time) {
	buckets, events := c.tracker.Flush(now)
	if c.OnFlush == nil {
		return
	}
	secs := now.Sub(start).Seconds()
	pps := 0.0
	if secs > 0 {
		pps = float64(c.packets.Swap(0)) / secs
	}
	c.mu.Lock()
	nports := len(c.metas)
	c.mu.Unlock()
	c.OnFlush(buckets, events, Stats{
		PPS:                    pps,
		PortsObserved:          nports,
		Status:                 "running",
		ScannerPacketsFiltered: c.tracker.ScannerPacketsFiltered(),
	})
}