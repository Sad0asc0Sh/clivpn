package learning

import (
	"sort"

	"clivpn/internal/storage"
)

// Capacity metric names. Host metrics describe the management-plane server, never a
// user's maximum connection speed.
const (
	MetricHostCPUUtilization     = "host_cpu_utilization_pct"
	MetricHostMemoryPressure     = "host_memory_pressure_pct"
	MetricHostNetworkUtilization = "host_network_utilization_pct"
	// MetricHostConsumedCapacity is the used share of measured host capacity. The
	// underlying field is available headroom, so it is inverted here and labeled as
	// consumed capacity to avoid forecasting the wrong direction.
	MetricHostConsumedCapacity = "host_consumed_capacity_pct"
	MetricObservedDemandMbps   = "observed_network_throughput_mbps"
)

// CapacitySeries is one node-and-metric history. Different nodes and different metrics
// are never merged into one interchangeable series.
type CapacitySeries struct {
	NodeID string          `json:"node_id"`
	Metric string          `json:"metric"`
	Points []CapacityPoint `json:"points"`
}

// CapacitySeriesFromSamples separates node capacity samples by node and by metric.
// Missing metrics produce no points (never a zero).
func CapacitySeriesFromSamples(samples []storage.NodeCapacitySample) []CapacitySeries {
	type key struct{ node, metric string }
	series := map[key]*CapacitySeries{}
	add := func(node, metric string, at CapacityPoint) {
		k := key{node, metric}
		s := series[k]
		if s == nil {
			s = &CapacitySeries{NodeID: node, Metric: metric}
			series[k] = s
		}
		s.Points = append(s.Points, at)
	}
	for _, sm := range samples {
		if sm.NodeID == "" || sm.ObservedAt.IsZero() {
			continue
		}
		if sm.CPUUtilPct != nil {
			add(sm.NodeID, MetricHostCPUUtilization, CapacityPoint{At: sm.ObservedAt, Observed: *sm.CPUUtilPct, Capacity: 100})
		}
		if sm.MemoryPressurePct != nil {
			add(sm.NodeID, MetricHostMemoryPressure, CapacityPoint{At: sm.ObservedAt, Observed: *sm.MemoryPressurePct, Capacity: 100})
		}
		if sm.NetUtilPct != nil {
			add(sm.NodeID, MetricHostNetworkUtilization, CapacityPoint{At: sm.ObservedAt, Observed: *sm.NetUtilPct, Capacity: 100})
		}
		if sm.AvailableCapacityPct != nil {
			add(sm.NodeID, MetricHostConsumedCapacity, CapacityPoint{At: sm.ObservedAt, Observed: 100 - *sm.AvailableCapacityPct, Capacity: 100})
		}
		if sm.NetThroughputMbps != nil {
			// Observed demand has no verified maximum here; Capacity stays 0 so a forecast
			// can never invent a limit from throughput alone.
			add(sm.NodeID, MetricObservedDemandMbps, CapacityPoint{At: sm.ObservedAt, Observed: *sm.NetThroughputMbps})
		}
	}
	out := make([]CapacitySeries, 0, len(series))
	for _, s := range series {
		sort.SliceStable(s.Points, func(i, j int) bool { return s.Points[i].At.Before(s.Points[j].At) })
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].NodeID != out[j].NodeID {
			return out[i].NodeID < out[j].NodeID
		}
		return out[i].Metric < out[j].Metric
	})
	return out
}
