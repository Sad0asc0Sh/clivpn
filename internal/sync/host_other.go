//go:build !linux

package sync

import "time"

func (s *HostSampler) sampleOS(now time.Time) HostMetricsSnapshot {
	return unsupportedSnapshot(now)
}
