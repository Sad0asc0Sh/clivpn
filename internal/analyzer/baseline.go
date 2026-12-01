package analyzer

import (
	"time"

	"xui-insight/internal/storage"
)

// StorageBaseline builds a time-aware BaselineFunc backed by route_metrics_5m:
// matching (DayOfWeek, HourOfDay) slots over the past HistoryDays; cold start
// (< 3 matching windows) falls back to the rolling 24h average, then to safe
// defaults (zero Baseline).
func StorageBaseline(store *storage.Store, historyDays int) BaselineFunc {
	if historyDays < 14 {
		historyDays = 14
	}
	return func(k RouteKey, at time.Time) Baseline {
		hist, err := store.RouteHistory(k.NodeID, k.InboundID, k.ASN, k.Province, at.AddDate(0, 0, -historyDays))
		if err != nil || len(hist) == 0 {
			return Baseline{}
		}
		var matching, last24 []storage.RouteWindow
		for _, w := range hist {
			if !w.WindowStart.Before(at) {
				continue
			}
			if w.WindowStart.Weekday() == at.Weekday() && w.WindowStart.Hour() == at.Hour() {
				matching = append(matching, w)
			}
			if at.Sub(w.WindowStart) <= 24*time.Hour {
				last24 = append(last24, w)
			}
		}
		if len(matching) >= 3 {
			return aggregate(matching)
		}
		if len(last24) > 0 {
			return aggregate(last24)
		}
		return Baseline{}
	}
}

func aggregate(ws []storage.RouteWindow) Baseline {
	var attempts, ok, early int
	var p50sum float64
	for _, w := range ws {
		attempts += w.Attempts
		ok += w.OK
		early += w.EarlyDrops
		p50sum += w.P50
	}
	if attempts == 0 {
		return Baseline{}
	}
	return Baseline{
		Success: float64(ok) / float64(attempts) * 100,
		Early:   float64(early) / float64(attempts) * 100,
		P50:     p50sum / float64(len(ws)),
		Slots:   len(ws),
	}
}