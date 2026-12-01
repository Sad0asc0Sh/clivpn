package tui

import (
	"strings"
	"testing"
	"time"
)

func TestAlertsTable(t *testing.T) {
	out := AlertsTable(DemoAlerts(), time.Now())
	t.Logf("sample `xui-insight alerts` output:\n%s", out)
	for _, want := range []string{"ROUTE_DISRUPTED", "NETWORK_OUTAGE", "PROBING_WARNING", "RECOVERED", "AS44244 (Tehran)", "1 alternatives", Red, Green} {
		if !strings.Contains(out, want) {
			t.Fatalf("alerts table missing %q", want)
		}
	}
}

func TestRankingsTable(t *testing.T) {
	out := RankingsTable(DemoRankings(), time.Now())
	for _, want := range []string{"AS197207", "master/1", "84.5", "6h"} {
		if !strings.Contains(out, want) {
			t.Fatalf("rankings table missing %q", want)
		}
	}
}