package tui

import (
	"strings"
	"testing"
	"time"
)

func TestAlertsTable(t *testing.T) {
	alerts := DemoAlerts()
	alerts[0].Kind = "DPI_THROTTLING"
	out := AlertsTable(alerts, time.Now())
	t.Logf("sample `clivpn alerts` output:\n%s", out)
	for _, want := range []string{"DPI_THROTTLING", "NETWORK_OUTAGE", "PROBING_WARNING", "RECOVERED", "Irancell (ایرانسل) — Tehran", "1 alternatives", Red, Yellow, Green} {
		if !strings.Contains(out, want) {
			t.Fatalf("alerts table missing %q\n%s", want, out)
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
