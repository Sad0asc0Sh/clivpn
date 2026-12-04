package tui

import (
	"fmt"
	"time"

	"clivpn/internal/geoip"
	"clivpn/internal/storage"
)

// AlertsTable renders recent alerts (alerts_log) as an ANSI table.
func AlertsTable(records []storage.AlertRecord, now time.Time) string {
	if len(records) == 0 {
		return "No alerts recorded yet.\n"
	}
	t := table{headers: []string{"Time", "Kind", "Route / ISP", "Summary"}}
	for _, a := range records {
		color := Yellow
		switch a.Kind {
		case "ROUTE_DISRUPTED", "NETWORK_OUTAGE", "TUNNEL_LINK_DOWN":
			color = Red
		case "DPI_THROTTLING", "UPLOAD_THROTTLED":
			color = Yellow
		case "RECOVERED":
			color = Green
		}
		route := fmt.Sprintf("%s/%d", a.NodeID, a.InboundID)
		if a.ASN != 0 {
			isp := geoip.NormalizeISP(a.ASN, "", "")
			if isp == "unknown" {
				isp = fmt.Sprintf("AS%d", a.ASN)
			}
			route = geoip.FormatISPLabel(isp, a.Province)
		}
		summary := firstLine(a.Message)
		if len(a.Alternatives) > 0 {
			summary += fmt.Sprintf(" | %d alternatives", len(a.Alternatives))
		}
		t.rows = append(t.rows, []string{
			fmt.Sprintf("%dm ago", int(now.Sub(a.Time).Minutes())),
			a.Kind, route, summary,
		})
		t.colors = append(t.colors, []string{"", color, "", ""})
	}
	return Bold + "Alerts History (alerts_log)" + Reset + "\n" + t.String()
}

func firstLine(s string) string {
	for i, c := range s {
		if c == '\n' {
			return s[:i]
		}
	}
	return s
}

// RankingsTable renders live ISP Direct-quality rankings.
func RankingsTable(rs []storage.Ranking, now time.Time) string {
	if len(rs) == 0 {
		return "No live rankings yet (analyzer publishes every 5 minutes).\n"
	}
	t := table{headers: []string{"ASN", "Province", "Node/Inbound", "Score", "Success%", "p50 RTT", "EarlyDrop%", "Expires"}}
	for _, r := range rs {
		prov := r.Province
		if prov == "" {
			prov = "(all)"
		}
		t.rows = append(t.rows, []string{
			fmt.Sprintf("AS%d", r.ASN), prov,
			fmt.Sprintf("%s/%d", r.NodeID, r.InboundID),
			fmt.Sprintf("%.1f", r.Score),
			fmt.Sprintf("%.0f%%", r.Success),
			formatRTT(r.P50),
			fmt.Sprintf("%.0f%%", r.EarlyDrop),
			fmt.Sprintf("%dh", int(r.ExpiresAt.Sub(now).Hours())),
		})
		t.colors = append(t.colors, []string{"", "", "", successColor(r.Score), "", "", "", ""})
	}
	return Bold + "Live ISP Direct Rankings (6h TTL)" + Reset + "\n" + t.String()
}

// DemoAlerts is the fixture for `clivpn alerts --demo`.
func DemoAlerts() []storage.AlertRecord {
	now := time.Now()
	return []storage.AlertRecord{
		{ID: 4, Time: now.Add(-5 * time.Minute), Kind: "ROUTE_DISRUPTED", NodeID: "master", InboundID: 1, ASN: 44244, Province: "Tehran",
			Message:      "اختلال مسیر (ROUTE_DISRUPTED)\nنود: master | اینباند: 1",
			Alternatives: []string{"node master inbound 2 (score 76.0, success 88%, RTT 60ms)"}},
		{ID: 3, Time: now.Add(-25 * time.Minute), Kind: "NETWORK_OUTAGE", ASN: 197207, Province: "Tehran",
			Message: "اختلال سراسری شبکه (NETWORK_OUTAGE)\nهمه مسیرهای فعال روی 2 نود دچار اختلال شدند."},
		{ID: 2, Time: now.Add(-2 * time.Hour), Kind: "PROBING_WARNING", NodeID: "master", InboundID: 1,
			Message: "هشدار probing فعال (PROBING_WARNING)\nامتیاز: 60 از 100"},
		{ID: 1, Time: now.Add(-3 * time.Hour), Kind: "RECOVERED", NodeID: "node-2", InboundID: 3, ASN: 197207, Province: "Tehran",
			Message: "بازیابی مسیر (RECOVERED)\nمسیر به حالت عادی برگشت."},
	}
}

// DemoRankings is the fixture for the live rankings view.
func DemoRankings() []storage.Ranking {
	now := time.Now()
	return []storage.Ranking{
		{ASN: 197207, Province: "Tehran", NodeID: "master", InboundID: 1, Score: 84.5, Success: 92, P50: 35, EarlyDrop: 2, UpdatedAt: now, ExpiresAt: now.Add(6 * time.Hour)},
		{ASN: 44244, Province: "Tehran", NodeID: "master", InboundID: 2, Score: 76.0, Success: 88, P50: 60, EarlyDrop: 3, UpdatedAt: now, ExpiresAt: now.Add(6 * time.Hour)},
		{ASN: 197207, Province: "Tehran", NodeID: "master", InboundID: 2, Score: 51.0, Success: 71, P50: 80, EarlyDrop: 6, UpdatedAt: now, ExpiresAt: now.Add(6 * time.Hour)},
	}
}
