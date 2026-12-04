package optimizer

import (
	"math"
	"testing"
)

func TestPurposeFromTitle(t *testing.T) {
	for _, tc := range []struct {
		title string
		want  Purpose
	}{
		{"US-G", Gaming}, {"DE G1", Gaming}, {"G-IR | DE", Gaming},
		{"Germany", Speed}, {"GB", Speed}, {"Gaming", Speed}, {"DE-g", Speed}, {"DE", Speed},
	} {
		if got := PurposeFromTitle(tc.title); got != tc.want {
			t.Errorf("%q got %s want %s", tc.title, got, tc.want)
		}
	}
}

func TestPreviewPurposeGroups(t *testing.T) {
	makeObs := func(id, title, code string, dl, ul, p50, p95, loss float64) PurposeObservation {
		return PurposeObservation{ID: id, Title: title, ISPCode: code, Verified: true, Attempts: 100, SuccessRate: .99,
			DownloadMbps: dl, UploadMbps: ul, P50RTT: p50, P95RTT: p95, JitterMillis: 5, LossRate: loss}
	}
	data := []PurposeObservation{
		makeObs("g-us", "US-G", "IR", 40, 20, 190, 205, 0),
		makeObs("s-low", "DE", "IR", 20, 10, 80, 90, 0),
		makeObs("s-high", "US", "IR", 80, 40, 195, 210, 0),
		makeObs("g-loss", "DE-G1", "IR", 50, 30, 40, 50, .05),
		makeObs("g-de", "DE-G", "IR", 30, 15, 90, 110, 0),
		makeObs("g-other", "TR-G", "MO", 30, 15, 50, 60, 0),
		makeObs("s-missing", "FR", "IR", 80, math.NaN(), 50, 70, 0),
	}
	got := PreviewPurposeGroups("IR", data, DefaultPurposePolicy())
	if len(got.Speed) != 3 || len(got.Gaming) != 4 {
		t.Fatalf("lost or mixed entries: %+v", got)
	}
	if got.Speed[0].ID != "s-high" || got.Speed[2].Eligible {
		t.Fatalf("incorrect throughput rank: %+v", got.Speed)
	}
	if got.Gaming[0].ID != "g-de" || got.Gaming[0].DisplayTitle != "G-IR | DE-G" ||
		got.Gaming[1].ID != "g-us" || got.Gaming[1].DisplayTitle != "US-G" {
		t.Fatalf("incorrect gaming rank or labels: %+v", got.Gaming)
	}
	if got.Gaming[2].Eligible || got.Gaming[3].Eligible {
		t.Fatalf("loss or foreign ISP accepted: %+v", got.Gaming)
	}
	unknown := PreviewPurposeGroups("", data, DefaultPurposePolicy())
	for _, e := range append(unknown.Speed, unknown.Gaming...) {
		if e.Eligible || e.DisplayTitle != e.Title {
			t.Fatal(e)
		}
	}
}

func TestAllGamingCodesAndUnknownEvidence(t *testing.T) {
	for _, code := range []string{"IR", "MO", "MCL", "SH"} {
		o := PurposeObservation{ID: "a", Title: "US-G", ISPCode: code, Verified: true, Attempts: 100,
			SuccessRate: .99, P50RTT: 195, P95RTT: 210, JitterMillis: 5, LossRate: 0}
		got := PreviewPurposeGroups(code, []PurposeObservation{o}, DefaultPurposePolicy())
		if got.Gaming[0].DisplayTitle != "G-"+code+" | US-G" {
			t.Fatal(got)
		}
		o.Verified = false
		got = PreviewPurposeGroups(code, []PurposeObservation{o}, DefaultPurposePolicy())
		if got.Gaming[0].Eligible || got.Gaming[0].DisplayTitle != o.Title {
			t.Fatal(got)
		}
	}
}
