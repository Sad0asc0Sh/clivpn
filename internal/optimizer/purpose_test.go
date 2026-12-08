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

func TestClassifyPurposeOverridesAmbiguityAndUnknown(t *testing.T) {
	overrides := map[string]Purpose{
		"Edge Focus": Gaming,
		"edge lab":   Speed,
	}
	if d := ClassifyPurpose("Edge Focus", overrides); !d.Known || d.Purpose != Gaming || d.Source != "operator_override" {
		t.Fatalf("exact override failed: %+v", d)
	}
	if d := ClassifyPurpose("EDGE LAB", overrides); !d.Known || d.Purpose != Speed || d.Source != "operator_override" {
		t.Fatalf("case-insensitive override failed: %+v", d)
	}
	if d := ClassifyPurpose("US-G1", overrides); !d.Known || d.Purpose != Gaming || d.Source != "title_marker" {
		t.Fatalf("title marker failed: %+v", d)
	}
	if d := ClassifyPurpose("Germany", nil); d.Known || d.Purpose != Unknown {
		t.Fatalf("unrecognized names must be explicitly unknown: %+v", d)
	}
	if d := ClassifyPurpose("", overrides); d.Known || d.Purpose != Unknown {
		t.Fatalf("empty title must be unknown: %+v", d)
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

func TestPreviewPurposeEvidenceSeparationAndSafety(t *testing.T) {
	items := []PurposeEvidence{
		{
			ID: "s-us-high", Title: "US-Direct", ISPCode: "IR", EndpointID: "ep-us",
			EvidenceSource: "active_benchmark", Verified: true, Fresh: true, Attempts: 40,
			SuccessRate: Measured(0.99), DownloadMbps: Measured(120), UploadMbps: Measured(60),
			P50RTT: Measured(210), P95RTT: Measured(240), JitterMillis: Measured(8),
			LossRate: Unsupported("http_probe"),
		},
		{
			ID: "s-de-low", Title: "DE-Direct", ISPCode: "IR", EndpointID: "ep-eu",
			EvidenceSource: "active_benchmark", Verified: true, Fresh: true, Attempts: 40,
			SuccessRate: Measured(0.99), DownloadMbps: Measured(40), UploadMbps: Measured(20),
			P50RTT: Measured(65), P95RTT: Measured(80), JitterMillis: Measured(4),
			LossRate: Unsupported("http_probe"),
		},
		{
			ID: "s-synth", Title: "NL-Demo", ISPCode: "IR", EndpointID: "ep-eu",
			EvidenceSource: "synthetic_demo", Verified: true, Fresh: true, Attempts: 100,
			SuccessRate: Measured(1.0), DownloadMbps: Measured(500), UploadMbps: Measured(500),
		},
		{
			ID: "g-de", Title: "DE-G", ISPCode: "IR", EndpointID: "ep-game-eu",
			EvidenceSource: "active_benchmark", Verified: true, Fresh: true, Attempts: 40,
			SuccessRate: Measured(0.99), P50RTT: Measured(75), P95RTT: Measured(90), JitterMillis: Measured(3),
			LossRate: Unsupported("http_probe"),
		},
		{
			ID: "g-tr", Title: "TR-G1", ISPCode: "IR", EndpointID: "ep-game-tr",
			EvidenceSource: "active_benchmark", Verified: true, Fresh: true, Attempts: 40,
			SuccessRate: Measured(0.99), P50RTT: Measured(45), P95RTT: Measured(55), JitterMillis: Measured(2),
			LossRate: Unsupported("http_probe"),
		},
	}

	// Mixing two unrelated gaming endpoints without TargetEndpointID must refuse comparing them.
	mixed := PreviewPurposeEvidence("IR", items, DefaultPurposeEvidencePolicy())
	if len(mixed.Speed) != 3 || mixed.Speed[0].ID != "s-us-high" || mixed.Speed[2].Eligible {
		t.Fatalf("speed must prefer US distant goodput without RTT penalty and reject synthetic: %+v", mixed.Speed)
	}
	for _, ge := range mixed.Gaming {
		if ge.Eligible || ge.Reason != "incomparable_endpoint" {
			t.Fatalf("mixed gaming endpoints must not be compared as equivalent: %+v", ge)
		}
	}

	// Selecting TargetEndpointID evaluates only that comparable destination with honest unsupported loss note.
	pol := DefaultPurposeEvidencePolicy()
	pol.TargetEndpointID = "ep-game-eu"
	targeted := PreviewPurposeEvidence("IR", items, pol)
	if !targeted.Gaming[0].Eligible || targeted.Gaming[0].ID != "g-de" ||
		targeted.Gaming[0].DisplayTitle != "G-IR | DE-G" ||
		targeted.Gaming[0].Reason != "measured_gaming_quality_loss_unsupported" {
		t.Fatalf("unexpected targeted gaming preview: %+v", targeted.Gaming)
	}
}
