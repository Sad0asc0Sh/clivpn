package analyzer

import (
	"strings"
	"testing"
)

func TestClassifyRouteGuardsSmallSamplesAgainstFalseThrottling(t *testing.T) {
	tinySample := QualityInput{
		SuccessPct:   40, // 2/5 would look like disruption, but Attempts=2 (<5)
		EarlyDropPct: 50,
		RetransPct:   35.8, // 35.8% apparent rate over only 8 packets (<20)
		UpRetransPct: 37.5,
		Attempts:     2,
		DataPkts:     8,
		UpDataPkts:   8,
		P50RTT:       50,
		P95RTT:       70,
	}
	level, _ := ClassifyRoute(tinySample)
	if level != StatusExcellent {
		t.Fatalf("tiny sample (Attempts=2, DataPkts=8) must not falsely trigger %v", level)
	}

	confirmed := tinySample
	confirmed.Attempts = 30
	confirmed.DataPkts = 120
	confirmed.UpDataPkts = 120
	confirmedLevel, _ := ClassifyRoute(confirmed)
	if confirmedLevel == StatusExcellent {
		t.Fatalf("confirmed high retrans & drop with adequate sample must trigger degraded/disrupted status, got %v", confirmedLevel)
	}
}

func TestDiagnoseRetransmissionContextualExplanations(t *testing.T) {
	// 1. Tiny sample (35.8% artifact on <20 packets) must report insufficient sample.
	insuf := DiagnoseRetransmission(14, 5, 1, 220, "download", "fa")
	if insuf.SampleAdequacy != "insufficient" || insuf.Reliable {
		t.Fatalf("expected insufficient/unreliable for 14 pkts, got %+v", insuf)
	}
	if !strings.Contains(insuf.Summary, "نمونه ناکافی") {
		t.Fatalf("expected Persian insufficient sample summary, got %q", insuf.Summary)
	}

	// 2. Extreme >=25% with high goodput must flag LikelyVirtualDup in fa & en.
	extFA := DiagnoseRetransmission(240, 86, 4, 1400, "download", "fa")
	if !extFA.LikelyVirtualDup || !strings.Contains(extFA.Detail, "docker/veth/bridge") {
		t.Fatalf("expected virtual bridge duplication hint, got %+v", extFA)
	}
	extEN := DiagnoseRetransmission(240, 86, 4, 1400, "upload", "en")
	if !extEN.LikelyVirtualDup || !strings.Contains(extEN.Detail, "virtual bridge") {
		t.Fatalf("expected EN virtual bridge duplication hint, got %+v", extEN)
	}

	// 3. Moderate packet loss with strong goodput (>=500 KB/s) -> reordering/bufferbloat note.
	reorder := DiagnoseRetransmission(200, 14, 5, 800, "download", "en")
	if reorder.LikelyVirtualDup || !strings.Contains(reorder.Summary, "healthy") {
		t.Fatalf("expected healthy goodput reordering explanation, got %+v", reorder)
	}

	// 4. Genuine elevated loss on modest goodput -> confirmed congestion/shaping.
	realLoss := DiagnoseRetransmission(200, 24, 5, 45, "upload", "fa")
	if realLoss.LikelyVirtualDup || !realLoss.Reliable || !strings.Contains(realLoss.Summary, "قابل توجه") {
		t.Fatalf("expected confirmed elevated loss diagnosis, got %+v", realLoss)
	}

	// 5. Healthy low retransmission rate.
	okDiag := DiagnoseRetransmission(250, 2, 6, 420, "download", "en")
	if !strings.Contains(okDiag.Summary, "Normal") {
		t.Fatalf("expected Normal summary, got %+v", okDiag)
	}
}
