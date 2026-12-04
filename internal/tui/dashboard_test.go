package tui

import (
	"bytes"
	"strings"
	"testing"
)

func TestDisplayWidthANSIAndUnicode(t *testing.T) {
	if w := displayWidth(Green + "OK" + Reset); w != 2 {
		t.Errorf("ANSI width = %d, want 2", w)
	}
	if w := displayWidth("سلام"); w != 4 {
		t.Errorf("Persian rune width = %d, want 4", w)
	}
	if w := displayWidth("a" + Bold + "b" + Reset + "c"); w != 3 {
		t.Errorf("mixed width = %d, want 3", w)
	}
}

func TestRenderHeaderAlignment(t *testing.T) {
	out := RenderHeader(DemoStatus())
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 box lines, got %d:\n%s", len(lines), out)
	}
	want := displayWidth(lines[0])
	for i, l := range lines {
		if displayWidth(l) != want {
			t.Errorf("line %d width %d != border width %d (misaligned):\n%s", i, displayWidth(l), want, out)
		}
	}
	for _, want := range []string{"clivpn v1.1.0", "[Update Available: v1.2.0]", "● ACTIVE", "PANEL", "ENABLED", "1/2 online", "╭", "╰", "│"} {
		if !strings.Contains(out, want) {
			t.Errorf("header missing %q", want)
		}
	}
}

func TestRenderHeaderStopped(t *testing.T) {
	info := DemoStatus()
	info.ServiceActive = false
	info.APIOK = false
	info.UpdateAvailable = ""
	out := RenderHeader(info)
	if !strings.Contains(out, "○ STOPPED") || !strings.Contains(out, "ERR") {
		t.Errorf("stopped header wrong:\n%s", out)
	}
	if strings.Contains(out, "Update Available") {
		t.Error("badge should be hidden when up to date")
	}
}

func TestMenuScreenCategories(t *testing.T) {
	out := MenuScreen(DemoStatus())
	for _, want := range []string{
		"[ Telemetry & Direct Speed ]", "[ 3x-ui, Nodes & Smart Sub ]",
		"[ AI, Anti-DPI & Alerts ]", "[ System & Maintenance ]",
		"1. Live Health Matrix", "10. AI Route", "13. System Doctor",
		"15. Check & Install Updates", "16. Uninstall", "0. Exit",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("menu missing %q", want)
		}
	}
}

func TestRunMenuPauseAndDispatch(t *testing.T) {
	var out bytes.Buffer
	h := MenuHandlers{
		Status: DemoStatus,
		Matrix: func() string { return "MATRIX-REPORT" },
	}
	// Choose 1 (matrix), Enter for pause, 0 to exit.
	in := strings.NewReader("1\n\n0\n")
	RunMenu(in, &out, h)
	s := out.String()
	if !strings.Contains(s, "MATRIX-REPORT") {
		t.Errorf("report not shown: %s", s)
	}
	if !strings.Contains(s, "Press Enter to return to menu") {
		t.Errorf("pause prompt missing: %s", s)
	}
	if !strings.Contains(s, "clivpn v1.1.0") {
		t.Errorf("status header missing: %s", s)
	}
}

func TestTablePersianAlignment(t *testing.T) {
	tbl := table{
		headers: []string{"ISP", "Status"},
		rows: [][]string{
			{"ایرانسل", Green + "OK" + Reset},
			{"MCI", "BAD"},
		},
		colors: [][]string{{"", ""}, {"", ""}},
	}
	out := tbl.String()
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	want := displayWidth(lines[0])
	for i, l := range lines {
		if displayWidth(l) != want {
			t.Errorf("table line %d width %d != %d (Persian/ANSI misalign):\n%s", i, displayWidth(l), want, out)
		}
	}
}
