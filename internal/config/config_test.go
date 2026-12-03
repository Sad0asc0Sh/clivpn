package config

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWizardPanel(t *testing.T) {
	in := strings.NewReader("panel\nhttp://127.0.0.1:2053\ntoken\nTOK123\n:9443\ny\n")
	var out bytes.Buffer
	cfg, err := Wizard(in, &out)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != "panel" || cfg.Panel.APIToken != "TOK123" || cfg.Panel.Listen != ":9443" || !cfg.Panel.LocalCollect {
		t.Fatalf("wizard panel config wrong: %+v", cfg)
	}
}

func TestWizardNode(t *testing.T) {
	in := strings.NewReader("node\nhttps://panel:8443\nnode-2\nTOK\nPIN\n")
	var out bytes.Buffer
	cfg, err := Wizard(in, &out)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != "node" || cfg.Node.NodeID != "node-2" || cfg.Node.Token != "TOK" || cfg.Node.PinSHA256 != "PIN" {
		t.Fatalf("wizard node config wrong: %+v", cfg)
	}
}

func TestSaveLoadRoundtrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	cfg := Default()
	cfg.Mode = "node"
	cfg.Node.PanelURL = "https://panel:8443"
	cfg.Node.Token = "secret"
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode != "node" || got.Node.Token != "secret" || got.Node.PushSecs != 60 || got.Storage.RetentionDays != 30 {
		t.Fatalf("roundtrip wrong: %+v", got)
	}
}

func TestLoadInvalidMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.yaml")
	if err := Save(path, &Config{Mode: "bogus"}); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("invalid mode must fail")
	}
}

func TestNormalizeListenAddr(t *testing.T) {
	cases := map[string]string{
		"7777":         ":7777",
		"8443":         ":8443",
		":9443":        ":9443",
		"0.0.0.0:8443": "0.0.0.0:8443",
		"[::]:8443":    "[::]:8443",
		"":             "",
		"  2087  ":     ":2087",
		"localhost":    "localhost",
	}
	for in, want := range cases {
		if got := normalizeListenAddr(in); got != want {
			t.Errorf("normalizeListenAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWizardBarePortNormalized(t *testing.T) {
	in := strings.NewReader("panel\nhttp://127.0.0.1:2053\ntoken\nTOK\n7777\ny\n")
	var out bytes.Buffer
	cfg, err := Wizard(in, &out)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Panel.Listen != ":7777" {
		t.Fatalf("bare port not normalized: %q", cfg.Panel.Listen)
	}
}

func TestLoadNormalizesBarePorts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	yaml := "mode: panel\npanel:\n  listen: \"7777\"\nsub_proxy:\n  listen_addr: \"8080\"\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Panel.Listen != ":7777" || cfg.SubProxy.ListenAddr != ":8080" {
		t.Fatalf("Load did not normalize bare ports: listen=%q sub=%q", cfg.Panel.Listen, cfg.SubProxy.ListenAddr)
	}
}

func TestTelegramBotDefaultsAndAdminWhitelist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	yaml := "mode: panel\nalerts:\n  telegram:\n    bot_token: token\n    chat_id: \"123\"\ntelegram_bot:\n  admin_chat_ids: [456, 123, 456]\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.TelegramBotEnabled() || cfg.TelegramBot.Language != "fa" {
		t.Fatalf("Telegram defaults wrong: %+v", cfg.TelegramBot)
	}
	ids := cfg.TelegramAdminIDs()
	if len(ids) != 2 || ids[0] != 456 || ids[1] != 123 {
		t.Fatalf("effective whitelist = %v, want [456 123]", ids)
	}
}

func TestTelegramBotExplicitlyDisabled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	yaml := "mode: panel\nalerts:\n  telegram:\n    bot_token: token\n    chat_id: \"123\"\ntelegram_bot:\n  enabled: false\n  language: en\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TelegramBotEnabled() || cfg.TelegramBot.Language != "en" {
		t.Fatalf("explicit bot settings not preserved: %+v", cfg.TelegramBot)
	}
}

func TestCollectorCountryFilterConfig(t *testing.T) {
	// Omitted collector section defaults to target_countries: ["IR"].
	pathDefault := filepath.Join(t.TempDir(), "default.yaml")
	if err := os.WriteFile(pathDefault, []byte("mode: panel\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(pathDefault)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Collector.TargetCountries) != 1 || cfg.Collector.TargetCountries[0] != "IR" || cfg.Collector.IncludeAllCountries {
		t.Fatalf("default collector config wrong: %+v", cfg.Collector)
	}

	// Explicit empty slice disables country filtering.
	pathEmpty := filepath.Join(t.TempDir(), "empty.yaml")
	if err := os.WriteFile(pathEmpty, []byte("mode: panel\ncollector:\n  target_countries: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgEmpty, err := Load(pathEmpty)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfgEmpty.Collector.TargetCountries) != 0 {
		t.Fatalf("explicit empty target_countries must stay empty: %+v", cfgEmpty.Collector.TargetCountries)
	}

	// include_all_countries + lowercased codes load cleanly.
	pathAll := filepath.Join(t.TempDir(), "all.yaml")
	if err := os.WriteFile(pathAll, []byte("mode: node\ncollector:\n  target_countries: [ir, de]\n  include_all_countries: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgAll, err := Load(pathAll)
	if err != nil {
		t.Fatal(err)
	}
	if !cfgAll.Collector.IncludeAllCountries || len(cfgAll.Collector.TargetCountries) != 2 || cfgAll.Collector.TargetCountries[0] != "IR" || cfgAll.Collector.TargetCountries[1] != "DE" {
		t.Fatalf("collector normalization wrong: %+v", cfgAll.Collector)
	}
}

func TestNodeLabelsConfigAndHelpers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "labels.yaml")
	yaml := "mode: panel\nnode_labels:\n  master: \"🇩🇪 آلمان\"\n  \"1\": \"🇺🇸 آمریکا\"\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := NodeLabel(cfg.NodeLabels, "master"); got != "🇩🇪 آلمان" {
		t.Fatalf("NodeLabel(master) = %q", got)
	}
	if got := NodeInboundLabel(cfg.NodeLabels, "1", 27); got != "🇺🇸 آمریکا #27" {
		t.Fatalf("NodeInboundLabel(1, 27) = %q", got)
	}
	if got := NodeInboundLabel(cfg.NodeLabels, "node-x", 9); got != "node-x/9" {
		t.Fatalf("NodeInboundLabel fallback = %q", got)
	}
}
