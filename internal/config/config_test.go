package config

import (
	"bytes"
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