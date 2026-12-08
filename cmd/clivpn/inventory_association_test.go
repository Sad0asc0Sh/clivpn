package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"clivpn/internal/storage"
)

func TestInventoryAssociationCLI(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	dbPath := filepath.Join(dir, "assoc.db")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf("mode: panel\nstorage:\n  db_path: %q\n", dbPath)), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runInventoryCLI(&out, []string{
		"associate", "--config", cfgPath, "--record", "inv-1", "--twin", "panel-1:node-1:1",
		"--service", "svc-1", "--reviewed-by", "admin", "--reason", "manual review", "--json",
	}); err != nil {
		t.Fatalf("associate: %v", err)
	}
	var assoc storage.InventoryAssociation
	if err := json.Unmarshal(out.Bytes(), &assoc); err != nil || assoc.AssociationID == "" {
		t.Fatalf("unexpected associate output: %s err=%v", out.String(), err)
	}

	out.Reset()
	if err := runInventoryCLI(&out, []string{"associations", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("associations: %v", err)
	}
	if !strings.Contains(out.String(), assoc.AssociationID) {
		t.Fatalf("association missing from list: %s", out.String())
	}

	out.Reset()
	if err := runInventoryCLI(&out, []string{"unassociate", "--config", cfgPath, "--id", assoc.AssociationID, "--json"}); err != nil {
		t.Fatalf("unassociate: %v", err)
	}
	out.Reset()
	if err := runInventoryCLI(&out, []string{"associations", "--config", cfgPath}); err != nil {
		t.Fatalf("associations text: %v", err)
	}
	if !strings.Contains(out.String(), "No operator-reviewed inventory associations") {
		t.Fatalf("expected empty message, got %s", out.String())
	}
}
