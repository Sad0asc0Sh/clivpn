package orchestration

import (
	"strings"

	"clivpn/internal/storage"
)

// Persistent operator pause controls. These three keys are the only pause flags of the
// automation plane; every component reads them through ReadPauseFlags so that one rule decides
// what "paused" means instead of each package re-reading raw settings on its own.
const (
	SettingAutomationPaused = "automation_paused"
	SettingDNSPaused        = "dns_paused"
	SettingN8NPaused        = "n8n_paused"
)

// PauseFlags is the authoritative reading of the persistent pause controls at one instant.
type PauseFlags struct {
	Automation bool `json:"automation"`
	DNS        bool `json:"dns"`
	N8N        bool `json:"n8n"`
}

// ReadPauseFlags reads the persistent pause controls. An unreadable control is reported as
// not paused here; components that must fail closed on unreadable state check the store error
// themselves.
func ReadPauseFlags(store *storage.Store) PauseFlags {
	if store == nil {
		return PauseFlags{}
	}
	return PauseFlags{
		Automation: settingTrue(store, SettingAutomationPaused),
		DNS:        settingTrue(store, SettingDNSPaused),
		N8N:        settingTrue(store, SettingN8NPaused),
	}
}

func settingTrue(store *storage.Store, key string) bool {
	v, _ := store.Setting(key)
	return strings.EqualFold(strings.TrimSpace(v), "true")
}

// PausesWorkflow reports whether dispatch of the named workflow is paused: n8n_paused pauses
// every workflow, while automation_paused or dns_paused pauses only the DNS-recovery
// orchestration and preserves incident notification, verification, and failure reports.
func (p PauseFlags) PausesWorkflow(workflowName string) bool {
	if p.N8N {
		return true
	}
	return strings.TrimSpace(workflowName) == WorkflowAuthorizedDNSRecovery && p.PausesDNSRecovery()
}

// PausesDNSRecovery reports whether any DNS recovery mutation is paused.
func (p PauseFlags) PausesDNSRecovery() bool {
	return p.Automation || p.DNS
}

// Any reports whether any pause control is engaged.
func (p PauseFlags) Any() bool {
	return p.Automation || p.DNS || p.N8N
}
