package automation

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"clivpn/internal/storage"
)

const defaultSupervisionEpisodeBudget = 3

// maybeAutoSupervise runs one structured, advisory AI supervision only when it
// is event-driven (new incident or escalated evidence), not already reported
// for the same diagnosis identity, and within the per-episode budget.
//
// It never blocks or authorizes a mutation: provider failure degrades to the
// deterministic diagnosis inside SuperviseIncident.
func (o *Orchestrator) maybeAutoSupervise(ctx context.Context, inc storage.ServiceIncidentRecord, ep storage.ServiceEndpointRecord) {
	if o == nil || o.advisor == nil || o.store == nil {
		return
	}
	o.mu.Lock()
	autoSupervise := o.cfg != nil && o.cfg.AI.AutoSupervise
	o.mu.Unlock()
	if !autoSupervise {
		return
	}
	diagID := supervisionDiagnosisID(inc, ep)
	if o.supervisionAlreadyReported(inc.IncidentID, diagID) {
		return
	}
	if !o.supervisionEpisodeBudgetAvailable(inc) {
		o.audit(storage.AutomationAuditEvent{
			IncidentID: inc.IncidentID,
			ServiceID:  inc.ServiceID,
			Actor:      "ai-supervisor",
			EventType:  "ai_supervision_budget_exhausted",
			Summary:    fmt.Sprintf("diagnosis %s skipped: per-episode report budget exhausted", diagID),
		})
		return
	}
	if _, err := o.SuperviseIncident(ctx, inc.IncidentID); err != nil {
		o.audit(storage.AutomationAuditEvent{
			IncidentID: inc.IncidentID,
			ServiceID:  inc.ServiceID,
			Actor:      "ai-supervisor",
			EventType:  "ai_supervision_failed",
			Summary:    "structured supervision failed: " + err.Error(),
		})
	}
}

// latestSupervisionReport returns the newest persisted structured supervision
// for an incident, if any.
func (o *Orchestrator) latestSupervisionReport(incidentID string) (SupervisionReport, error) {
	if o.store == nil || strings.TrimSpace(incidentID) == "" {
		return SupervisionReport{}, nil
	}
	reports, err := o.store.ListAIReports(AIReportKindIncidentSupervision, 50)
	if err != nil {
		return SupervisionReport{}, err
	}
	for _, r := range reports {
		if r.IncidentID != incidentID {
			continue
		}
		var rep SupervisionReport
		if err := json.Unmarshal([]byte(r.ReportJSON), &rep); err != nil {
			return SupervisionReport{}, err
		}
		return rep, nil
	}
	return SupervisionReport{}, nil
}

// supervisionAlreadyReported is the diagID deduplication: the same incident
// with the same evidence identity is never sent to the provider twice.
func (o *Orchestrator) supervisionAlreadyReported(incidentID, diagID string) bool {
	if o.store == nil || strings.TrimSpace(diagID) == "" {
		return false
	}
	reports, err := o.store.ListAIReports(AIReportKindIncidentSupervision, 50)
	if err != nil {
		// Unreadable history fails closed: no provider call without a ledger.
		return true
	}
	for _, r := range reports {
		if r.IncidentID != incidentID {
			continue
		}
		var rep SupervisionReport
		if json.Unmarshal([]byte(r.ReportJSON), &rep) == nil && rep.AI.Diagnosis.DiagnosisID == diagID {
			return true
		}
	}
	return false
}

// supervisionEpisodeBudgetAvailable counts persisted supervision reports for
// this episode (since first detection) against the configured cap.
func (o *Orchestrator) supervisionEpisodeBudgetAvailable(inc storage.ServiceIncidentRecord) bool {
	if o.store == nil {
		return false
	}
	cap := defaultSupervisionEpisodeBudget
	if o.cfg != nil && o.cfg.AI.MaxIncidentReportsPerEpisode > 0 {
		cap = o.cfg.AI.MaxIncidentReportsPerEpisode
	}
	reports, err := o.store.ListAIReports(AIReportKindIncidentSupervision, 50)
	if err != nil {
		return false
	}
	used := 0
	for _, r := range reports {
		if r.IncidentID != inc.IncidentID {
			continue
		}
		if !inc.FirstDetectedAt.IsZero() && r.Timestamp.Before(inc.FirstDetectedAt) {
			continue
		}
		used++
	}
	return used < cap
}
