// Package remediate is a safe, human-in-the-loop anti-DPI remediation engine.
// It generates dry-run plans for probed/degraded Direct inbounds, persists a
// full before-snapshot in SQLite before any change, applies changes only via
// the official 3x-ui MCP API, and supports one-command rollback.
package remediate

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/mcp"
	"clivpn/internal/storage"
)

// Actions.
const (
	ActionRotatePort     = "ROTATE_PORT"
	ActionRotateReality  = "ROTATE_REALITY_TARGET"
	ActionDisableInbound = "DISABLE_DEGRADED_INBOUND"
)

// MCP is the subset of the MCP client the engine needs (mockable in tests).
type MCP interface {
	CallTool(ctx context.Context, name string, args map[string]any) (*mcp.ToolResult, error)
}

// Plan is one recommended anti-DPI action (dry-run preview).
type Plan struct {
	Index     int            `json:"index"`
	NodeID    string         `json:"node_id"`
	InboundID int            `json:"inbound_id"`
	Action    string         `json:"action"`
	Reason    string         `json:"reason"`
	After     map[string]any `json:"after"` // changed fields preview
}

// Engine generates and executes remediation plans.
type Engine struct {
	store *storage.Store
	mcp   MCP
	cfg   config.RemediationConfig
}

// New builds an engine. mcp may be nil for dry-run-only usage.
func New(store *storage.Store, client MCP, cfg config.RemediationConfig) *Engine {
	return &Engine{store: store, mcp: client, cfg: cfg}
}

// Plan analyzes probed (score >= 40) or persistently disrupted Direct inbounds
// and returns an ordered, deterministic list of recommended actions. It never
// mutates anything.
func (e *Engine) Plan(ctx context.Context) ([]Plan, error) {
	inbs, err := e.store.Inbounds()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	probes := map[string]int{}
	if sums, err := e.store.ProbeSummaries(now.Add(-6 * time.Hour)); err == nil {
		for _, s := range sums {
			probes[fmt.Sprintf("%s|%d", s.NodeID, s.InboundID)] = s.Score
		}
	}
	// Count recent ROUTE_DISRUPTED alerts per inbound (persistence signal).
	disrupted := map[string]int{}
	disruptedASN := map[string]uint{}
	if alerts, err := e.store.Alerts(500); err == nil {
		for _, a := range alerts {
			if a.Kind == "ROUTE_DISRUPTED" && now.Sub(a.Time) <= 2*time.Hour {
				k := fmt.Sprintf("%s|%d", a.NodeID, a.InboundID)
				disrupted[k]++
				disruptedASN[k] = a.ASN
			}
		}
	}
	rankings, _ := e.store.AllRankings(now)
	orderedInbs := make([]storage.Inbound, len(inbs))
	copy(orderedInbs, inbs)
	sort.Slice(orderedInbs, func(a, b int) bool {
		if orderedInbs[a].NodeID != orderedInbs[b].NodeID {
			return orderedInbs[a].NodeID < orderedInbs[b].NodeID
		}
		return orderedInbs[a].ID < orderedInbs[b].ID
	})

	reservedByNode := map[string]map[uint16]bool{}
	for _, i := range orderedInbs {
		if reservedByNode[i.NodeID] == nil {
			reservedByNode[i.NodeID] = map[uint16]bool{}
		}
		reservedByNode[i.NodeID][i.Port] = true
	}

	var plans []Plan
	for _, i := range orderedInbs {
		if !i.Direct {
			continue
		}
		key := fmt.Sprintf("%s|%d", i.NodeID, i.ID)
		score := probes[key]
		if score >= 40 {
			if p := e.pickPort(i.Port, reservedByNode[i.NodeID]); p != 0 {
				reservedByNode[i.NodeID][p] = true
				plans = append(plans, Plan{
					NodeID: i.NodeID, InboundID: i.ID, Action: ActionRotatePort,
					Reason: fmt.Sprintf("probe score %d >= 40; rotate to clean port %d", score, p),
					After:  map[string]any{"port": p},
				})
			}
			if i.Security == "reality" && len(e.cfg.RealityTargets) > 0 {
				spare := e.cfg.RealityTargets[0]
				plans = append(plans, Plan{
					NodeID: i.NodeID, InboundID: i.ID, Action: ActionRotateReality,
					Reason: fmt.Sprintf("probe score %d >= 40; swap REALITY target to %s", score, spare),
					After:  map[string]any{"reality_target": spare},
				})
			}
		}
		if disrupted[key] >= 2 {
			if e.hasHealthyAlternative(rankings, disruptedASN[key], i.NodeID, i.ID) {
				plans = append(plans, Plan{
					NodeID: i.NodeID, InboundID: i.ID, Action: ActionDisableInbound,
					Reason: fmt.Sprintf("%d ROUTE_DISRUPTED alerts in 2h; healthy Direct alternatives exist", disrupted[key]),
					After:  map[string]any{"enable": false},
				})
			}
		}
	}
	sort.SliceStable(plans, func(a, b int) bool {
		if plans[a].NodeID != plans[b].NodeID {
			return plans[a].NodeID < plans[b].NodeID
		}
		if plans[a].InboundID != plans[b].InboundID {
			return plans[a].InboundID < plans[b].InboundID
		}
		return actionOrder(plans[a].Action) < actionOrder(plans[b].Action)
	})
	for idx := range plans {
		plans[idx].Index = idx + 1
	}
	return plans, nil
}

func actionOrder(a string) int {
	switch a {
	case ActionRotatePort:
		return 0
	case ActionRotateReality:
		return 1
	default:
		return 2
	}
}

func (e *Engine) pickPort(current uint16, used map[uint16]bool) uint16 {
	for _, p := range e.cfg.PortCandidates {
		if p != current && !used[p] {
			return p
		}
	}
	return 0
}

func (e *Engine) hasHealthyAlternative(rankings []storage.Ranking, asn uint, nodeID string, inboundID int) bool {
	if asn == 0 {
		return false
	}
	for _, r := range rankings {
		if r.ASN == asn && r.Score >= 60 && (r.NodeID != nodeID || r.InboundID != inboundID) {
			return true
		}
	}
	return false
}

// Preview fetches the current inbound state and returns a read-only diff.
// Unlike Prepare it creates no database log, so abandoned previews cannot hide
// applied entries in remediation history.
func (e *Engine) Preview(ctx context.Context, p Plan) (before, after map[string]any, err error) {
	if e.mcp == nil {
		return nil, nil, fmt.Errorf("MCP client unavailable; cannot preview remediation")
	}
	before = e.fetchBefore(ctx, p)
	after = mergeState(before, p.After)
	return before, after, nil
}

// Prepare fetches the current inbound state via MCP, saves a full
// before-snapshot (status "pending") and returns the merged after-state plus
// the new log ID. No change is executed here.
func (e *Engine) Prepare(ctx context.Context, p Plan, operator string) (before, after map[string]any, logID int64, err error) {
	before, after, err = e.Preview(ctx, p)
	if err != nil {
		return nil, nil, 0, err
	}
	beforeJSON, _ := json.Marshal(before)
	afterJSON, _ := json.Marshal(after)
	logID, err = e.store.InsertRemediation(storage.RemediationEntry{
		CreatedAt: time.Now(), NodeID: p.NodeID, InboundID: p.InboundID, Action: p.Action,
		BeforeJSON: string(beforeJSON), AfterJSON: string(afterJSON), Status: "pending", AppliedBy: operator,
	})
	if err != nil {
		return nil, nil, 0, err
	}
	return before, after, logID, nil
}

// fetchBefore retrieves the live inbound state through MCP, falling back to
// the stored inbound metadata when the tool is unavailable or returns no JSON.
func (e *Engine) fetchBefore(ctx context.Context, p Plan) map[string]any {
	res, err := e.mcp.CallTool(ctx, e.cfg.MCPGetTool, map[string]any{"id": p.InboundID, "node_id": p.NodeID})
	if err == nil && res != nil {
		var m map[string]any
		if json.Unmarshal([]byte(res.Text()), &m) == nil && len(m) > 0 {
			return m
		}
	}
	// Fallback snapshot from local store.
	inbs, _ := e.store.Inbounds()
	for _, i := range inbs {
		if i.NodeID == p.NodeID && i.ID == p.InboundID {
			return map[string]any{
				"id": i.ID, "node_id": i.NodeID, "port": i.Port, "protocol": i.Protocol,
				"transport": i.Transport, "security": i.Security, "tag": i.Tag, "enable": true,
			}
		}
	}
	return map[string]any{"id": p.InboundID, "node_id": p.NodeID}
}

func mergeState(before, changes map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range before {
		out[k] = v
	}
	for k, v := range changes {
		out[k] = v
	}
	return out
}

// Execute applies the after-state through the MCP update tool and records the
// outcome. It must be called only after operator confirmation.
func (e *Engine) Execute(ctx context.Context, logID int64, after map[string]any, operator string) error {
	if e.mcp == nil {
		return fmt.Errorf("MCP client unavailable")
	}
	afterJSON, _ := json.Marshal(after)
	_, err := e.mcp.CallTool(ctx, e.cfg.MCPUpdateTool, after)
	if err != nil {
		_ = e.store.UpdateRemediation(logID, string(afterJSON), "failed", operator)
		return err
	}
	return e.store.UpdateRemediation(logID, string(afterJSON), "applied", operator)
}

// Apply is Prepare + Execute in one step (used with --yes).
func (e *Engine) Apply(ctx context.Context, p Plan, operator string) (int64, error) {
	_, after, logID, err := e.Prepare(ctx, p, operator)
	if err != nil {
		return 0, err
	}
	if err := e.Execute(ctx, logID, after, operator); err != nil {
		return logID, err
	}
	return logID, nil
}

// Rollback restores the before-snapshot of a logged action through MCP.
func (e *Engine) Rollback(ctx context.Context, id int64, operator string) error {
	if e.mcp == nil {
		return fmt.Errorf("MCP client unavailable")
	}
	entry, err := e.store.RemediationByID(id)
	if err != nil {
		return fmt.Errorf("remediation log %d: %w", id, err)
	}
	if entry.Status != "applied" {
		return fmt.Errorf("remediation %d is %q; only applied actions can be rolled back", id, entry.Status)
	}
	var before map[string]any
	if err := json.Unmarshal([]byte(entry.BeforeJSON), &before); err != nil {
		return fmt.Errorf("decode before-snapshot: %w", err)
	}
	if _, err := e.mcp.CallTool(ctx, e.cfg.MCPUpdateTool, before); err != nil {
		return err
	}
	return e.store.UpdateRemediation(id, entry.AfterJSON, "rolled_back", operator)
}

// Diff renders a human-readable before/after diff of the changed fields.
func Diff(before, after map[string]any) string {
	keys := map[string]bool{}
	for k := range before {
		keys[k] = true
	}
	for k := range after {
		keys[k] = true
	}
	var ordered []string
	for k := range keys {
		ordered = append(ordered, k)
	}
	sort.Strings(ordered)
	var b strings.Builder
	for _, k := range ordered {
		bv, bok := before[k]
		av, aok := after[k]
		if bok && aok && fmt.Sprint(bv) == fmt.Sprint(av) {
			continue
		}
		fmt.Fprintf(&b, "  %s: %v -> %v\n", k, valOrDash(bv, bok), valOrDash(av, aok))
	}
	if b.Len() == 0 {
		return "  (no field changes)\n"
	}
	return b.String()
}

func valOrDash(v any, ok bool) any {
	if !ok {
		return "(absent)"
	}
	return v
}
