package storage

import (
	"errors"
	"strings"
)

// InboundInventoryCounts is an explicit breakdown of the legacy inbounds table.
// It exists so one ambiguous number can never again mix current identities,
// retired tombstones, and repeated display names.
type InboundInventoryCounts struct {
	Current                int `json:"current"`
	Stale                  int `json:"stale"`
	Total                  int `json:"total"`
	StaleMissingUpstream   int `json:"stale_missing_upstream"`
	StaleSuperseded        int `json:"stale_superseded"`
	StaleOrphanedClaim     int `json:"stale_orphaned_claim"`
	StaleLegacyUnverified  int `json:"stale_legacy_unverified"`
	UniqueCurrentNames     int `json:"unique_current_names"`
	UniqueAllNames         int `json:"unique_all_names"`
	DuplicateCurrentRows   int `json:"duplicate_current_rows"`
	UnattributedLegacyRows int `json:"unattributed_legacy_rows"`
}

// InboundCounts reports the separated inventory counts. Identity is the
// (id,node_id) primary key; Tag is only a display name and is never used as identity.
func (s *Store) InboundCounts() (InboundInventoryCounts, error) {
	var c InboundInventoryCounts
	if s == nil || s.db == nil {
		return c, errors.New("storage is not initialized")
	}
	list, err := s.InboundsIncludingStale()
	if err != nil {
		return c, err
	}
	currentNames := map[string]bool{}
	allNames := map[string]bool{}
	currentRowsByName := map[string]int{}
	for _, i := range list {
		c.Total++
		if i.Stale {
			c.Stale++
			switch i.StaleReason {
			case InboundStaleMissingUpstream:
				c.StaleMissingUpstream++
			case InboundStaleSuperseded:
				c.StaleSuperseded++
			case InboundStaleOrphanedClaim:
				c.StaleOrphanedClaim++
			case InboundStaleLegacyUnverified:
				c.StaleLegacyUnverified++
			}
		} else {
			c.Current++
		}
		if strings.TrimSpace(i.SourceKey) == "" {
			c.UnattributedLegacyRows++
		}
		name := strings.TrimSpace(i.Tag)
		if name == "" {
			continue
		}
		allNames[name] = true
		if !i.Stale {
			currentNames[name] = true
			currentRowsByName[name]++
		}
	}
	c.UniqueCurrentNames = len(currentNames)
	c.UniqueAllNames = len(allNames)
	for _, n := range currentRowsByName {
		if n > 1 {
			c.DuplicateCurrentRows += n
		}
	}
	return c, nil
}
