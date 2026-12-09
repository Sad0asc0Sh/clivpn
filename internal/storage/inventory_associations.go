package storage

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// InventoryAssociation is an operator-reviewed explicit mapping between a discovered DNS
// record and an inbound digital twin (optionally through a service endpoint). It is
// inventory evidence only: it never marks a record or service authorized for mutation.
type InventoryAssociation struct {
	AssociationID string `json:"association_id"`
	DNSRecordKey  string `json:"dns_record_key"`
	TwinKey       string `json:"twin_key"`
	ServiceID     string `json:"service_id,omitempty"`
	// NodeID is an optional operator-reviewed node attribution for the associated twin.
	// It never authorizes a mutation; it only resolves inventory identity.
	NodeID     string    `json:"node_id,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	ReviewedBy string    `json:"reviewed_by,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

func migrateInventoryAssociations(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS inventory_associations (
			association_id TEXT PRIMARY KEY,
			dns_record_key TEXT NOT NULL,
			twin_key TEXT NOT NULL,
			service_id TEXT NOT NULL DEFAULT '',
			node_id TEXT NOT NULL DEFAULT '',
			reason TEXT NOT NULL DEFAULT '',
			reviewed_by TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL DEFAULT 0,
			updated_at INTEGER NOT NULL DEFAULT 0,
			UNIQUE(dns_record_key, twin_key)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_inv_assoc_dns ON inventory_associations (dns_record_key)`,
		`CREATE INDEX IF NOT EXISTS idx_inv_assoc_twin ON inventory_associations (twin_key)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	if err := ensureColumns(db, "inventory_associations", []colDef{
		{name: "node_id", ddl: "TEXT NOT NULL DEFAULT ''"},
	}); err != nil {
		return err
	}
	return nil
}

// UpsertInventoryAssociation records one operator-reviewed association. The ID is
// deterministic for the (record, twin) pair so repeated reviews update rather than
// duplicate.
func (s *Store) UpsertInventoryAssociation(a InventoryAssociation) (InventoryAssociation, error) {
	if strings.TrimSpace(a.DNSRecordKey) == "" || strings.TrimSpace(a.TwinKey) == "" {
		return a, errors.New("dns_record_key and twin_key are required")
	}
	now := time.Now().UTC()
	if a.AssociationID == "" {
		a.AssociationID = AssociationID(a.DNSRecordKey, a.TwinKey)
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = now
	}
	a.UpdatedAt = now
	_, err := s.db.Exec(`INSERT INTO inventory_associations
		(association_id,dns_record_key,twin_key,service_id,node_id,reason,reviewed_by,created_at,updated_at)
		VALUES (?,?,?,?,?,?,?,?,?)
		ON CONFLICT(association_id) DO UPDATE SET
			service_id=excluded.service_id,
			node_id=excluded.node_id,
			reason=excluded.reason,
			reviewed_by=excluded.reviewed_by,
			updated_at=excluded.updated_at`,
		a.AssociationID, a.DNSRecordKey, a.TwinKey, a.ServiceID, a.NodeID, a.Reason, a.ReviewedBy,
		unixOrZero(a.CreatedAt), unixOrZero(a.UpdatedAt))
	return a, err
}

// AssociationID is the deterministic identity of an explicit record-to-twin mapping.
func AssociationID(dnsRecordKey, twinKey string) string {
	key := strings.TrimSpace(dnsRecordKey) + "|" + strings.TrimSpace(twinKey)
	return "assoc-" + shortHash(key)
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:16]
}

// ListInventoryAssociations returns every operator-reviewed association.
func (s *Store) ListInventoryAssociations() ([]InventoryAssociation, error) {
	rows, err := s.db.Query(`SELECT association_id,dns_record_key,twin_key,service_id,COALESCE(node_id,''),reason,reviewed_by,created_at,updated_at
		FROM inventory_associations ORDER BY association_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []InventoryAssociation{}
	for rows.Next() {
		var a InventoryAssociation
		var created, updated int64
		if err := rows.Scan(&a.AssociationID, &a.DNSRecordKey, &a.TwinKey, &a.ServiceID, &a.NodeID, &a.Reason, &a.ReviewedBy, &created, &updated); err != nil {
			return nil, err
		}
		a.CreatedAt = timeFromUnix(created)
		a.UpdatedAt = timeFromUnix(updated)
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeleteInventoryAssociation removes one reviewed association.
func (s *Store) DeleteInventoryAssociation(id string) error {
	res, err := s.db.Exec(`DELETE FROM inventory_associations WHERE association_id=?`, strings.TrimSpace(id))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("association not found")
	}
	return nil
}
