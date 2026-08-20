package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/alexg/my-scanner/internal/domain/finding"
	"github.com/google/uuid"
)

// FindingRepo implements repository.FindingRepository.
type FindingRepo struct {
	db *DB
}

func NewFindingRepo(db *DB) *FindingRepo { return &FindingRepo{db: db} }

func (r *FindingRepo) Upsert(ctx context.Context, f *finding.Finding) error {
	if f.ID == uuid.Nil {
		f.ID = uuid.New()
	}
	now := time.Now().UTC()
	if f.FirstSeenAt.IsZero() {
		f.FirstSeenAt = now
	}
	f.LastSeenAt = now
	f.UpdatedAt = now
	if f.CreatedAt.IsZero() {
		f.CreatedAt = now
	}
	if f.Status == "" {
		f.Status = finding.StatusOpen
	}
	if f.Confidence == 0 {
		f.Confidence = 0.5
	}
	if f.Metadata == nil {
		f.Metadata = map[string]any{}
	}
	meta, err := json.Marshal(f.Metadata)
	if err != nil {
		return fmt.Errorf("marshal finding metadata: %w", err)
	}

	const q = `
INSERT INTO findings (
  id, asset_id, service_id, endpoint_id, scanner, title, severity, status, confidence,
  dedup_key, fingerprint, description, remediation, metadata,
  first_seen_at, last_seen_at, created_at, updated_at
) VALUES (
  $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18
)
ON CONFLICT (dedup_key) DO UPDATE SET
  service_id = COALESCE(EXCLUDED.service_id, findings.service_id),
  endpoint_id = COALESCE(EXCLUDED.endpoint_id, findings.endpoint_id),
  severity = EXCLUDED.severity,
  confidence = EXCLUDED.confidence,
  description = EXCLUDED.description,
  remediation = EXCLUDED.remediation,
  metadata = findings.metadata || EXCLUDED.metadata,
  last_seen_at = EXCLUDED.last_seen_at,
  updated_at = EXCLUDED.updated_at,
  status = CASE WHEN findings.status = 'resolved' THEN 'open' ELSE findings.status END
RETURNING id, first_seen_at, created_at, status`

	var status string
	err = r.db.Pool.QueryRow(ctx, q,
		f.ID, f.AssetID, f.ServiceID, f.EndpointID, f.Scanner, f.Title, string(f.Severity),
		string(f.Status), f.Confidence, f.DedupKey, f.Fingerprint,
		nullIfEmpty(f.Description), nullIfEmpty(f.Remediation), meta,
		f.FirstSeenAt, f.LastSeenAt, f.CreatedAt, f.UpdatedAt,
	).Scan(&f.ID, &f.FirstSeenAt, &f.CreatedAt, &status)
	if err != nil {
		return fmt.Errorf("upsert finding: %w", err)
	}
	f.Status = finding.Status(status)
	return nil
}

func (r *FindingRepo) AddEvidence(ctx context.Context, e *finding.Evidence) error {
	if e.ID == uuid.Nil {
		e.ID = uuid.New()
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	if e.Kind == "" {
		e.Kind = "raw"
	}
	if e.Payload == nil {
		e.Payload = map[string]any{}
	}
	payload, err := json.Marshal(e.Payload)
	if err != nil {
		return fmt.Errorf("marshal evidence: %w", err)
	}

	const q = `
INSERT INTO finding_evidence (id, finding_id, kind, summary, payload, content_hash, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7)`

	_, err = r.db.Pool.Exec(ctx, q,
		e.ID, e.FindingID, e.Kind, nullIfEmpty(e.Summary), payload, e.ContentHash, e.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("insert finding evidence: %w", err)
	}
	return nil
}
