package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/alexg/my-scanner/internal/domain/endpoint"
	"github.com/google/uuid"
)

// EndpointRepo implements repository.EndpointRepository.
type EndpointRepo struct {
	db *DB
}

func NewEndpointRepo(db *DB) *EndpointRepo { return &EndpointRepo{db: db} }

func (r *EndpointRepo) Upsert(ctx context.Context, e *endpoint.WebEndpoint) error {
	if e.ID == uuid.Nil {
		e.ID = uuid.New()
	}
	now := time.Now().UTC()
	if e.FirstSeenAt.IsZero() {
		e.FirstSeenAt = now
	}
	e.LastSeenAt = now
	e.UpdatedAt = now
	if e.CreatedAt.IsZero() {
		e.CreatedAt = now
	}
	if e.Method == "" {
		e.Method = "GET"
	}
	if e.Tech == nil {
		e.Tech = []string{}
	}
	if e.Metadata == nil {
		e.Metadata = map[string]any{}
	}
	tech, err := json.Marshal(e.Tech)
	if err != nil {
		return fmt.Errorf("marshal tech: %w", err)
	}
	meta, err := json.Marshal(e.Metadata)
	if err != nil {
		return fmt.Errorf("marshal endpoint metadata: %w", err)
	}

	const q = `
INSERT INTO web_endpoints (
  id, asset_id, service_id, url, method, status_code, title, tech, fingerprint,
  metadata, first_seen_at, last_seen_at, created_at, updated_at
) VALUES (
  $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14
)
ON CONFLICT (fingerprint) DO UPDATE SET
  asset_id = EXCLUDED.asset_id,
  service_id = COALESCE(EXCLUDED.service_id, web_endpoints.service_id),
  status_code = EXCLUDED.status_code,
  title = EXCLUDED.title,
  tech = EXCLUDED.tech,
  metadata = web_endpoints.metadata || EXCLUDED.metadata,
  last_seen_at = EXCLUDED.last_seen_at,
  updated_at = EXCLUDED.updated_at
RETURNING id, first_seen_at, created_at`

	err = r.db.Pool.QueryRow(ctx, q,
		e.ID, e.AssetID, e.ServiceID, e.URL, e.Method, e.StatusCode,
		nullIfEmpty(e.Title), tech, e.Fingerprint, meta,
		e.FirstSeenAt, e.LastSeenAt, e.CreatedAt, e.UpdatedAt,
	).Scan(&e.ID, &e.FirstSeenAt, &e.CreatedAt)
	if err != nil {
		return fmt.Errorf("upsert endpoint: %w", err)
	}
	return nil
}
