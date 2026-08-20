package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/alexg/my-scanner/internal/domain/service"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ServiceRepo implements repository.ServiceRepository.
type ServiceRepo struct {
	db *DB
}

func NewServiceRepo(db *DB) *ServiceRepo { return &ServiceRepo{db: db} }

func (r *ServiceRepo) Upsert(ctx context.Context, s *service.NetworkService) error {
	if s.ID == uuid.Nil {
		s.ID = uuid.New()
	}
	now := time.Now().UTC()
	if s.FirstSeenAt.IsZero() {
		s.FirstSeenAt = now
	}
	s.LastSeenAt = now
	s.UpdatedAt = now
	if s.CreatedAt.IsZero() {
		s.CreatedAt = now
	}
	if s.State == "" {
		s.State = "open"
	}
	if s.Metadata == nil {
		s.Metadata = map[string]any{}
	}
	meta, err := json.Marshal(s.Metadata)
	if err != nil {
		return fmt.Errorf("marshal service metadata: %w", err)
	}

	const q = `
INSERT INTO network_services (
  id, asset_id, ip_address_id, protocol, port, state, service_name, product, version,
  banner, fingerprint, metadata, first_seen_at, last_seen_at, created_at, updated_at
) VALUES (
  $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16
)
ON CONFLICT (asset_id, protocol, port) DO UPDATE SET
  ip_address_id = COALESCE(EXCLUDED.ip_address_id, network_services.ip_address_id),
  state = EXCLUDED.state,
  service_name = EXCLUDED.service_name,
  product = EXCLUDED.product,
  version = EXCLUDED.version,
  banner = EXCLUDED.banner,
  fingerprint = EXCLUDED.fingerprint,
  metadata = network_services.metadata || EXCLUDED.metadata,
  last_seen_at = EXCLUDED.last_seen_at,
  updated_at = EXCLUDED.updated_at
RETURNING id, first_seen_at, created_at`

	err = r.db.Pool.QueryRow(ctx, q,
		s.ID, s.AssetID, s.IPAddressID, s.Protocol, s.Port, s.State,
		nullIfEmpty(s.ServiceName), nullIfEmpty(s.Product), nullIfEmpty(s.Version),
		nullIfEmpty(s.Banner), s.Fingerprint, meta,
		s.FirstSeenAt, s.LastSeenAt, s.CreatedAt, s.UpdatedAt,
	).Scan(&s.ID, &s.FirstSeenAt, &s.CreatedAt)
	if err != nil {
		return fmt.Errorf("upsert service: %w", err)
	}
	return nil
}

func (r *ServiceRepo) GetByAssetPort(ctx context.Context, assetID uuid.UUID, protocol string, port int) (*service.NetworkService, error) {
	const q = `
SELECT id, asset_id, ip_address_id, protocol, port, state, COALESCE(service_name,''),
       COALESCE(product,''), COALESCE(version,''), COALESCE(banner,''), fingerprint, metadata,
       first_seen_at, last_seen_at, created_at, updated_at
FROM network_services WHERE asset_id = $1 AND protocol = $2 AND port = $3`

	var s service.NetworkService
	var meta []byte
	err := r.db.Pool.QueryRow(ctx, q, assetID, protocol, port).Scan(
		&s.ID, &s.AssetID, &s.IPAddressID, &s.Protocol, &s.Port, &s.State,
		&s.ServiceName, &s.Product, &s.Version, &s.Banner, &s.Fingerprint, &meta,
		&s.FirstSeenAt, &s.LastSeenAt, &s.CreatedAt, &s.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get service: %w", err)
	}
	_ = json.Unmarshal(meta, &s.Metadata)
	return &s, nil
}
