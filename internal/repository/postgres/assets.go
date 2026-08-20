package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/alexg/my-scanner/internal/domain/asset"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// AssetRepo implements repository.AssetRepository.
type AssetRepo struct {
	db *DB
}

func NewAssetRepo(db *DB) *AssetRepo { return &AssetRepo{db: db} }

func (r *AssetRepo) Upsert(ctx context.Context, a *asset.Asset) error {
	if a.ID == uuid.Nil {
		a.ID = uuid.New()
	}
	now := time.Now().UTC()
	if a.FirstSeenAt.IsZero() {
		a.FirstSeenAt = now
	}
	a.LastSeenAt = now
	a.UpdatedAt = now
	if a.CreatedAt.IsZero() {
		a.CreatedAt = now
	}
	if a.Tags == nil {
		a.Tags = []string{}
	}
	if a.Metadata == nil {
		a.Metadata = map[string]any{}
	}
	if a.Criticality == 0 {
		a.Criticality = 50
	}

	tags, err := json.Marshal(a.Tags)
	if err != nil {
		return fmt.Errorf("marshal tags: %w", err)
	}
	meta, err := json.Marshal(a.Metadata)
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}

	const q = `
INSERT INTO assets (id, kind, display_name, primary_key, criticality, tags, metadata, first_seen_at, last_seen_at, created_at, updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
ON CONFLICT (kind, primary_key) DO UPDATE SET
  display_name = EXCLUDED.display_name,
  criticality  = EXCLUDED.criticality,
  tags         = EXCLUDED.tags,
  metadata     = assets.metadata || EXCLUDED.metadata,
  last_seen_at = EXCLUDED.last_seen_at,
  updated_at   = EXCLUDED.updated_at
RETURNING id, first_seen_at, created_at`

	err = r.db.Pool.QueryRow(ctx, q,
		a.ID, string(a.Kind), a.DisplayName, a.PrimaryKey, a.Criticality,
		tags, meta, a.FirstSeenAt, a.LastSeenAt, a.CreatedAt, a.UpdatedAt,
	).Scan(&a.ID, &a.FirstSeenAt, &a.CreatedAt)
	if err != nil {
		return fmt.Errorf("upsert asset: %w", err)
	}
	return nil
}

func (r *AssetRepo) GetByKindKey(ctx context.Context, kind asset.Kind, primaryKey string) (*asset.Asset, error) {
	const q = `
SELECT id, kind, display_name, primary_key, criticality, tags, metadata,
       first_seen_at, last_seen_at, created_at, updated_at
FROM assets WHERE kind = $1 AND primary_key = $2`

	var a asset.Asset
	var kindStr string
	var tags, meta []byte
	err := r.db.Pool.QueryRow(ctx, q, string(kind), primaryKey).Scan(
		&a.ID, &kindStr, &a.DisplayName, &a.PrimaryKey, &a.Criticality,
		&tags, &meta, &a.FirstSeenAt, &a.LastSeenAt, &a.CreatedAt, &a.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get asset: %w", err)
	}
	a.Kind = asset.Kind(kindStr)
	_ = json.Unmarshal(tags, &a.Tags)
	_ = json.Unmarshal(meta, &a.Metadata)
	return &a, nil
}

func (r *AssetRepo) UpsertIP(ctx context.Context, ip *asset.IPAddress) error {
	if ip.ID == uuid.Nil {
		ip.ID = uuid.New()
	}
	now := time.Now().UTC()
	if ip.FirstSeenAt.IsZero() {
		ip.FirstSeenAt = now
	}
	ip.LastSeenAt = now
	if ip.Metadata == nil {
		ip.Metadata = map[string]any{}
	}
	meta, err := json.Marshal(ip.Metadata)
	if err != nil {
		return fmt.Errorf("marshal ip metadata: %w", err)
	}

	const q = `
INSERT INTO ip_addresses (id, asset_id, address, version, metadata, first_seen_at, last_seen_at)
VALUES ($1,$2,$3::inet,$4,$5,$6,$7)
ON CONFLICT (address) DO UPDATE SET
  asset_id = EXCLUDED.asset_id,
  metadata = ip_addresses.metadata || EXCLUDED.metadata,
  last_seen_at = EXCLUDED.last_seen_at
RETURNING id, first_seen_at`

	err = r.db.Pool.QueryRow(ctx, q,
		ip.ID, ip.AssetID, ip.Address, ip.Version, meta, ip.FirstSeenAt, ip.LastSeenAt,
	).Scan(&ip.ID, &ip.FirstSeenAt)
	if err != nil {
		return fmt.Errorf("upsert ip: %w", err)
	}
	return nil
}

func (r *AssetRepo) UpsertHost(ctx context.Context, h *asset.Host) error {
	if h.ID == uuid.Nil {
		h.ID = uuid.New()
	}
	now := time.Now().UTC()
	if h.FirstSeenAt.IsZero() {
		h.FirstSeenAt = now
	}
	h.LastSeenAt = now
	if h.Metadata == nil {
		h.Metadata = map[string]any{}
	}
	meta, err := json.Marshal(h.Metadata)
	if err != nil {
		return fmt.Errorf("marshal host metadata: %w", err)
	}

	const q = `
INSERT INTO hosts (id, asset_id, hostname, os_family, os_version, metadata, first_seen_at, last_seen_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (asset_id) DO UPDATE SET
  hostname = COALESCE(EXCLUDED.hostname, hosts.hostname),
  os_family = COALESCE(EXCLUDED.os_family, hosts.os_family),
  os_version = COALESCE(EXCLUDED.os_version, hosts.os_version),
  metadata = hosts.metadata || EXCLUDED.metadata,
  last_seen_at = EXCLUDED.last_seen_at
RETURNING id, first_seen_at`

	err = r.db.Pool.QueryRow(ctx, q,
		h.ID, h.AssetID, nullIfEmpty(h.Hostname), nullIfEmpty(h.OSFamily), nullIfEmpty(h.OSVersion),
		meta, h.FirstSeenAt, h.LastSeenAt,
	).Scan(&h.ID, &h.FirstSeenAt)
	if err != nil {
		return fmt.Errorf("upsert host: %w", err)
	}
	return nil
}

func nullIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
