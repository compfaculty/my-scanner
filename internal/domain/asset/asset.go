package asset

import (
	"time"

	"github.com/google/uuid"
)

// Kind classifies an asset inventory entry.
type Kind string

const (
	KindHost    Kind = "host"
	KindDomain  Kind = "domain"
	KindIP      Kind = "ip"
	KindURL     Kind = "url"
	KindUnknown Kind = "unknown"
)

// Asset is a normalized inventory entity (host/IP/domain/URL).
type Asset struct {
	ID          uuid.UUID      `json:"id"`
	Kind        Kind           `json:"kind"`
	DisplayName string         `json:"display_name"`
	PrimaryKey  string         `json:"primary_key"`
	Criticality int            `json:"criticality"`
	Tags        []string       `json:"tags"`
	Metadata    map[string]any `json:"metadata"`
	FirstSeenAt time.Time      `json:"first_seen_at"`
	LastSeenAt  time.Time      `json:"last_seen_at"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
}

// IPAddress links an IP to an asset.
type IPAddress struct {
	ID         uuid.UUID      `json:"id"`
	AssetID    uuid.UUID      `json:"asset_id"`
	Address    string         `json:"address"`
	Version    int            `json:"version"`
	Metadata   map[string]any `json:"metadata"`
	FirstSeenAt time.Time     `json:"first_seen_at"`
	LastSeenAt  time.Time     `json:"last_seen_at"`
}

// Host holds OS/hostname details for an asset.
type Host struct {
	ID         uuid.UUID      `json:"id"`
	AssetID    uuid.UUID      `json:"asset_id"`
	Hostname   string         `json:"hostname,omitempty"`
	OSFamily   string         `json:"os_family,omitempty"`
	OSVersion  string         `json:"os_version,omitempty"`
	Metadata   map[string]any `json:"metadata"`
	FirstSeenAt time.Time     `json:"first_seen_at"`
	LastSeenAt  time.Time     `json:"last_seen_at"`
}

// Domain is a DNS name tied to an asset.
type Domain struct {
	ID           uuid.UUID      `json:"id"`
	AssetID      uuid.UUID      `json:"asset_id"`
	FQDN         string         `json:"fqdn"`
	ParentDomain string         `json:"parent_domain,omitempty"`
	Metadata     map[string]any `json:"metadata"`
	FirstSeenAt  time.Time      `json:"first_seen_at"`
	LastSeenAt   time.Time      `json:"last_seen_at"`
}
