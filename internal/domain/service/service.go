package service

import (
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// NetworkService is an open (or observed) port/service on an asset.
type NetworkService struct {
	ID          uuid.UUID      `json:"id"`
	AssetID     uuid.UUID      `json:"asset_id"`
	IPAddressID *uuid.UUID     `json:"ip_address_id,omitempty"`
	Protocol    string         `json:"protocol"`
	Port        int            `json:"port"`
	State       string         `json:"state"`
	ServiceName string         `json:"service_name,omitempty"`
	Product     string         `json:"product,omitempty"`
	Version     string         `json:"version,omitempty"`
	Banner      string         `json:"banner,omitempty"`
	Fingerprint string         `json:"fingerprint"`
	Metadata    map[string]any `json:"metadata"`
	FirstSeenAt time.Time      `json:"first_seen_at"`
	LastSeenAt  time.Time      `json:"last_seen_at"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
}

// Fingerprint builds a stable service fingerprint for dedup/history.
func Fingerprint(assetKey, protocol string, port int, product, version string) string {
	return strings.ToLower(fmt.Sprintf("%s|%s|%d|%s|%s", assetKey, protocol, port, product, version))
}
