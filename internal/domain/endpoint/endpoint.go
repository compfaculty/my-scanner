package endpoint

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// WebEndpoint is an HTTP(S) URL observed on an asset/service.
type WebEndpoint struct {
	ID          uuid.UUID      `json:"id"`
	AssetID     uuid.UUID      `json:"asset_id"`
	ServiceID   *uuid.UUID     `json:"service_id,omitempty"`
	URL         string         `json:"url"`
	Method      string         `json:"method"`
	StatusCode  *int           `json:"status_code,omitempty"`
	Title       string         `json:"title,omitempty"`
	Tech        []string       `json:"tech"`
	Fingerprint string         `json:"fingerprint"`
	Metadata    map[string]any `json:"metadata"`
	FirstSeenAt time.Time      `json:"first_seen_at"`
	LastSeenAt  time.Time      `json:"last_seen_at"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
}

// Fingerprint builds a stable endpoint fingerprint.
func Fingerprint(method, rawURL string) string {
	sum := sha256.Sum256([]byte(strings.ToUpper(method) + "|" + strings.TrimSpace(rawURL)))
	return hex.EncodeToString(sum[:])
}

// String returns a debug-friendly representation.
func (e WebEndpoint) String() string {
	return fmt.Sprintf("%s %s", e.Method, e.URL)
}
