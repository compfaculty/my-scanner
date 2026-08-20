package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Severity levels for findings.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Status is the lifecycle state of a finding.
type Status string

const (
	StatusOpen          Status = "open"
	StatusConfirmed     Status = "confirmed"
	StatusFalsePositive Status = "false_positive"
	StatusResolved      Status = "resolved"
	StatusSuppressed    Status = "suppressed"
)

// Finding is a normalized security observation.
type Finding struct {
	ID          uuid.UUID      `json:"id"`
	AssetID     uuid.UUID      `json:"asset_id"`
	ServiceID   *uuid.UUID     `json:"service_id,omitempty"`
	EndpointID  *uuid.UUID     `json:"endpoint_id,omitempty"`
	Scanner     string         `json:"scanner"`
	Title       string         `json:"title"`
	Severity    Severity       `json:"severity"`
	Status      Status         `json:"status"`
	Confidence  float64        `json:"confidence"`
	DedupKey    string         `json:"dedup_key"`
	Fingerprint string         `json:"fingerprint"`
	Description string         `json:"description,omitempty"`
	Remediation string         `json:"remediation,omitempty"`
	Metadata    map[string]any `json:"metadata"`
	FirstSeenAt time.Time      `json:"first_seen_at"`
	LastSeenAt  time.Time      `json:"last_seen_at"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
}

// Evidence stores supporting payload for a finding.
type Evidence struct {
	ID          uuid.UUID      `json:"id"`
	FindingID   uuid.UUID      `json:"finding_id"`
	Kind        string         `json:"kind"`
	Summary     string         `json:"summary,omitempty"`
	Payload     map[string]any `json:"payload"`
	ContentHash string         `json:"content_hash"`
	CreatedAt   time.Time      `json:"created_at"`
}

// DedupKey builds a cross-scanner correlation key.
func DedupKey(assetKey, title, location string) string {
	raw := strings.ToLower(fmt.Sprintf("%s|%s|%s", assetKey, title, location))
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// Fingerprint builds a scanner-specific finding fingerprint.
func Fingerprint(scanner, assetKey, title, location string) string {
	raw := strings.ToLower(fmt.Sprintf("%s|%s|%s|%s", scanner, assetKey, title, location))
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// HashPayload returns a SHA-256 hex digest of arbitrary bytes.
func HashPayload(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
