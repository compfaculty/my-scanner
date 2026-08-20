package alert

import (
	"time"

	"github.com/google/uuid"
)

// Status of an alert lifecycle.
type Status string

const (
	StatusOpen       Status = "open"
	StatusAcked      Status = "acked"
	StatusResolved   Status = "resolved"
	StatusSuppressed Status = "suppressed"
)

// Alert is a notification-worthy event (Phase 7).
type Alert struct {
	ID        uuid.UUID      `json:"id"`
	Kind      string         `json:"kind"`
	Severity  string         `json:"severity"`
	Title     string         `json:"title"`
	Body      string         `json:"body,omitempty"`
	Status    Status         `json:"status"`
	FindingID *uuid.UUID     `json:"finding_id,omitempty"`
	AssetID   *uuid.UUID     `json:"asset_id,omitempty"`
	Metadata  map[string]any `json:"metadata"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
}
