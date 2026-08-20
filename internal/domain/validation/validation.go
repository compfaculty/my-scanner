package validation

import (
	"time"

	"github.com/google/uuid"
)

// Status for ValidationResult (logic in Phase 9).
type Status string

const (
	StatusUnvalidated    Status = "unvalidated"
	StatusLikely         Status = "likely"
	StatusConfirmed      Status = "confirmed"
	StatusNotApplicable  Status = "not_applicable"
	StatusFalsePositive  Status = "false_positive"
	StatusInconclusive   Status = "inconclusive"
)

// Result is a persisted validation outcome for a finding.
type Result struct {
	ID        uuid.UUID      `json:"id"`
	FindingID uuid.UUID      `json:"finding_id"`
	Status    Status         `json:"status"`
	Method    string         `json:"method,omitempty"`
	Evidence  map[string]any `json:"evidence"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
}
