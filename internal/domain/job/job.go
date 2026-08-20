package job

import (
	"time"

	"github.com/google/uuid"
)

// Status of a background job.
type Status string

const (
	StatusPending   Status = "pending"
	StatusClaimed   Status = "claimed"
	StatusRunning   Status = "running"
	StatusSucceeded Status = "succeeded"
	StatusFailed    Status = "failed"
	StatusCancelled Status = "cancelled"
)

// Common job types for Phase 1+.
const (
	TypeMockScan = "mock_scan"
)

// Job is a durable work unit claimed via SKIP LOCKED.
type Job struct {
	ID          uuid.UUID      `json:"id"`
	JobType     string         `json:"job_type"`
	Status      Status         `json:"status"`
	Priority    int            `json:"priority"`
	Payload     map[string]any `json:"payload"`
	Attempts    int            `json:"attempts"`
	MaxAttempts int            `json:"max_attempts"`
	LastError   string         `json:"last_error,omitempty"`
	AvailableAt time.Time      `json:"available_at"`
	ClaimedAt   *time.Time     `json:"claimed_at,omitempty"`
	ClaimedBy   string         `json:"claimed_by,omitempty"`
	StartedAt   *time.Time     `json:"started_at,omitempty"`
	FinishedAt  *time.Time     `json:"finished_at,omitempty"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
}

// ScannerRunStatus tracks adapter execution.
type ScannerRunStatus string

const (
	RunPending   ScannerRunStatus = "pending"
	RunRunning   ScannerRunStatus = "running"
	RunSucceeded ScannerRunStatus = "succeeded"
	RunFailed    ScannerRunStatus = "failed"
	RunCancelled ScannerRunStatus = "cancelled"
)

// ScannerRun records one scanner invocation.
type ScannerRun struct {
	ID           uuid.UUID       `json:"id"`
	Scanner      string          `json:"scanner"`
	Profile      string          `json:"profile"`
	Target       string          `json:"target"`
	Status       ScannerRunStatus `json:"status"`
	StartedAt    *time.Time      `json:"started_at,omitempty"`
	FinishedAt   *time.Time      `json:"finished_at,omitempty"`
	ErrorMessage string          `json:"error_message,omitempty"`
	Request      map[string]any  `json:"request"`
	Summary      map[string]any  `json:"summary"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
}

// RawScannerResult stores opaque scanner output bytes.
type RawScannerResult struct {
	ID           uuid.UUID `json:"id"`
	ScannerRunID uuid.UUID `json:"scanner_run_id"`
	Scanner      string    `json:"scanner"`
	ContentType  string    `json:"content_type"`
	ContentHash  string    `json:"content_hash"`
	Payload      []byte    `json:"-"`
	ByteSize     int       `json:"byte_size"`
	CreatedAt    time.Time `json:"created_at"`
}
