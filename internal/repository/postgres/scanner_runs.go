package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/alexg/my-scanner/internal/domain/job"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ScannerRunRepo implements repository.ScannerRunRepository.
type ScannerRunRepo struct {
	db *DB
}

func NewScannerRunRepo(db *DB) *ScannerRunRepo { return &ScannerRunRepo{db: db} }

func (r *ScannerRunRepo) Create(ctx context.Context, run *job.ScannerRun) error {
	if run.ID == uuid.Nil {
		run.ID = uuid.New()
	}
	now := time.Now().UTC()
	if run.CreatedAt.IsZero() {
		run.CreatedAt = now
	}
	run.UpdatedAt = now
	if run.Status == "" {
		run.Status = job.RunPending
	}
	if run.Profile == "" {
		run.Profile = "safe"
	}
	if run.Request == nil {
		run.Request = map[string]any{}
	}
	if run.Summary == nil {
		run.Summary = map[string]any{}
	}
	reqJSON, err := json.Marshal(run.Request)
	if err != nil {
		return fmt.Errorf("marshal run request: %w", err)
	}
	sumJSON, err := json.Marshal(run.Summary)
	if err != nil {
		return fmt.Errorf("marshal run summary: %w", err)
	}

	const q = `
INSERT INTO scanner_runs (
  id, scanner, profile, target, status, started_at, finished_at, error_message,
  request, summary, created_at, updated_at
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`

	_, err = r.db.Pool.Exec(ctx, q,
		run.ID, run.Scanner, run.Profile, run.Target, string(run.Status),
		run.StartedAt, run.FinishedAt, nullIfEmpty(run.ErrorMessage),
		reqJSON, sumJSON, run.CreatedAt, run.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("create scanner run: %w", err)
	}
	return nil
}

func (r *ScannerRunRepo) Update(ctx context.Context, run *job.ScannerRun) error {
	run.UpdatedAt = time.Now().UTC()
	if run.Request == nil {
		run.Request = map[string]any{}
	}
	if run.Summary == nil {
		run.Summary = map[string]any{}
	}
	reqJSON, err := json.Marshal(run.Request)
	if err != nil {
		return fmt.Errorf("marshal run request: %w", err)
	}
	sumJSON, err := json.Marshal(run.Summary)
	if err != nil {
		return fmt.Errorf("marshal run summary: %w", err)
	}

	const q = `
UPDATE scanner_runs SET
  status = $2,
  started_at = $3,
  finished_at = $4,
  error_message = $5,
  request = $6,
  summary = $7,
  updated_at = $8
WHERE id = $1`

	tag, err := r.db.Pool.Exec(ctx, q,
		run.ID, string(run.Status), run.StartedAt, run.FinishedAt,
		nullIfEmpty(run.ErrorMessage), reqJSON, sumJSON, run.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("update scanner run: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("update scanner run: not found")
	}
	return nil
}

func (r *ScannerRunRepo) StoreRaw(ctx context.Context, raw *job.RawScannerResult) error {
	if raw.ID == uuid.Nil {
		raw.ID = uuid.New()
	}
	if raw.CreatedAt.IsZero() {
		raw.CreatedAt = time.Now().UTC()
	}
	if raw.ContentType == "" {
		raw.ContentType = "application/json"
	}
	raw.ByteSize = len(raw.Payload)

	const q = `
INSERT INTO raw_scanner_results (
  id, scanner_run_id, scanner, content_type, content_hash, payload, byte_size, created_at
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (scanner_run_id, content_hash) DO NOTHING`

	_, err := r.db.Pool.Exec(ctx, q,
		raw.ID, raw.ScannerRunID, raw.Scanner, raw.ContentType,
		raw.ContentHash, raw.Payload, raw.ByteSize, raw.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("store raw scanner result: %w", err)
	}
	return nil
}

func (r *ScannerRunRepo) Get(ctx context.Context, id uuid.UUID) (*job.ScannerRun, error) {
	const q = `
SELECT id, scanner, profile, target, status, started_at, finished_at,
       COALESCE(error_message,''), request, summary, created_at, updated_at
FROM scanner_runs WHERE id = $1`

	var run job.ScannerRun
	var status string
	var reqJSON, sumJSON []byte
	err := r.db.Pool.QueryRow(ctx, q, id).Scan(
		&run.ID, &run.Scanner, &run.Profile, &run.Target, &status,
		&run.StartedAt, &run.FinishedAt, &run.ErrorMessage,
		&reqJSON, &sumJSON, &run.CreatedAt, &run.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get scanner run: %w", err)
	}
	run.Status = job.ScannerRunStatus(status)
	_ = json.Unmarshal(reqJSON, &run.Request)
	_ = json.Unmarshal(sumJSON, &run.Summary)
	return &run, nil
}
