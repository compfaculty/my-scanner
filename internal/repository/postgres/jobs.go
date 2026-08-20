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

// JobRepo implements repository.JobRepository with FOR UPDATE SKIP LOCKED.
type JobRepo struct {
	db *DB
}

func NewJobRepo(db *DB) *JobRepo { return &JobRepo{db: db} }

func (r *JobRepo) Enqueue(ctx context.Context, j *job.Job) error {
	if j.ID == uuid.Nil {
		j.ID = uuid.New()
	}
	now := time.Now().UTC()
	if j.CreatedAt.IsZero() {
		j.CreatedAt = now
	}
	j.UpdatedAt = now
	if j.Status == "" {
		j.Status = job.StatusPending
	}
	if j.Priority == 0 {
		j.Priority = 100
	}
	if j.MaxAttempts == 0 {
		j.MaxAttempts = 3
	}
	if j.AvailableAt.IsZero() {
		j.AvailableAt = now
	}
	if j.Payload == nil {
		j.Payload = map[string]any{}
	}
	payload, err := json.Marshal(j.Payload)
	if err != nil {
		return fmt.Errorf("marshal job payload: %w", err)
	}

	const q = `
INSERT INTO jobs (
  id, job_type, status, priority, payload, attempts, max_attempts,
  available_at, created_at, updated_at
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`

	_, err = r.db.Pool.Exec(ctx, q,
		j.ID, j.JobType, string(j.Status), j.Priority, payload,
		j.Attempts, j.MaxAttempts, j.AvailableAt, j.CreatedAt, j.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("enqueue job: %w", err)
	}
	return nil
}

// Claim atomically claims the next pending job using SKIP LOCKED.
func (r *JobRepo) Claim(ctx context.Context, workerID string, jobTypes []string) (*job.Job, error) {
	if workerID == "" {
		return nil, fmt.Errorf("workerID is required")
	}
	if len(jobTypes) == 0 {
		return nil, fmt.Errorf("jobTypes is required")
	}

	tx, err := r.db.Pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin claim tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	const selectQ = `
SELECT id FROM jobs
WHERE status = 'pending'
  AND available_at <= now()
  AND job_type = ANY($1)
ORDER BY priority ASC, created_at ASC
FOR UPDATE SKIP LOCKED
LIMIT 1`

	var id uuid.UUID
	err = tx.QueryRow(ctx, selectQ, jobTypes).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("select claimable job: %w", err)
	}

	const updateQ = `
UPDATE jobs SET
  status = 'claimed',
  claimed_at = now(),
  claimed_by = $2,
  attempts = attempts + 1,
  updated_at = now()
WHERE id = $1
RETURNING id, job_type, status, priority, payload, attempts, max_attempts,
          COALESCE(last_error,''), available_at, claimed_at, COALESCE(claimed_by,''),
          started_at, finished_at, created_at, updated_at`

	j, err := scanJob(tx.QueryRow(ctx, updateQ, id, workerID))
	if err != nil {
		return nil, fmt.Errorf("claim job: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit claim: %w", err)
	}
	return j, nil
}

func (r *JobRepo) MarkRunning(ctx context.Context, id uuid.UUID) error {
	const q = `
UPDATE jobs SET status = 'running', started_at = COALESCE(started_at, now()), updated_at = now()
WHERE id = $1`
	tag, err := r.db.Pool.Exec(ctx, q, id)
	if err != nil {
		return fmt.Errorf("mark job running: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("mark job running: not found")
	}
	return nil
}

func (r *JobRepo) MarkSucceeded(ctx context.Context, id uuid.UUID) error {
	const q = `
UPDATE jobs SET status = 'succeeded', finished_at = now(), updated_at = now(), last_error = NULL
WHERE id = $1`
	tag, err := r.db.Pool.Exec(ctx, q, id)
	if err != nil {
		return fmt.Errorf("mark job succeeded: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("mark job succeeded: not found")
	}
	return nil
}

func (r *JobRepo) MarkFailed(ctx context.Context, id uuid.UUID, errMsg string) error {
	const q = `
UPDATE jobs SET
  status = CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'pending' END,
  last_error = $2,
  available_at = CASE WHEN attempts >= max_attempts THEN available_at ELSE now() + interval '30 seconds' END,
  claimed_at = NULL,
  claimed_by = NULL,
  finished_at = CASE WHEN attempts >= max_attempts THEN now() ELSE NULL END,
  updated_at = now()
WHERE id = $1`
	tag, err := r.db.Pool.Exec(ctx, q, id, errMsg)
	if err != nil {
		return fmt.Errorf("mark job failed: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("mark job failed: not found")
	}
	return nil
}

func (r *JobRepo) Get(ctx context.Context, id uuid.UUID) (*job.Job, error) {
	const q = `
SELECT id, job_type, status, priority, payload, attempts, max_attempts,
       COALESCE(last_error,''), available_at, claimed_at, COALESCE(claimed_by,''),
       started_at, finished_at, created_at, updated_at
FROM jobs WHERE id = $1`
	j, err := scanJob(r.db.Pool.QueryRow(ctx, q, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get job: %w", err)
	}
	return j, nil
}

type scannable interface {
	Scan(dest ...any) error
}

func scanJob(row scannable) (*job.Job, error) {
	var j job.Job
	var status string
	var payload []byte
	var claimedBy string
	err := row.Scan(
		&j.ID, &j.JobType, &status, &j.Priority, &payload, &j.Attempts, &j.MaxAttempts,
		&j.LastError, &j.AvailableAt, &j.ClaimedAt, &claimedBy,
		&j.StartedAt, &j.FinishedAt, &j.CreatedAt, &j.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	j.Status = job.Status(status)
	j.ClaimedBy = claimedBy
	_ = json.Unmarshal(payload, &j.Payload)
	return &j, nil
}
