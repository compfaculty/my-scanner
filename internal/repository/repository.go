package repository

import (
	"context"

	"github.com/alexg/my-scanner/internal/domain/asset"
	"github.com/alexg/my-scanner/internal/domain/endpoint"
	"github.com/alexg/my-scanner/internal/domain/finding"
	"github.com/alexg/my-scanner/internal/domain/job"
	"github.com/alexg/my-scanner/internal/domain/service"
	"github.com/google/uuid"
)

// AssetRepository upserts and loads assets.
type AssetRepository interface {
	Upsert(ctx context.Context, a *asset.Asset) error
	GetByKindKey(ctx context.Context, kind asset.Kind, primaryKey string) (*asset.Asset, error)
	UpsertIP(ctx context.Context, ip *asset.IPAddress) error
	UpsertHost(ctx context.Context, h *asset.Host) error
}

// ServiceRepository upserts network services.
type ServiceRepository interface {
	Upsert(ctx context.Context, s *service.NetworkService) error
	GetByAssetPort(ctx context.Context, assetID uuid.UUID, protocol string, port int) (*service.NetworkService, error)
}

// EndpointRepository upserts web endpoints.
type EndpointRepository interface {
	Upsert(ctx context.Context, e *endpoint.WebEndpoint) error
}

// FindingRepository upserts findings and evidence.
type FindingRepository interface {
	Upsert(ctx context.Context, f *finding.Finding) error
	AddEvidence(ctx context.Context, e *finding.Evidence) error
}

// JobRepository enqueues and claims jobs via SKIP LOCKED.
type JobRepository interface {
	Enqueue(ctx context.Context, j *job.Job) error
	Claim(ctx context.Context, workerID string, jobTypes []string) (*job.Job, error)
	MarkRunning(ctx context.Context, id uuid.UUID) error
	MarkSucceeded(ctx context.Context, id uuid.UUID) error
	MarkFailed(ctx context.Context, id uuid.UUID, errMsg string) error
	Get(ctx context.Context, id uuid.UUID) (*job.Job, error)
}

// ScannerRunRepository persists scanner runs and raw blobs.
type ScannerRunRepository interface {
	Create(ctx context.Context, run *job.ScannerRun) error
	Update(ctx context.Context, run *job.ScannerRun) error
	StoreRaw(ctx context.Context, raw *job.RawScannerResult) error
	Get(ctx context.Context, id uuid.UUID) (*job.ScannerRun, error)
}
