package scanning

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/alexg/my-scanner/internal/application/normalization"
	"github.com/alexg/my-scanner/internal/domain/finding"
	"github.com/alexg/my-scanner/internal/domain/job"
	"github.com/alexg/my-scanner/internal/repository"
	"github.com/alexg/my-scanner/internal/scanners/iface"
	"github.com/google/uuid"
)

// IngestDeps wires repositories used by the mock → normalize → upsert pipeline.
type IngestDeps struct {
	Assets      repository.AssetRepository
	Services    repository.ServiceRepository
	Endpoints   repository.EndpointRepository
	Findings    repository.FindingRepository
	Jobs        repository.JobRepository
	ScannerRuns repository.ScannerRunRepository
	Log         *slog.Logger
}

// Pipeline runs a scanner adapter end-to-end into PostgreSQL.
type Pipeline struct {
	deps IngestDeps
}

func NewPipeline(deps IngestDeps) *Pipeline {
	if deps.Log == nil {
		deps.Log = slog.Default()
	}
	return &Pipeline{deps: deps}
}

// Result summarizes one ingest run.
type Result struct {
	JobID        uuid.UUID `json:"job_id"`
	ScannerRunID uuid.UUID `json:"scanner_run_id"`
	Assets       int       `json:"assets"`
	Services     int       `json:"services"`
	Endpoints    int       `json:"endpoints"`
	Findings     int       `json:"findings"`
	Evidence     int       `json:"evidence"`
}

// RunScanner executes scanner → raw store → normalize → upsert.
func (p *Pipeline) RunScanner(ctx context.Context, sc iface.Scanner, req iface.TypedRequest, jobID uuid.UUID) (*Result, error) {
	log := p.deps.Log.With("scanner", sc.Name(), "target", req.Target, "job_id", jobID.String())

	if err := sc.ValidateTarget(ctx, req); err != nil {
		return nil, fmt.Errorf("validate target: %w", err)
	}

	now := time.Now().UTC()
	run := &job.ScannerRun{
		ID:        uuid.New(),
		Scanner:   sc.Name(),
		Profile:   req.Profile,
		Target:    req.Target,
		Status:    job.RunRunning,
		StartedAt: &now,
		Request: map[string]any{
			"target":  req.Target,
			"profile": req.Profile,
			"options": req.Options,
			"job_id":  jobID.String(),
		},
		Summary: map[string]any{},
	}
	if run.Profile == "" {
		run.Profile = iface.ProfileSafe
	}
	if err := p.deps.ScannerRuns.Create(ctx, run); err != nil {
		return nil, fmt.Errorf("create scanner run: %w", err)
	}
	req.RunID = run.ID.String()
	req.JobID = jobID.String()

	runResult, err := sc.Run(ctx, req)
	if err != nil {
		msg := err.Error()
		finished := time.Now().UTC()
		run.Status = job.RunFailed
		run.FinishedAt = &finished
		run.ErrorMessage = msg
		_ = p.deps.ScannerRuns.Update(ctx, run)
		return nil, fmt.Errorf("scanner run: %w", err)
	}

	rawHash := finding.HashPayload(runResult.Raw)
	if err := p.deps.ScannerRuns.StoreRaw(ctx, &job.RawScannerResult{
		ScannerRunID: run.ID,
		Scanner:      sc.Name(),
		ContentType:  runResult.ContentType,
		ContentHash:  rawHash,
		Payload:      runResult.Raw,
	}); err != nil {
		return nil, fmt.Errorf("store raw: %w", err)
	}
	log.Info("stored raw scanner result", "bytes", len(runResult.Raw), "content_hash", rawHash)

	bundle, err := sc.Parse(ctx, runResult.Raw)
	if err != nil {
		return nil, fmt.Errorf("parse raw: %w", err)
	}

	prepared, err := normalization.Normalize(bundle)
	if err != nil {
		return nil, fmt.Errorf("normalize: %w", err)
	}

	res, err := p.persist(ctx, prepared)
	if err != nil {
		finished := time.Now().UTC()
		run.Status = job.RunFailed
		run.FinishedAt = &finished
		run.ErrorMessage = err.Error()
		_ = p.deps.ScannerRuns.Update(ctx, run)
		return nil, err
	}

	finished := time.Now().UTC()
	run.Status = job.RunSucceeded
	run.FinishedAt = &finished
	run.Summary = map[string]any{
		"assets":    res.Assets,
		"services":  res.Services,
		"endpoints": res.Endpoints,
		"findings":  res.Findings,
		"evidence":  res.Evidence,
		"duration":  runResult.Duration.String(),
	}
	if err := p.deps.ScannerRuns.Update(ctx, run); err != nil {
		return nil, fmt.Errorf("update scanner run: %w", err)
	}

	res.JobID = jobID
	res.ScannerRunID = run.ID
	log.Info("ingest complete",
		"assets", res.Assets, "services", res.Services,
		"endpoints", res.Endpoints, "findings", res.Findings,
		"scanner_run_id", run.ID.String(),
	)
	return res, nil
}

func (p *Pipeline) persist(ctx context.Context, prepared *normalization.PreparedBundle) (*Result, error) {
	assetByKey := map[string]uuid.UUID{}
	serviceByKey := map[string]uuid.UUID{}
	endpointByURL := map[string]uuid.UUID{}

	for _, a := range prepared.Assets {
		if err := p.deps.Assets.Upsert(ctx, a); err != nil {
			return nil, fmt.Errorf("upsert asset %s: %w", a.PrimaryKey, err)
		}
		assetByKey[a.PrimaryKey] = a.ID
	}

	for _, ip := range prepared.IPs {
		addr, _ := ip.Metadata["address"].(string)
		if addr == "" {
			addr = ip.Address
		}
		aid, ok := assetByKey[addr]
		if !ok {
			continue
		}
		ip.AssetID = aid
		if err := p.deps.Assets.UpsertIP(ctx, ip); err != nil {
			return nil, fmt.Errorf("upsert ip %s: %w", ip.Address, err)
		}
	}

	for _, h := range prepared.Hosts {
		addr, _ := h.Metadata["address"].(string)
		aid, ok := assetByKey[addr]
		if !ok {
			continue
		}
		h.AssetID = aid
		if err := p.deps.Assets.UpsertHost(ctx, h); err != nil {
			return nil, fmt.Errorf("upsert host: %w", err)
		}
	}

	for _, s := range prepared.Services {
		addr, _ := s.Metadata["address"].(string)
		aid, ok := assetByKey[addr]
		if !ok {
			return nil, fmt.Errorf("service missing asset for address %q", addr)
		}
		s.AssetID = aid
		if err := p.deps.Services.Upsert(ctx, s); err != nil {
			return nil, fmt.Errorf("upsert service %s/%d: %w", s.Protocol, s.Port, err)
		}
		serviceByKey[fmt.Sprintf("%s|%s|%d", addr, s.Protocol, s.Port)] = s.ID
	}

	for _, e := range prepared.Endpoints {
		addr, _ := e.Metadata["address"].(string)
		aid, ok := assetByKey[addr]
		if !ok {
			// last resort: first asset
			for _, id := range assetByKey {
				aid = id
				ok = true
				break
			}
		}
		if !ok {
			return nil, fmt.Errorf("endpoint missing asset for %s", e.URL)
		}
		e.AssetID = aid
		if portVal, ok := e.Metadata["port"]; ok {
			port := toInt(portVal)
			if port > 0 {
				key := fmt.Sprintf("%s|tcp|%d", addr, port)
				if sid, ok := serviceByKey[key]; ok {
					e.ServiceID = &sid
				}
			}
		}
		if err := p.deps.Endpoints.Upsert(ctx, e); err != nil {
			return nil, fmt.Errorf("upsert endpoint %s: %w", e.URL, err)
		}
		endpointByURL[e.URL] = e.ID
	}

	evidenceCount := 0
	for _, f := range prepared.Findings {
		assetKey, _ := f.Metadata["_asset_key"].(string)
		aid, ok := assetByKey[assetKey]
		if !ok {
			return nil, fmt.Errorf("finding missing asset key %q", assetKey)
		}
		f.AssetID = aid
		if sk, _ := f.Metadata["_service_key"].(string); sk != "" {
			if sid, ok := serviceByKey[sk]; ok {
				f.ServiceID = &sid
			}
		}
		if eu, _ := f.Metadata["_endpoint_url"].(string); eu != "" {
			if eid, ok := endpointByURL[eu]; ok {
				f.EndpointID = &eid
			}
		}
		// Strip internal wiring keys before persist
		delete(f.Metadata, "_asset_key")
		delete(f.Metadata, "_service_key")
		delete(f.Metadata, "_endpoint_url")
		evIdxRaw, hasEv := f.Metadata["_evidence_idx"]
		delete(f.Metadata, "_evidence_idx")

		if err := p.deps.Findings.Upsert(ctx, f); err != nil {
			return nil, fmt.Errorf("upsert finding %q: %w", f.Title, err)
		}

		if hasEv {
			idx := toInt(evIdxRaw)
			if idx >= 0 && idx < len(prepared.Evidence) {
				ev := prepared.Evidence[idx]
				ev.FindingID = f.ID
				if err := p.deps.Findings.AddEvidence(ctx, ev); err != nil {
					return nil, fmt.Errorf("add evidence for %q: %w", f.Title, err)
				}
				evidenceCount++
			}
		}
	}

	return &Result{
		Assets:    len(prepared.Assets),
		Services:  len(prepared.Services),
		Endpoints: len(prepared.Endpoints),
		Findings:  len(prepared.Findings),
		Evidence:  evidenceCount,
	}, nil
}

// ProcessMockJob claims nothing — processes an already-known job payload for mock_scan.
func (p *Pipeline) ProcessMockJob(ctx context.Context, sc iface.Scanner, j *job.Job) (*Result, error) {
	if j.JobType != job.TypeMockScan {
		return nil, fmt.Errorf("unsupported job type %q", j.JobType)
	}
	target, _ := j.Payload["target"].(string)
	if target == "" {
		target = "10.10.10.50"
	}
	profile, _ := j.Payload["profile"].(string)
	if profile == "" {
		profile = iface.ProfileSafe
	}

	if err := p.deps.Jobs.MarkRunning(ctx, j.ID); err != nil {
		return nil, err
	}

	res, err := p.RunScanner(ctx, sc, iface.TypedRequest{
		Target:  target,
		Profile: profile,
	}, j.ID)
	if err != nil {
		_ = p.deps.Jobs.MarkFailed(ctx, j.ID, err.Error())
		return nil, err
	}
	if err := p.deps.Jobs.MarkSucceeded(ctx, j.ID); err != nil {
		return res, err
	}
	return res, nil
}

func toInt(v any) int {
	switch t := v.(type) {
	case int:
		return t
	case int32:
		return int(t)
	case int64:
		return int(t)
	case float64:
		return int(t)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(t))
		return n
	default:
		return 0
	}
}
