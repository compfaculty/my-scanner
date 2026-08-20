package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/alexg/my-scanner/internal/application/scanning"
	"github.com/alexg/my-scanner/internal/config"
	"github.com/alexg/my-scanner/internal/domain/job"
	"github.com/alexg/my-scanner/internal/repository/postgres"
	"github.com/alexg/my-scanner/internal/scanners/iface"
	"github.com/alexg/my-scanner/internal/scanners/mock"
	"github.com/google/uuid"
)

func main() {
	target := flag.String("target", "10.10.10.50", "authorized mock target (IP/CIDR/URL)")
	profile := flag.String("profile", "", "scan profile (default from DEFAULT_SCAN_PROFILE)")
	workerID := flag.String("worker", "scanner-cli", "worker id used when claiming jobs")
	claim := flag.Bool("claim", false, "claim a pending mock_scan job via SKIP LOCKED instead of enqueueing")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	cfg, err := config.Load(false)
	if err != nil {
		logger.Error("config load failed", "err", err)
		os.Exit(1)
	}
	if *profile == "" {
		*profile = cfg.DefaultScanProfile
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	db, err := postgres.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		logger.Error("postgres connect failed", "err", err)
		os.Exit(1)
	}
	defer db.Close()

	assets := postgres.NewAssetRepo(db)
	services := postgres.NewServiceRepo(db)
	endpoints := postgres.NewEndpointRepo(db)
	findings := postgres.NewFindingRepo(db)
	jobs := postgres.NewJobRepo(db)
	runs := postgres.NewScannerRunRepo(db)

	pipeline := scanning.NewPipeline(scanning.IngestDeps{
		Assets: assets, Services: services, Endpoints: endpoints,
		Findings: findings, Jobs: jobs, ScannerRuns: runs, Log: logger,
	})
	sc := mock.New()

	var j *job.Job
	if *claim {
		j, err = jobs.Claim(ctx, *workerID, []string{job.TypeMockScan})
		if err != nil {
			logger.Error("claim job failed", "err", err)
			os.Exit(1)
		}
		if j == nil {
			logger.Error("no pending mock_scan jobs to claim")
			os.Exit(1)
		}
		logger.Info("claimed job", "job_id", j.ID.String())
	} else {
		j = &job.Job{
			ID:       uuid.New(),
			JobType:  job.TypeMockScan,
			Status:   job.StatusPending,
			Priority: 10,
			Payload: map[string]any{
				"target":  *target,
				"profile": *profile,
			},
			MaxAttempts: 3,
		}
		if err := jobs.Enqueue(ctx, j); err != nil {
			logger.Error("enqueue job failed", "err", err)
			os.Exit(1)
		}
		logger.Info("enqueued mock_scan job", "job_id", j.ID.String(), "target", *target)

		claimed, err := jobs.Claim(ctx, *workerID, []string{job.TypeMockScan})
		if err != nil {
			logger.Error("claim enqueued job failed", "err", err)
			os.Exit(1)
		}
		if claimed == nil {
			logger.Error("failed to claim just-enqueued job")
			os.Exit(1)
		}
		j = claimed
	}

	res, err := pipeline.ProcessMockJob(ctx, sc, j)
	if err != nil {
		logger.Error("mock ingest failed", "err", err)
		os.Exit(1)
	}

	out, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(out))

	// Verify rows exist
	var assetCount, findingCount, rawCount int
	_ = db.Pool.QueryRow(ctx, `SELECT count(*) FROM assets`).Scan(&assetCount)
	_ = db.Pool.QueryRow(ctx, `SELECT count(*) FROM findings`).Scan(&findingCount)
	_ = db.Pool.QueryRow(ctx, `SELECT count(*) FROM raw_scanner_results`).Scan(&rawCount)
	logger.Info("postgres row counts",
		"assets", assetCount,
		"findings", findingCount,
		"raw_scanner_results", rawCount,
		"profile", firstNonEmpty(*profile, iface.ProfileSafe),
	)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
