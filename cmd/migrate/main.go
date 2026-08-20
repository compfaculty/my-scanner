package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/alexg/my-scanner/internal/config"
	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	direction := flag.String("direction", "up", "migration direction: up or down")
	migrationsDir := flag.String("dir", "migrations", "path to migrations directory")
	flag.Parse()

	cfg, err := config.Load(false)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("connect: %v", err)
	}
	defer pool.Close()

	if err := ensureSchemaMigrations(ctx, pool); err != nil {
		log.Fatalf("schema_migrations: %v", err)
	}

	files, err := listMigrationFiles(*migrationsDir, *direction)
	if err != nil {
		log.Fatalf("list migrations: %v", err)
	}
	if len(files) == 0 {
		log.Printf("no %s migrations found in %s", *direction, *migrationsDir)
		return
	}

	applied, err := appliedVersions(ctx, pool)
	if err != nil {
		log.Fatalf("list applied: %v", err)
	}

	switch *direction {
	case "up":
		for _, f := range files {
			ver := versionFromFilename(f)
			if applied[ver] {
				log.Printf("skip already applied: %s", f)
				continue
			}
			if err := applyFile(ctx, pool, filepath.Join(*migrationsDir, f), ver, true); err != nil {
				log.Fatalf("migrate up %s: %v", f, err)
			}
			log.Printf("applied %s", f)
		}
	case "down":
		// Apply down files in reverse lexical order for versions that are applied.
		sort.Sort(sort.Reverse(sort.StringSlice(files)))
		for _, f := range files {
			ver := versionFromFilename(f)
			if !applied[ver] {
				log.Printf("skip not applied: %s", f)
				continue
			}
			if err := applyFile(ctx, pool, filepath.Join(*migrationsDir, f), ver, false); err != nil {
				log.Fatalf("migrate down %s: %v", f, err)
			}
			log.Printf("reverted %s", f)
			break // one step at a time
		}
	default:
		log.Fatalf("unknown direction %q (use up or down)", *direction)
	}
}

func ensureSchemaMigrations(ctx context.Context, pool *pgxpool.Pool) error {
	_, err := pool.Exec(ctx, `
CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`)
	return err
}

func appliedVersions(ctx context.Context, pool *pgxpool.Pool) (map[string]bool, error) {
	rows, err := pool.Query(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out[v] = true
	}
	return out, rows.Err()
}

func listMigrationFiles(dir, direction string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	suffix := "." + direction + ".sql"
	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasSuffix(name, suffix) {
			files = append(files, name)
		}
	}
	sort.Strings(files)
	return files, nil
}

func versionFromFilename(name string) string {
	// 001_init.up.sql → 001_init
	base := filepath.Base(name)
	base = strings.TrimSuffix(base, ".up.sql")
	base = strings.TrimSuffix(base, ".down.sql")
	return base
}

func applyFile(ctx context.Context, pool *pgxpool.Pool, path, version string, up bool) error {
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	if _, err := tx.Exec(ctx, string(body)); err != nil {
		return fmt.Errorf("exec %s: %w", path, err)
	}
	if up {
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, version); err != nil {
			return err
		}
	} else {
		if _, err := tx.Exec(ctx, `DELETE FROM schema_migrations WHERE version = $1`, version); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
