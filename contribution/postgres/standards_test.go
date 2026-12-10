package postgres_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/StuHelper/stuhelper-platform/migrate"
	cp "github.com/StuHelper/stuhelper-storage/contribution/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

// MIGRATE-GOOSE-01 for contribution schema.
func TestContributionMigrateGooseAndChecksumGuard(t *testing.T) {
	dsn := os.Getenv("STUHELPER_CONTRIBUTION_TEST_DSN")
	if dsn == "" {
		t.Skip("STUHELPER_CONTRIBUTION_TEST_DSN required")
	}
	ctx := context.Background()
	controlCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	control, err := pgxpool.NewWithConfig(ctx, controlCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()

	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	dbName := "contrib_std_" + hex.EncodeToString(nonce[:])
	if _, err := control.Exec(ctx, "CREATE DATABASE "+dbName); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = control.Exec(context.Background(), "DROP DATABASE "+dbName+" WITH (FORCE)")
	}()

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.Database = dbName
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	legacySQL, err := os.ReadFile("testdata/legacy_v0140_schema.ddl")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, string(legacySQL)); err != nil {
		t.Fatalf("apply legacy contribution schema: %v", err)
	}
	// Seed both legacy business data and a retired legacy contribution.outbox table + row.
	if _, err := pool.Exec(ctx, `
INSERT INTO contribution.contributions(id, owner_key, instance_id, data)
VALUES ('legacy-contrib', 'owner-1', 'inst-1', '{"View":{"id":"legacy-contrib","state":"active","revision":2}}');
CREATE TABLE IF NOT EXISTS contribution.outbox (
    id text PRIMARY KEY,
    data jsonb NOT NULL,
    delivered boolean NOT NULL DEFAULT false
);
INSERT INTO contribution.outbox(id, data, delivered)
VALUES ('legacy-out-1', '{"subject":"contribution/legacy-contrib","data":{"revision":1}}', false);
`); err != nil {
		t.Fatalf("seed legacy contribution rows: %v", err)
	}
	if err := cp.Migrate(ctx, pool); err != nil {
		t.Fatalf("upgrade contribution migrate: %v", err)
	}
	if err := cp.Migrate(ctx, pool); err != nil {
		t.Fatalf("idempotent contribution migrate: %v", err)
	}
	var legacyState, legacyOutboxSubject string
	if err := pool.QueryRow(ctx, `SELECT data->'View'->>'state' FROM contribution.contributions WHERE id = 'legacy-contrib'`).Scan(&legacyState); err != nil || legacyState != "active" {
		t.Fatalf("legacy contribution row did not survive upgrade: state=%q err=%v", legacyState, err)
	}
	if err := pool.QueryRow(ctx, `SELECT subject FROM contribution.outbox WHERE id = 'legacy-out-1'`).Scan(&legacyOutboxSubject); err != nil || legacyOutboxSubject != "contribution/legacy-contrib" {
		t.Fatalf("retired legacy contribution.outbox row did not survive upgrade: subject=%q err=%v", legacyOutboxSubject, err)
	}
	tamperedFS := fstest.MapFS{}
	entries, err := os.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("migrations", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if entry.Name() == "00001_initial_schema.sql" {
			raw = append(raw, []byte("\n-- tampered\n")...)
		}
		tamperedFS["migrations/"+entry.Name()] = &fstest.MapFile{Data: raw}
	}
	if err := migrate.Up(ctx, pool, migrate.Options{
		Schema: "contribution",
		FS:     tamperedFS,
		Dir:    "migrations",
	}); !errors.Is(err, migrate.ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch after SQL file tamper, got %v", err)
	}
}
