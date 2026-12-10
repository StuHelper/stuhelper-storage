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
	"time"

	"github.com/StuHelper/stuhelper-platform/migrate"
	"github.com/StuHelper/stuhelper-platform/outbox"
	media "github.com/StuHelper/stuhelper-storage/media"
	mp "github.com/StuHelper/stuhelper-storage/media/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openMediaStandardsDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("STUHELPER_MEDIA_TEST_DSN")
	if dsn == "" {
		t.Skip("STUHELPER_MEDIA_TEST_DSN required")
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
	t.Cleanup(control.Close)

	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	dbName := "media_std_" + hex.EncodeToString(nonce[:])
	if _, err := control.Exec(ctx, "CREATE DATABASE "+dbName); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = control.Exec(context.Background(), "DROP DATABASE "+dbName+" WITH (FORCE)")
	})

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.Database = dbName
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// MIGRATE-GOOSE-01 + OUTBOX-LEASE-01 for media schema.
func TestMediaMigrateGooseAndOutboxLease(t *testing.T) {
	ctx := context.Background()
	pool := openMediaStandardsDB(t)

	legacySQL, err := os.ReadFile("testdata/legacy_v0140_schema.ddl")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, string(legacySQL)); err != nil {
		t.Fatalf("apply legacy media schema: %v", err)
	}
	if _, err := pool.Exec(ctx, `
INSERT INTO media.files(id, owner_key, data) VALUES ('legacy-file', 'owner-legacy', '{"id":"legacy-file","purpose":"documents"}');
INSERT INTO media.outbox(id, data, delivered) VALUES
  ('m-1', '{"id":"m-1","type":"media.version.ready.v1","subject":"ver-1","time":"2026-01-01T00:00:00Z","data":{"revision":1}}', false);
`); err != nil {
		t.Fatal(err)
	}
	if err := mp.Migrate(ctx, pool); err != nil {
		t.Fatalf("upgrade media migrate: %v", err)
	}
	if err := mp.Migrate(ctx, pool); err != nil {
		t.Fatalf("idempotent media migrate: %v", err)
	}
	var legacyPurpose string
	if err := pool.QueryRow(ctx, `SELECT data->>'purpose' FROM media.files WHERE id = 'legacy-file'`).Scan(&legacyPurpose); err != nil || legacyPurpose != "documents" {
		t.Fatalf("legacy media file did not survive upgrade: purpose=%q err=%v", legacyPurpose, err)
	}

	repo := &mp.Repository{Pool: pool}
	pending, err := repo.PendingEvents(ctx, 10)
	if err != nil || len(pending) != 1 || pending[0].ID != "m-1" {
		t.Fatalf("unexpected migrated media outbox events: %+v err=%v", pending, err)
	}

	// Enqueue second event on same subject and verify head-of-line barrier during active lease.
	if err := repo.Transaction(ctx, func(tx media.Transaction) error {
		return tx.Event(media.Event{
			ID:       "m-2",
			Type:     "media.version.cleaned.v1",
			Subject:  "ver-1",
			Revision: 2,
			Time:     time.Now().UTC(),
		})
	}); err != nil {
		t.Fatal(err)
	}
	q := repo.Outbox()
	n, err := q.RelayBatch(ctx, pool, 1, func(deliverCtx context.Context, _ outbox.Event) error {
		duringLease, err := repo.PendingEvents(deliverCtx, 10)
		if err != nil || len(duringLease) != 0 {
			t.Fatalf("expected head-of-line barrier, got %+v err=%v", duringLease, err)
		}
		return nil
	})
	if err != nil || n != 1 {
		t.Fatalf("RelayBatch failed: n=%d err=%v", n, err)
	}
	afterAck, err := repo.PendingEvents(ctx, 10)
	if err != nil || len(afterAck) != 1 || afterAck[0].ID != "m-2" {
		t.Fatalf("expected m-2 after ack, got %+v err=%v", afterAck, err)
	}

	// Tamper detection via actual modified migration SQL file bytes.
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
		Schema: "media",
		FS:     tamperedFS,
		Dir:    "migrations",
	}); !errors.Is(err, migrate.ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch after SQL file tamper, got %v", err)
	}
}
