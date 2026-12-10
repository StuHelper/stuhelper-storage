package postgres_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"github.com/StuHelper/stuhelper-platform/migrate"
	"github.com/StuHelper/stuhelper-platform/outbox"
	storage "github.com/StuHelper/stuhelper-storage"
	sp "github.com/StuHelper/stuhelper-storage/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openStandardsDB(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()
	dsn := os.Getenv("STUHELPER_STORAGE_TEST_DSN")
	if dsn == "" {
		t.Skip("STUHELPER_STORAGE_TEST_DSN required")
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
	dbName := "storage_std_" + hex.EncodeToString(nonce[:])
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
	return pool, dbName
}

// MIGRATE-GOOSE-01: clean migration, upgrade from v0.1.40 legacy schema + outbox, and SHA-256 tamper rejection.
func TestMigrateGooseUpgradeAndChecksumGuard(t *testing.T) {
	ctx := context.Background()

	// 1. Clean database migration + idempotency.
	cleanPool, _ := openStandardsDB(t)
	if err := sp.Migrate(ctx, cleanPool); err != nil {
		t.Fatalf("clean migrate: %v", err)
	}
	if err := sp.Migrate(ctx, cleanPool); err != nil {
		t.Fatalf("idempotent migrate: %v", err)
	}

	// 2. Upgrade from historical v0.1.40 DDL with pending + delivered legacy outbox rows.
	legacyPool, _ := openStandardsDB(t)
	legacySQL, err := os.ReadFile("testdata/legacy_v0140_schema.ddl")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacyPool.Exec(ctx, string(legacySQL)); err != nil {
		t.Fatalf("apply legacy schema: %v", err)
	}
	if _, err := legacyPool.Exec(ctx, `
INSERT INTO storage.objects(id, data) VALUES ('legacy-obj', '{"id":"legacy-obj","state":"ready"}');
INSERT INTO storage.outbox(id, data, delivered) VALUES
  ('ev-1', '{"id":"ev-1","type":"storage.object.created.v1","subject":"object/legacy-obj","time":"2026-01-01T00:00:00Z","data":{"revision":1}}', true),
  ('ev-2', '{"id":"ev-2","type":"storage.object.ready.v1","subject":"object/legacy-obj","time":"2026-01-01T00:01:00Z","data":{"revision":2}}', false);
`); err != nil {
		t.Fatalf("seed legacy data: %v", err)
	}
	if err := sp.Migrate(ctx, legacyPool); err != nil {
		t.Fatalf("upgrade migrate: %v", err)
	}
	if err := sp.Migrate(ctx, legacyPool); err != nil {
		t.Fatalf("repeat upgrade migrate: %v", err)
	}

	var legacyTableExists bool
	if err := legacyPool.QueryRow(ctx, `SELECT to_regclass('storage.outbox') IS NOT NULL`).Scan(&legacyTableExists); err != nil {
		t.Fatal(err)
	}
	if legacyTableExists {
		t.Fatal("legacy storage.outbox table was not dropped after migration")
	}

	var objState string
	if err := legacyPool.QueryRow(ctx, `SELECT data->>'state' FROM storage.objects WHERE id = 'legacy-obj'`).Scan(&objState); err != nil || objState != "ready" {
		t.Fatalf("legacy business row did not survive upgrade: state=%q err=%v", objState, err)
	}

	repo := &sp.Repository{Pool: legacyPool}
	pending, err := repo.PendingEvents(ctx, 10)
	if err != nil || len(pending) != 1 || pending[0].ID != "ev-2" {
		t.Fatalf("unexpected pending migrated events: %+v err=%v", pending, err)
	}

	// 3. Checksum tamper rejection via actual modified migration SQL file bytes.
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
	if err := migrate.Up(ctx, legacyPool, migrate.Options{
		Schema: "storage",
		FS:     tamperedFS,
		Dir:    "migrations",
	}); !errors.Is(err, migrate.ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch after SQL file tamper, got %v", err)
	}
}

// OUTBOX-LEASE-01: two-phase short-tx outbox lease, inbox dedupe, and head-of-line order.
func TestOutboxLeaseAndInboxDeduplication(t *testing.T) {
	ctx := context.Background()
	pool, _ := openStandardsDB(t)
	if err := sp.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	repo := &sp.Repository{Pool: pool}
	q := repo.Outbox()

	// Enqueue 2 events on same aggregate via Repository.Event.
	if err := repo.Transaction(ctx, func(tx storage.Transaction) error {
		for _, id := range []string{"ev-rev1", "ev-rev2"} {
			if err := tx.Event(storage.Event{
				ID:       id,
				Type:     "storage.object.updated",
				ObjectID: "obj-lease",
				Time:     time.Now().UTC(),
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	delivered := 0
	n, err := q.RelayBatch(ctx, pool, 1, func(deliverCtx context.Context, e outbox.Event) error {
		delivered++
		// 1. Row must be actively leased and no DB transaction lock is held across deliver.
		var status string
		if err := pool.QueryRow(deliverCtx, `SELECT status FROM storage.outbox_events WHERE id = $1`, e.ID).Scan(&status); err != nil {
			return err
		}
		if status != "delivering" {
			t.Fatalf("expected delivering status during deliver, got %q", status)
		}
		// 2. While rev 1 is actively leased, rev 2 on the same aggregate must NOT be returned by PendingEvents.
		pendingDuringLease, err := repo.PendingEvents(deliverCtx, 10)
		if err != nil || len(pendingDuringLease) != 0 {
			t.Fatalf("expected head-of-line barrier while rev 1 leased, got %+v err=%v", pendingDuringLease, err)
		}
		// 3. AcknowledgeEvent must not override an actively leased row.
		var ev storage.Event
		if err := json.Unmarshal(e.Payload, &ev); err != nil {
			return err
		}
		if err := repo.AcknowledgeEvent(deliverCtx, ev.ID); err != nil {
			return err
		}
		if err := pool.QueryRow(deliverCtx, `SELECT status FROM storage.outbox_events WHERE id = $1`, e.ID).Scan(&status); err != nil || status != "delivering" {
			t.Fatalf("active lease was overridden: status=%q err=%v", status, err)
		}
		// 4. RecordInbox guarantees exactly-once processing.
		tx, err := pool.BeginTx(deliverCtx, pgx.TxOptions{})
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(deliverCtx) }()
		dup1, err := q.RecordInbox(deliverCtx, tx, e.ID, e.AggregateID, e.Revision)
		if err != nil || dup1 {
			t.Fatalf("first inbox record: dup=%v err=%v", dup1, err)
		}
		dup2, err := q.RecordInbox(deliverCtx, tx, e.ID, e.AggregateID, e.Revision)
		if err != nil || !dup2 {
			t.Fatalf("duplicate inbox record: dup=%v err=%v", dup2, err)
		}
		return tx.Commit(deliverCtx)
	})
	if err != nil || n != 1 || delivered != 1 {
		t.Fatalf("RelayBatch failed: n=%d delivered=%d err=%v", n, delivered, err)
	}

	// Now rev 2 becomes deliverable.
	afterAck, err := repo.PendingEvents(ctx, 10)
	if err != nil || len(afterAck) != 1 || afterAck[0].ID != "ev-rev2" {
		t.Fatalf("expected ev-rev2 after rev1 ack, got %+v err=%v", afterAck, err)
	}
}
