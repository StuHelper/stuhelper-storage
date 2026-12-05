package storage_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	storage "github.com/StuHelper/stuhelper-storage"
	"github.com/StuHelper/stuhelper-storage/postgres"
)

func TestSharedCloudAccountTransferPolicy(t *testing.T) {
	h := harnessFor(t, func(c *storage.Config) {
		c.AccountTransfers = 2
		c.AccountBytesPerSecond = 1 << 20
	})
	var name string
	if err := h.db.QueryRow("SELECT current_database()").Scan(&name); err != nil {
		t.Fatal(err)
	}
	workerDB, err := sql.Open("pgx", os.Getenv("STUHELPER_STORAGE_TEST_DSN")+" dbname="+name+" user=storage_test_runtime")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { workerDB.Close() })
	workerConfig := h.cfg
	workerConfig.TemporaryDirectory = t.TempDir()
	worker, err := storage.New(&postgres.Repository{DB: workerDB}, h.auth, h.provider, h.provider, workerConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = worker.Close(context.Background()) })

	h.instance(t, "one", "owner", 1<<20)
	data := bytes.Repeat([]byte("s"), 16<<10)
	obj := h.object(t, "transfer-policy-object", data)
	h.ingest(t, obj.ID, data)
	started, gate := make(chan struct{}, 3), make(chan struct{})
	var release sync.Once
	openGate := func() { release.Do(func() { close(gate) }) }
	defer openGate()
	h.provider.readStarted, h.provider.readWait = started, gate
	finished := make(chan error, 1)
	go func() { finished <- h.s.ReviewDownload(h.ctx, h.actor, obj.ID, io.Discard) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("provider read did not start")
	}

	request := storage.TransferPolicy{AccountTransfers: 1, AccountBytesPerSecond: 512 << 10}
	state, err := h.s.ReplaceTransferPolicy(h.ctx, h.actor, "tighten-policy", request)
	if err != nil || state.Policy.Revision != 1 {
		t.Fatalf("policy publish: %+v, %v", state, err)
	}
	replayed, err := worker.ReplaceTransferPolicy(h.ctx, h.actor, "tighten-policy", request)
	if err != nil || replayed != state {
		t.Fatalf("cross-process replay: %+v, %v", replayed, err)
	}
	if _, err := worker.ReplaceTransferPolicy(h.ctx, h.actor, "stale-policy", request); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("stale revision: %v", err)
	}
	if _, err := worker.ReplaceTransferPolicy(h.ctx, h.actor, "above-deployment", storage.TransferPolicy{
		Revision: 1, AccountTransfers: 3, AccountBytesPerSecond: 512 << 10,
	}); !errors.Is(err, storage.ErrInput) {
		t.Fatalf("policy exceeded hard deployment limit: %v", err)
	}
	wait, cancelWait := context.WithTimeout(h.ctx, 100*time.Millisecond)
	err = worker.ReviewDownload(wait, h.actor, obj.ID, io.Discard)
	cancelWait()
	if err == nil {
		t.Fatal("worker exceeded the shared account limit")
	}
	select {
	case <-started:
		t.Fatal("worker opened a provider transfer while the former admission was active")
	default:
	}
	waiting, stopWaiting := context.WithTimeout(h.ctx, 3*time.Second)
	defer stopWaiting()
	resumed := make(chan error, 1)
	go func() { resumed <- worker.ReviewDownload(waiting, h.actor, obj.ID, io.Discard) }()
	select {
	case err := <-resumed:
		t.Fatalf("the interactive request should wait for a free slot: %v", err)
	case <-started:
		t.Fatal("the waiting request bypassed the limit")
	case <-time.After(70 * time.Millisecond):
	}
	openGate()
	if err := <-finished; err != nil {
		t.Fatalf("publishing interrupted the admitted transfer: %v", err)
	}
	if err := <-resumed; err != nil {
		t.Fatalf("worker could not admit after release: %v", err)
	}

	var revisions, events, audits int
	err = h.db.QueryRow(`SELECT (SELECT count(*) FROM storage.transfer_policy_revisions),
		(SELECT count(*) FROM storage.outbox WHERE data->>'type'='storage.transfer_policy.updated.v1'),
		(SELECT count(*) FROM storage.audit WHERE data#>>'{event,type}'='storage.transfer_policy.updated.v1')`).Scan(&revisions, &events, &audits)
	if err != nil || revisions != 1 || events != 1 || audits != 1 {
		t.Fatalf("policy publication was not atomic: %d %d %d, %v", revisions, events, audits, err)
	}
	limited := storage.TransferPolicy{Revision: 1, AccountTransfers: 2, AccountBytesPerSecond: 80 << 10}
	if _, err := worker.ReplaceTransferPolicy(h.ctx, h.actor, "test-shared-rate", limited); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	finish := make(chan error, 2)
	for _, service := range []*storage.Service{h.s, worker} {
		go func() { finish <- service.ReviewDownload(h.ctx, h.actor, obj.ID, io.Discard) }()
	}
	for range 2 {
		if err := <-finish; err != nil {
			t.Fatal(err)
		}
	}
	if elapsed := time.Since(start); elapsed < 350*time.Millisecond {
		t.Fatalf("transfers did not share bandwidth: completed %d bytes in %s", 2*len(data), elapsed)
	}
}

func TestBusyBackgroundTransferRemainsEligibleForExecutorBackoff(t *testing.T) {
	h := harnessFor(t)
	h.instance(t, "one", "owner-one", 1<<20)
	data := []byte("existing replica")
	obj := h.object(t, "executor-contention-object", data)
	h.ingest(t, obj.ID, data)
	h.instance(t, "two", "owner-two", 1<<20)
	h.reconcile(t)

	started, gate := make(chan struct{}, 3), make(chan struct{})
	var release sync.Once
	openGate := func() { release.Do(func() { close(gate) }) }
	defer openGate()
	h.provider.readStarted, h.provider.readWait = started, gate
	finished := make(chan error, 1)
	go func() { finished <- h.s.ReviewDownload(h.ctx, h.actor, obj.ID, io.Discard) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("provider read did not start")
	}
	if claimed, err := h.s.RunOne(h.ctx, "busy-worker"); !claimed || !errors.Is(err, storage.ErrCapacity) {
		t.Fatalf("contending job did not yield: %v %v", claimed, err)
	}
	openGate()
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if claimed, err := h.s.RunOne(h.ctx, "busy-worker"); !claimed || err != nil {
		t.Fatalf("account slot released but replication still ineligible: %v %v", claimed, err)
	}
	stats, err := h.s.Status(h.ctx, h.actor, obj.ID)
	if err != nil || stats.Healthy != 2 {
		t.Fatalf("replication did not recover: %+v %v", stats, err)
	}
}
