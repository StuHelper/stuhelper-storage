package storage_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	storage "github.com/StuHelper/stuhelper-storage"
	"github.com/StuHelper/stuhelper-storage/httpapi"
	"github.com/StuHelper/stuhelper-storage/postgres"
	"github.com/StuHelper/stuhelper-storage/storagetest"
)

func restrictedIntakeFixture(t *testing.T) (*harness, *storage.Service, storage.CreateRequest, []byte) {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	keyring, err := storage.NewContentKeyring("isolated", map[string][]byte{"isolated": key})
	if err != nil {
		t.Fatal(err)
	}
	h := harnessFor(t, func(c *storage.Config) {
		c.RestrictedWrites = true
		c.RestrictedIntakeControl = func() bool { return true }
		c.ContentKeys = keyring
	})
	for _, id := range []string{"a", "b"} {
		instance := registerContributor(t, h, id, h.actor, 1024)
		if _, err := storagetest.Trust(h.ctx, h.s, h.actor, instance, "school-a", []string{"restricted"}); err != nil {
			t.Fatal(err)
		}
	}
	var database string
	if err := h.admin.QueryRow(`SELECT current_database()`).Scan(&database); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("pgx", os.Getenv("STUHELPER_STORAGE_TEST_DSN")+" dbname="+database+" user=storage_test_runtime application_name=storage-intake-second")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	cfg := h.cfg
	cfg.TemporaryDirectory = t.TempDir()
	other, err := storage.New(&postgres.Repository{DB: db}, h.auth, h.provider, h.provider, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := other.Close(h.ctx); err != nil {
			t.Error(err)
		}
	})
	data := []byte("isolated restricted intake")
	digest := sha256.Sum256(data)
	req := storage.CreateRequest{Size: int64(len(data)), SHA256: hex.EncodeToString(digest[:]), Protection: storage.Protection{Class: "restricted", Scope: "school-a"}}
	return h, other, req, data
}

func TestRestrictedIntakePauseAppliesAcrossInstances(t *testing.T) {
	h, other, req, data := restrictedIntakeFixture(t)
	reserved := req
	reserved.Deduplicate = true
	reserved.ReserveFor = &req.Protection
	reserved.ClientKey = "accepted-with-envelope"
	accepted, err := h.s.Create(h.ctx, h.actor, "reservation", reserved)
	if err != nil {
		t.Fatal(err)
	}
	lazy := req
	lazy.Deduplicate = true
	lazy.ClientKey = "accepted-without-envelope"
	pending, err := other.Create(h.ctx, h.actor, "deferred", lazy)
	if err != nil {
		t.Fatal(err)
	}
	staticConfig := h.cfg
	staticConfig.RestrictedWrites = false
	staticConfig.TemporaryDirectory = t.TempDir()
	staticPause, err := storage.New(h.repo, h.auth, h.provider, h.provider, staticConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = staticPause.Close(h.ctx) })
	if _, err := staticPause.Ingest(h.ctx, h.actor, pending.ID, "deferred-upload", bytes.NewReader(data)); !errors.Is(err, storage.ErrRestrictedUnavailable) {
		t.Fatalf("the deployment pause allowed deferred envelope allocation: %v", err)
	}
	pauseRequest := storage.RestrictedIntake{Paused: true}
	paused, err := h.s.ReplaceRestrictedIntake(h.ctx, h.actor, "pause", pauseRequest)
	if err != nil || paused != (storage.RestrictedIntake{Paused: true, Revision: 1}) {
		t.Fatalf("pause not committed: %+v %v", paused, err)
	}
	if current, err := other.RestrictedIntake(h.ctx, h.actor); err != nil || current.RestrictedIntake != paused {
		t.Fatalf("separate instance did not read the committed pause: %+v %v", current, err)
	}
	if _, err := h.s.ReplaceRestrictedIntake(h.ctx, h.actor, "stale", storage.RestrictedIntake{Paused: true, Revision: 0}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("stale revision accepted: %v", err)
	}
	if repeat, err := other.ReplaceRestrictedIntake(h.ctx, h.actor, "pause", pauseRequest); err != nil || repeat != paused {
		t.Fatalf("pause replay did not preserve result: %+v %v", repeat, err)
	}
	if _, err := other.ReplaceRestrictedIntake(h.ctx, h.actor, "pause", storage.RestrictedIntake{Revision: paused.Revision}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("key reused with different input: %v", err)
	}
	if placement, err := other.CheckPlacement(h.ctx, h.actor, []storage.Protection{req.Protection}, req.Size); err != nil || placement.Mode != "paused" {
		t.Fatalf("preflight did not read current pause: %+v %v", placement, err)
	}
	operations, err := h.s.Operations(h.ctx, h.actor, 10, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(operations.Intake, func(intake storage.SchoolIntake) bool {
		return intake.Class == "restricted" && intake.Scope == "school-a" && intake.Mode == "paused"
	}) {
		t.Fatalf("operations did not report the current pause: %+v", operations.Intake)
	}
	if _, err := other.Create(h.ctx, h.actor, "paused-direct", req); !errors.Is(err, storage.ErrRestrictedUnavailable) {
		t.Fatalf("new direct intake ignored committed pause: %v", err)
	}
	blocked := lazy
	blocked.ClientKey = "new-handle-while-paused"
	if _, err := other.Create(h.ctx, h.actor, "paused-handle", blocked); !errors.Is(err, storage.ErrRestrictedUnavailable) {
		t.Fatalf("new handle ignored committed pause: %v", err)
	}
	if replay, err := other.Create(h.ctx, h.actor, "reservation", reserved); err != nil || replay.ID != accepted.ID {
		t.Fatalf("pause blocked the same accepted request: %v", err)
	}
	if _, err := other.Ingest(h.ctx, h.actor, pending.ID, "deferred-upload", bytes.NewReader(data)); !errors.Is(err, storage.ErrRestrictedUnavailable) {
		t.Fatalf("pause allowed deferred envelope allocation: %v", err)
	}
	if _, err := other.Ingest(h.ctx, h.actor, accepted.ID, "accepted-upload", bytes.NewReader(data)); err != nil {
		t.Fatalf("pause blocked existing envelope: %v", err)
	}
	h.run(t)
	var downloaded bytes.Buffer
	if err := h.s.Download(h.ctx, h.actor, accepted.ID, &downloaded); err != nil || !bytes.Equal(downloaded.Bytes(), data) {
		t.Fatalf("paused storage did not return the existing content: %v", err)
	}
	if resumed, err := h.s.ReplaceRestrictedIntake(h.ctx, h.actor, "resume", storage.RestrictedIntake{Revision: paused.Revision}); err != nil || resumed.Paused || resumed.Revision != 2 {
		t.Fatalf("resume not committed: %+v %v", resumed, err)
	}
	if reopened, err := other.Ingest(h.ctx, h.actor, pending.ID, "deferred-upload", bytes.NewReader(data)); err != nil || reopened.ID != pending.ID {
		t.Fatalf("original handle did not resume after reopening: %v", err)
	}
}

func waitForRestrictedIntakeLock(t *testing.T, ctx context.Context, db *sql.DB, statement string) {
	t.Helper()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		var blocked bool
		err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND usename='storage_test_runtime' AND query LIKE $1 AND cardinality(pg_blocking_pids(pid))>0)`, statement).Scan(&blocked)
		if err != nil {
			t.Fatalf("waiting for %s: %v", statement, err)
		}
		if blocked {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("statement did not contend for a lock: %s", statement)
		case <-tick.C:
		}
	}
}

func TestRestrictedIntakePauseOrdersEnvelopeAllocations(t *testing.T) {
	t.Run("pause commits before deferred upload", func(t *testing.T) {
		h, other, req, data := restrictedIntakeFixture(t)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		req.Deduplicate = true
		pending, err := other.Create(ctx, h.actor, "defer-object", req)
		if err != nil {
			t.Fatal(err)
		}
		lock, err := h.admin.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Rollback()
		if _, err := lock.ExecContext(ctx, `LOCK TABLE storage.outbox IN SHARE MODE`); err != nil {
			t.Fatal(err)
		}
		paused := make(chan error, 1)
		go func() {
			_, err := h.s.ReplaceRestrictedIntake(ctx, h.actor, "pause", storage.RestrictedIntake{Paused: true})
			paused <- err
		}()
		waitForRestrictedIntakeLock(t, ctx, h.admin, "INSERT INTO storage.outbox%")
		upload := make(chan error, 1)
		go func() {
			_, err := other.Ingest(ctx, h.actor, pending.ID, "upload", bytes.NewReader(data))
			upload <- err
		}()
		waitForRestrictedIntakeLock(t, ctx, h.admin, "SELECT revision, paused FROM storage.restricted_intake%FOR SHARE")
		if err := lock.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := <-paused; err != nil {
			t.Fatal(err)
		}
		if err := <-upload; !errors.Is(err, storage.ErrRestrictedUnavailable) {
			t.Fatalf("pending handle allocated a new envelope after pause: %v", err)
		}
		var envelopes int
		if err := h.admin.QueryRowContext(ctx, `SELECT count(*) FROM storage.objects WHERE data ? 'envelope'`).Scan(&envelopes); err != nil || envelopes != 0 {
			t.Fatalf("rejected allocation wrote an envelope: %d %v", envelopes, err)
		}
	})
	t.Run("direct creation commits before pause", func(t *testing.T) {
		h, other, req, _ := restrictedIntakeFixture(t)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		lock, err := h.admin.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Rollback()
		if _, err := lock.ExecContext(ctx, `LOCK TABLE storage.objects IN SHARE MODE`); err != nil {
			t.Fatal(err)
		}
		type creation struct {
			result storage.Status
			err    error
		}
		create := make(chan creation, 1)
		go func() {
			status, err := other.Create(ctx, h.actor, "create", req)
			create <- creation{status, err}
		}()
		waitForRestrictedIntakeLock(t, ctx, h.admin, "INSERT INTO storage.objects%")
		paused := make(chan error, 1)
		go func() {
			_, err := h.s.ReplaceRestrictedIntake(ctx, h.actor, "pause", storage.RestrictedIntake{Paused: true})
			paused <- err
		}()
		waitForRestrictedIntakeLock(t, ctx, h.admin, "UPDATE storage.restricted_intake%")
		if err := lock.Commit(); err != nil {
			t.Fatal(err)
		}
		existing := <-create
		if existing.err != nil || existing.result.ID == "" {
			t.Fatalf("admitted allocation did not commit: %+v", existing)
		}
		if err := <-paused; err != nil {
			t.Fatal(err)
		}
		var first, second int64
		if err := h.admin.QueryRowContext(ctx, `SELECT (SELECT seq FROM storage.outbox WHERE data->>'subject'=$1 AND data->>'type'='storage.object.created.v1'),(SELECT seq FROM storage.outbox WHERE data->>'type'='storage.restricted_intake.paused.v1')`, "object/"+existing.result.ID).Scan(&first, &second); err != nil || first >= second {
			t.Fatalf("outbox does not reflect commit-order admission: %d %d %v", first, second, err)
		}
		if _, err := other.Create(ctx, h.actor, "after-pause", req); !errors.Is(err, storage.ErrRestrictedUnavailable) {
			t.Fatalf("new intake succeeded after the committed pause: %v", err)
		}
	})
}

func TestRestrictedIntakeSettingsAuthorizationAndAudit(t *testing.T) {
	h, other, req, _ := restrictedIntakeFixture(t)
	if err := h.repo.CheckRuntime(h.ctx); err != nil {
		t.Fatalf("least-privilege runtime cannot use settings: %v", err)
	}
	deny := storage.Principal{Issuer: h.actor.Issuer, Subject: "ordinary-user"}
	if _, err := other.RestrictedIntake(h.ctx, deny); !errors.Is(err, storage.ErrDenied) {
		t.Fatalf("unprivileged settings read: %v", err)
	}
	request := storage.RestrictedIntake{Paused: true}
	if _, err := other.ReplaceRestrictedIntake(h.ctx, deny, "pause", request); !errors.Is(err, storage.ErrDenied) {
		t.Fatalf("unprivileged settings write: %v", err)
	}
	if _, err := h.admin.Exec(`REVOKE INSERT ON storage.audit FROM storage_test_runtime`); err != nil {
		t.Fatal(err)
	}
	if _, err := other.ReplaceRestrictedIntake(h.ctx, h.actor, "pause", request); !errors.Is(err, storage.ErrUnavailable) {
		t.Fatalf("settings write was not rejected after audit failed: %v", err)
	}
	if state, err := h.s.RestrictedIntake(h.ctx, h.actor); err != nil || state.RestrictedIntake != (storage.RestrictedIntake{}) {
		t.Fatalf("failed audit left a committed pause: %+v %v", state, err)
	}
	if _, err := h.admin.Exec(`GRANT INSERT ON storage.audit TO storage_test_runtime`); err != nil {
		t.Fatal(err)
	}
	state, err := h.s.ReplaceRestrictedIntake(h.ctx, h.actor, "pause", request)
	if err != nil || state.Revision != 1 || !state.Paused {
		t.Fatalf("original settings request did not succeed after audit recovery: %+v %v", state, err)
	}
	h.auth.denied.Store(true)
	if _, err := other.ReplaceRestrictedIntake(h.ctx, h.actor, "pause", request); !errors.Is(err, storage.ErrDenied) {
		t.Fatalf("revoked administrator replayed a settings receipt: %v", err)
	}
	h.auth.denied.Store(false)
	var auditable, events int
	if err := h.admin.QueryRow(`SELECT (SELECT count(*) FROM storage.audit WHERE audit_action='storage.restricted_intake.paused.v1' AND audit_target='restricted-intake' AND audit_actor<>'unknown'),(SELECT count(*) FROM storage.outbox WHERE data->>'type'='storage.restricted_intake.paused.v1')`).Scan(&auditable, &events); err != nil || auditable != 1 || events != 1 {
		t.Fatalf("unexpected durable audit/outbox count: %d %d %v", auditable, events, err)
	}
	if _, err := h.admin.Exec(`DELETE FROM storage.restricted_intake WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.s.Create(h.ctx, h.actor, "missing-policy", req); !errors.Is(err, storage.ErrUnavailable) {
		t.Fatalf("missing policy did not fail closed: %v", err)
	}
}

func TestRestrictedIntakeDatabaseFencesUnawareWriter(t *testing.T) {
	h, _, req, _ := restrictedIntakeFixture(t)
	accepted, err := h.s.Create(h.ctx, h.actor, "existing-object", req)
	if err != nil {
		t.Fatal(err)
	}
	lazy := req
	lazy.Deduplicate = true
	handle, err := h.s.Create(h.ctx, h.actor, "existing-handle", lazy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.s.ReplaceRestrictedIntake(h.ctx, h.actor, "pause", storage.RestrictedIntake{Paused: true}); err != nil {
		t.Fatal(err)
	}
	if err := h.repo.Transaction(h.ctx, func(tx storage.Transaction) error {
		existing, err := tx.Object(accepted.ID)
		if err != nil {
			return err
		}
		existing.ID = "unaware-object"
		return tx.SaveObject(existing)
	}); !errors.Is(err, storage.ErrRestrictedUnavailable) {
		t.Fatalf("an old writer inserted a new restricted object: %v", err)
	}
	if err := h.repo.Transaction(h.ctx, func(tx storage.Transaction) error {
		current, err := tx.ContentHandle(handle.ID)
		if err != nil {
			return err
		}
		existing, err := tx.ContentGroup(current.GroupID)
		if err != nil {
			return err
		}
		existing.ID = "unaware-group"
		existing.Fingerprint = "unaware-group"
		return tx.SaveContentGroup(existing)
	}); !errors.Is(err, storage.ErrRestrictedUnavailable) {
		t.Fatalf("an old writer inserted a new restricted content group: %v", err)
	}
	if err := h.repo.Transaction(h.ctx, func(tx storage.Transaction) error {
		existing, err := tx.Object(accepted.ID)
		if err != nil {
			return err
		}
		if err := tx.SaveObject(existing); err != nil {
			return err
		}
		current, err := tx.ContentHandle(handle.ID)
		if err != nil {
			return err
		}
		group, err := tx.ContentGroup(current.GroupID)
		if err != nil {
			return err
		}
		return tx.SaveContentGroup(group)
	}); err != nil {
		t.Fatalf("an old writer could not update previously accepted storage: %v", err)
	}
}

func TestRestrictedIntakeDatabaseRollsBackLegacyWriterAfterPause(t *testing.T) {
	h, _, req, _ := restrictedIntakeFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	lock, err := h.admin.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback()
	if _, err := lock.ExecContext(ctx, `LOCK TABLE storage.outbox IN SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	paused := make(chan error, 1)
	go func() {
		_, err := h.s.ReplaceRestrictedIntake(ctx, h.actor, "pause", storage.RestrictedIntake{Paused: true})
		paused <- err
	}()
	waitForRestrictedIntakeLock(t, ctx, h.admin, "INSERT INTO storage.outbox%")
	legacy := make(chan error, 1)
	go func() {
		legacy <- h.repo.Transaction(ctx, func(tx storage.Transaction) error {
			group := storage.ContentGroup{ID: "preparation", Fingerprint: "preparation", ObjectID: "legacy-blocked", Owner: h.actor, Protection: storage.Protection{Class: "public", Scope: req.Protection.Scope, Public: true}, State: "active"}
			if err := tx.SaveContentGroup(group); err != nil {
				return err
			}
			// This is the old repository UPSERT, with no preceding policy read.
			return tx.SaveObject(storage.Object{ID: "legacy-blocked", ContentGroup: group.ID, Owner: h.actor, Protection: req.Protection, State: "pending"})
		})
	}()
	waitForRestrictedIntakeLock(t, ctx, h.admin, "INSERT INTO storage.objects%")
	if err := lock.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-paused; err != nil {
		t.Fatal(err)
	}
	if err := <-legacy; !errors.Is(err, storage.ErrRestrictedUnavailable) {
		t.Fatalf("legacy write crossed the committed pause: %v", err)
	}
	var leftover bool
	if err := h.admin.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM storage.content_groups WHERE id='preparation') OR EXISTS(SELECT 1 FROM storage.objects WHERE id='legacy-blocked')`).Scan(&leftover); err != nil || leftover {
		t.Fatalf("failed legacy write left a group or object behind: %v %v", leftover, err)
	}
}

func TestRestrictedIntakeDatabaseFencesBeforeRoleSynchronization(t *testing.T) {
	h, _, req, _ := restrictedIntakeFixture(t)
	if _, err := h.admin.Exec(`REVOKE SELECT,UPDATE ON storage.restricted_intake FROM storage_test_runtime`); err != nil {
		t.Fatal(err)
	}
	var executable bool
	if err := h.db.QueryRow(`SELECT has_function_privilege(current_user,'storage.fence_restricted_intake_insert()','EXECUTE')`).Scan(&executable); err != nil || executable {
		t.Fatalf("the migration-owned trigger was granted to the runtime role: %v %v", executable, err)
	}
	if err := h.repo.Transaction(h.ctx, func(tx storage.Transaction) error {
		_, err := tx.RestrictedIntake(false)
		return err
	}); !errors.Is(err, storage.ErrUnavailable) {
		t.Fatalf("old role could read the new policy before grant refresh: %v", err)
	}
	if err := h.repo.Transaction(h.ctx, func(tx storage.Transaction) error {
		return tx.UpdateRestrictedIntake(storage.RestrictedIntake{Paused: true})
	}); !errors.Is(err, storage.ErrUnavailable) {
		t.Fatalf("old role could write the new policy before grant refresh: %v", err)
	}
	oldWrite := func(id string) error {
		return h.repo.Transaction(h.ctx, func(tx storage.Transaction) error {
			return tx.SaveObject(storage.Object{ID: id, Owner: h.actor, Protection: req.Protection, State: "pending"})
		})
	}
	if err := oldWrite("before-role-refresh"); err != nil {
		t.Fatalf("the open policy interrupted an old writer during migration: %v", err)
	}
	if _, err := h.admin.Exec(`UPDATE storage.restricted_intake SET paused=true,revision=1 WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	if err := oldWrite("paused-before-role-refresh"); !errors.Is(err, storage.ErrRestrictedUnavailable) {
		t.Fatalf("the old role was not fenced by the paused policy: %v", err)
	}
}

func TestRestrictedIntakeHTTPAvailability(t *testing.T) {
	h, _, _, _ := restrictedIntakeFixture(t)
	const url = "/api/v1/storage/restricted-intake-policy"
	call := func(server http.Handler, method, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, url, strings.NewReader(body))
		if method == http.MethodPut {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Idempotency-Key", "settings-key")
		}
		response := httptest.NewRecorder()
		server.ServeHTTP(response, request)
		return response
	}
	state := func(server http.Handler) storage.RestrictedIntakeStatus {
		t.Helper()
		response := call(server, http.MethodGet, "")
		if response.Code != http.StatusOK {
			t.Fatalf("expected the authenticated policy status route, got %d", response.Code)
		}
		var result storage.RestrictedIntakeStatus
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	server, err := httpapi.New(h.s, fixedAuth{h.actor}, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if v := state(server); !v.DeploymentEnabled || !v.ControlReady || !v.CanManage || v.Paused {
		t.Fatalf("unexpected state for the current operator: %+v", v)
	}
	if response := call(server, http.MethodPut, `{"revision":0}`); response.Code != http.StatusBadRequest {
		t.Fatalf("missing pause decision accepted: %d", response.Code)
	}
	readOnly := &minPrivAuth{allowed: map[string]map[string]bool{h.actor.Subject: {"storage.admissions.read": true}}}
	config := h.cfg
	config.TemporaryDirectory = t.TempDir()
	config.RestrictedIntakeControl = nil
	limited, err := storage.New(h.repo, readOnly, h.provider, h.provider, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = limited.Close(h.ctx) })
	limitedServer, err := httpapi.New(limited, fixedAuth{h.actor}, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if v := state(limitedServer); v.CanManage || v.ControlReady || !v.DeploymentEnabled {
		t.Fatalf("read-only authorization or deployment state misreported: %+v", v)
	}
	if response := call(limitedServer, http.MethodPut, `{"revision":0,"paused":true}`); response.Code != http.StatusForbidden {
		t.Fatalf("read-only operator could save: %d", response.Code)
	}
	noGuardConfig := h.cfg
	noGuardConfig.TemporaryDirectory = t.TempDir()
	noGuardConfig.RestrictedIntakeControl = nil
	noGuard, err := storage.New(h.repo, h.auth, h.provider, h.provider, noGuardConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = noGuard.Close(h.ctx) })
	noGuardServer, err := httpapi.New(noGuard, fixedAuth{h.actor}, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if response := call(noGuardServer, http.MethodPut, `{"revision":0,"paused":true}`); response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), storage.ErrRestrictedIntakeControlUnavailable.Error()) {
		t.Fatalf("operator bypassed the deployment gate: %d %s", response.Code, response.Body.String())
	}
	if response := call(server, http.MethodPut, `{"revision":0,"paused":true}`); response.Code != http.StatusOK {
		t.Fatalf("authorized pause did not commit: %d %s", response.Code, response.Body.String())
	}
	if v := state(noGuardServer); !v.Paused || v.Revision != 1 {
		t.Fatalf("paused state was not readable without the write gate: %+v", v)
	}
	closedConfig := h.cfg
	closedConfig.TemporaryDirectory = t.TempDir()
	closedConfig.RestrictedWrites = false
	closed, err := storage.New(h.repo, h.auth, h.provider, h.provider, closedConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = closed.Close(h.ctx) })
	if _, err := closed.ReplaceRestrictedIntake(h.ctx, h.actor, "resume-through-closed-deployment", storage.RestrictedIntake{Revision: 1}); !errors.Is(err, storage.ErrRestrictedUnavailable) {
		t.Fatalf("resume bypassed the host configuration: %v", err)
	}
}
