package storage_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"

	storage "github.com/StuHelper/stuhelper-storage"
	"github.com/StuHelper/stuhelper-storage/httpapi"
	"github.com/StuHelper/stuhelper-storage/sdk"
)

const fallbackAlertEvent = "storage.instance.fallback_alert.v1"

func configuredFallback(t *testing.T, h *harness) storage.FallbackConfig {
	t.Helper()
	cfg := storage.FallbackConfig{ID: "cos-fallback", AccountDomain: "cos:fixture", Root: "replicas", Scopes: []string{"school-a"}, Limit: 10_000, AlertPercent: 80}
	if err := h.s.ConfigureFallback(h.ctx, h.actor, cfg); err != nil {
		t.Fatal(err)
	}
	if err := h.repo.Transaction(h.ctx, func(tx storage.Transaction) error {
		i, err := tx.Instance(cfg.ID)
		if err != nil {
			return err
		}
		i.Used, i.Reserved, i.Limit, i.State = 5500, 1800, 9000, "paused"
		return tx.SaveInstance(i)
	}); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func fallbackInstance(t *testing.T, h *harness, id string) storage.Instance {
	t.Helper()
	var out storage.Instance
	if err := h.repo.ReadTransaction(h.ctx, func(tx storage.Transaction) error {
		var err error
		out, err = tx.InstanceSnapshot(id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

type fallbackAlertAuthorizer struct {
	id     string
	denied atomic.Bool
}

func (a *fallbackAlertAuthorizer) Authorize(_ context.Context, _ storage.Principal, action, id string, protection storage.Protection) error {
	canRead := action == "storage.operations.read" && id == ""
	canWrite := action == "storage.operations.manage" && id == a.id
	if a.denied.Load() || !canRead && !canWrite || protection != (storage.Protection{}) {
		return storage.ErrDenied
	}
	return nil
}

func TestStorageFallbackAlertHTTPAuthorizationAndReplay(t *testing.T) {
	h := harnessFor(t)
	cfg := configuredFallback(t, h)
	auth := &fallbackAlertAuthorizer{id: cfg.ID}
	separate := h.cfg
	separate.TemporaryDirectory = t.TempDir()
	s, err := storage.New(h.repo, auth, h.provider, h.provider, separate)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(h.ctx)
	handler, err := httpapi.New(s, operatorAuth{}, 1024)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	defer server.Close()
	client, err := sdk.NewClientWithResponses(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	call := func(key string, command sdk.InstanceCommand, status int) *sdk.InstanceHealth {
		t.Helper()
		out, err := client.CommandStorageInstanceWithResponse(h.ctx, cfg.ID, &sdk.CommandStorageInstanceParams{IdempotencyKey: key}, command)
		if err != nil {
			t.Fatal(err)
		}
		if out.StatusCode() != status {
			t.Fatalf("status=%d want=%d: %s", out.StatusCode(), status, out.Body)
		}
		return out.JSON200
	}
	initial := fallbackInstance(t, h, cfg.ID)
	percent, limit := 73, int64(7500)
	command := sdk.InstanceCommand{Revision: initial.Revision, Action: sdk.FallbackAlert, AlertPercent: &percent}
	withQuota := command
	withQuota.LimitBytes = &limit
	call("quota-forbidden", withQuota, 400)
	missing := command
	missing.AlertPercent = nil
	call("required-percent", missing, 400)
	for _, invalid := range []int{0, 101} {
		bad := command
		bad.AlertPercent = &invalid
		call("percent-bounds", bad, 400)
	}
	withPercent := command
	withPercent.Action = sdk.Pause
	call("percent-action", withPercent, 400)

	first := call("threshold", command, 200)
	if first.AlertPercent == nil || *first.AlertPercent != 73 || first.FallbackLimitBytes == nil || *first.FallbackLimitBytes != cfg.Limit ||
		first.CapacityWarning == nil || !*first.CapacityWarning || first.Revision != initial.Revision+1 || first.LimitBytes != initial.Limit {
		t.Fatalf("wrong health after warning change: %+v", first)
	}
	readFallback := func(path string) storage.InstanceHealth {
		t.Helper()
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest("GET", path, nil))
		var operations storage.Operations
		if err := json.Unmarshal(response.Body.Bytes(), &operations); err != nil || response.Code != 200 {
			t.Fatalf("operations response %d: %s (%v)", response.Code, response.Body, err)
		}
		for _, item := range operations.Instances {
			if item.ID == cfg.ID {
				return item
			}
		}
		t.Fatal("the configured fallback is missing")
		return storage.InstanceHealth{}
	}
	old := readFallback("/api/v1/storage/operations")
	if old.AlertPercent != 0 || old.FallbackLimitBytes != 0 || !old.CapacityWarning {
		t.Fatalf("old clients must get their original representation: %+v", old)
	}
	current := readFallback("/api/v1/storage/operations?include=fallback_capacity")
	if current.AlertPercent != 73 || current.FallbackLimitBytes != cfg.Limit || !current.CapacityWarning {
		t.Fatalf("explicit fallback alert fields are missing: %+v", current)
	}
	if replay := call("threshold", command, 200); !reflect.DeepEqual(first, replay) {
		t.Fatalf("changed replay receipt: first=%+v replay=%+v", first, replay)
	}
	other := command
	different := 74
	other.AlertPercent = &different
	call("threshold", other, 409)
	auth.denied.Store(true)
	call("threshold", command, 403)
	auth.denied.Store(false)
	call("stale", command, 409)
	contributor := h.instance(t, "other", "fixture-owner", 1024)
	if _, err := h.s.CommandInstance(h.ctx, h.actor, contributor.ID, "not-cos", storage.InstanceCommand{Revision: contributor.Revision, Action: "fallback_alert", AlertPercent: &percent}); !errors.Is(err, storage.ErrDenied) {
		t.Fatalf("accepted warning on a contributed drive: %v", err)
	}

	fallbackAlertEffects(t, h, storage.Principal{Issuer: "test", Subject: "operator"}, 1)
}

func TestStorageFallbackAlertSurvivesLegacyWorkerWriter(t *testing.T) {
	h := harnessFor(t)
	cfg := configuredFallback(t, h)
	initial := fallbackInstance(t, h, cfg.ID)
	percent := 73
	if _, err := h.s.CommandInstance(h.ctx, h.actor, cfg.ID, "edit-alert", storage.InstanceCommand{Revision: initial.Revision, Action: "fallback_alert", AlertPercent: &percent}); err != nil {
		t.Fatal(err)
	}
	committed := fallbackInstance(t, h, cfg.ID)
	if err := h.s.ConfigureFallback(h.ctx, h.actor, cfg); err != nil {
		t.Fatal(err)
	}
	if actual := fallbackInstance(t, h, cfg.ID); !reflect.DeepEqual(committed, actual) {
		t.Fatalf("new worker reset the warning or changed the ledger: %+v", actual)
	}

	if _, err := h.admin.Exec(`CREATE ROLE storage_test_fallback_legacy NOLOGIN;
GRANT USAGE ON SCHEMA storage TO storage_test_fallback_legacy;
GRANT SELECT,INSERT,UPDATE ON storage.instances TO storage_test_fallback_legacy;`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := h.admin.Exec(`DROP OWNED BY storage_test_fallback_legacy; DROP ROLE storage_test_fallback_legacy`); err != nil {
			t.Error(err)
		}
	})
	tx, err := h.admin.BeginTx(h.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`SET LOCAL ROLE storage_test_fallback_legacy`); err != nil {
		t.Fatal(err)
	}
	// This is the legacy SaveInstance UPSERT with the bootstrap JSON prepared by ConfigureFallback.
	if _, err = tx.Exec(`INSERT INTO storage.instances(id,account_domain,data)
 SELECT id,account_domain,jsonb_set(jsonb_set(data,'{alert_percent}','80'),'{revision}',to_jsonb((data->>'revision')::bigint+1))
 FROM storage.instances WHERE id=$1 FOR UPDATE
 ON CONFLICT(id) DO UPDATE SET account_domain=excluded.account_domain,data=excluded.data`, cfg.ID); err != nil {
		t.Fatal("legacy writer could not start", err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	actual := fallbackInstance(t, h, cfg.ID)
	initial.Revision, initial.AlertPercent = committed.Revision+1, 73
	if !reflect.DeepEqual(initial, actual) {
		t.Fatalf("legacy write changed the warning or ledger: %+v", actual)
	}
	budget, err := h.s.FallbackBudget(h.ctx, h.actor, cfg.ID)
	if err != nil || budget.AlertPercent != 73 || budget.Limit != cfg.Limit || budget.Used != 5500 || budget.Reserved != 1800 || !budget.Warning {
		t.Fatalf("old status reader did not see the effective percent: %+v %v", budget, err)
	}
	raw, err := json.Marshal(budget)
	var status map[string]json.RawMessage
	if err != nil || json.Unmarshal(raw, &status) != nil || len(status) != 6 {
		t.Fatalf("local status file contract changed: %s (%v)", raw, err)
	}
	fallbackAlertEffects(t, h, h.actor, 1)
}

func TestStorageFallbackAlertSerializesAndRollsBackWithAudit(t *testing.T) {
	h := harnessFor(t)
	cfg := configuredFallback(t, h)
	initial := fallbackInstance(t, h, cfg.ID)
	result := make(chan error, 2)
	for index, percent := range []int{70, 75} {
		go func() {
			_, err := h.s.CommandInstance(h.ctx, h.actor, cfg.ID, []string{"one", "two"}[index],
				storage.InstanceCommand{Revision: initial.Revision, Action: "fallback_alert", AlertPercent: &percent})
			result <- err
		}()
	}
	first, second := <-result, <-result
	if second == nil {
		first, second = second, first
	}
	if first != nil || !errors.Is(second, storage.ErrStale) {
		t.Fatalf("competing revisions: %v, %v", first, second)
	}
	fallbackAlertEffects(t, h, h.actor, 1)
	committed := fallbackInstance(t, h, cfg.ID)
	if _, err := h.admin.Exec(`ALTER TABLE storage.audit ADD CONSTRAINT test_reject_alert CHECK (data->'event'->>'type' <> 'storage.instance.fallback_alert.v1') NOT VALID`); err != nil {
		t.Fatal(err)
	}
	percent := 65
	command := storage.InstanceCommand{Revision: committed.Revision, Action: "fallback_alert", AlertPercent: &percent}
	if _, err := h.s.CommandInstance(h.ctx, h.actor, cfg.ID, "retry-after-audit", command); !errors.Is(err, storage.ErrUnavailable) {
		t.Fatalf("audit failure did not fail the mutation: %v", err)
	}
	if current := fallbackInstance(t, h, cfg.ID); !reflect.DeepEqual(current, committed) {
		t.Fatalf("audit failure committed projection: %+v", current)
	}
	fallbackAlertEffects(t, h, h.actor, 1)
	if _, err := h.admin.Exec(`ALTER TABLE storage.audit DROP CONSTRAINT test_reject_alert`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.s.CommandInstance(h.ctx, h.actor, cfg.ID, "retry-after-audit", command); err != nil {
		t.Fatal("failure persisted the idempotency response", err)
	}
	fallbackAlertEffects(t, h, h.actor, 2)
	for _, query := range []string{
		`UPDATE storage.fallback_alert_revisions SET alert_percent=50`,
		`DELETE FROM storage.fallback_alert_revisions`,
		`TRUNCATE storage.fallback_alert_revisions`,
		`SELECT storage.apply_fallback_alert_projection()`,
	} {
		if _, err := h.db.Exec(query); err == nil {
			t.Fatalf("runtime identity permitted %s", query)
		}
	}
}

func fallbackAlertEffects(t *testing.T, h *harness, actor storage.Principal, want int) {
	t.Helper()
	for _, check := range []struct {
		table string
		query string
		args  []any
	}{
		{table: "revisions", query: `SELECT count(*) FROM storage.fallback_alert_revisions`},
		{table: "audit", query: `SELECT count(*) FROM storage.audit WHERE data->'event'->>'type'=$1
 AND data->'actor'->>'issuer'=$2 AND data->'actor'->>'subject'=$3
 AND data->'event'->>'subject'='instance/cos-fallback' AND data->'event'->>'time' IS NOT NULL AND reason=''`,
			args: []any{fallbackAlertEvent, actor.Issuer, actor.Subject}},
		{table: "outbox_events", query: `SELECT count(*) FROM storage.outbox_events WHERE payload->>'type'=$1 AND payload->>'subject'='instance/cos-fallback'`,
			args: []any{fallbackAlertEvent}},
	} {
		var count int
		if err := h.admin.QueryRow(check.query, check.args...).Scan(&count); err != nil || count != want {
			t.Fatalf("alert %s: count=%d want=%d err=%v", check.table, count, want, err)
		}
	}
}
