package storage_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	storage "github.com/StuHelper/stuhelper-storage"
	"github.com/StuHelper/stuhelper-storage/custody"
	"github.com/StuHelper/stuhelper-storage/httpapi"
	"github.com/StuHelper/stuhelper-storage/postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestCustodyTermPolicyAppliesOnlyToNewConsent(t *testing.T) {
	h, s, provider, auth, owner, req := custodyFixture(t)
	admin := storage.Principal{Issuer: owner.Issuer, Subject: "admin"}
	if err := s.BootstrapPolicy(h.ctx); err != nil {
		t.Fatal(err)
	}
	const originalKey = "72000000-0000-4000-8000-000000000001"
	first, err := s.Submit(h.ctx, owner, "", originalKey, req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.SetTermPolicy(h.ctx, admin, "shorten-consent", custody.TermPolicyUpdate{ExpectedRevision: 0, MaxTermSeconds: 7200}); err != nil {
		t.Fatal(err)
	}

	otherConfig := custody.Config{
		Actor: h.actor, Policy: custody.Policy{Version: req.Consent.Version, Digest: req.Consent.Digest, URL: "https://example.invalid/custody", MaxTermSeconds: 86400 * 60},
		PublicScopes: []string{"school-a"}, Clock: h.clock.Now, Timeout: time.Minute,
	}
	other, err := custody.New(&postgres.CustodyRepository{Repository: h.repo}, auth, h.s, provider, otherConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err = other.BootstrapPolicy(h.ctx); err != nil {
		t.Fatal(err)
	}
	policy, err := other.TermPolicy(h.ctx, admin)
	if err != nil || policy.Revision != 1 || policy.MaxTermSeconds != 7200 || policy.HardMaxTermSeconds != 86400*60 {
		t.Fatalf("current policy missing after restart: %+v %v", policy, err)
	}
	old, err := other.GetRequest(h.ctx, owner, originalKey)
	if err != nil || !old.Until.Equal(first.Until) {
		t.Fatalf("existing consent rewritten: %+v %v", old, err)
	}
	original, err := other.Submit(h.ctx, owner, "", originalKey, req)
	if err != nil || original.ID != first.ID || !original.Until.Equal(first.Until) || provider.creates.Load() != 1 {
		t.Fatalf("existing request rejected or repeated: %+v %v", original, err)
	}
	const nextKey = "72000000-0000-4000-8000-000000000002"
	if _, err = other.Submit(h.ctx, owner, "", nextKey, req); !errors.Is(err, storage.ErrInput) {
		t.Fatalf("oversized fresh consent accepted: %v", err)
	}
	req.Revision = first.Revision
	if _, err = other.Submit(h.ctx, owner, first.ID, nextKey, req); !errors.Is(err, storage.ErrInput) {
		t.Fatalf("oversized new renewal accepted: %v", err)
	}
	req.Until = h.clock.Now().Add(90 * time.Minute)
	renewed, err := other.Submit(h.ctx, owner, first.ID, nextKey, req)
	if err != nil || renewed.ID != first.ID || renewed.Revision != first.Revision+1 || !renewed.Until.Equal(req.Until) || provider.creates.Load() != 1 {
		t.Fatalf("permitted renewal did not update original binding: %+v %v", renewed, err)
	}
}

func TestCustodyTermPolicyHTTPAndConcurrentPublication(t *testing.T) {
	h, s, _, auth, owner, _ := custodyFixture(t)
	admin := storage.Principal{Issuer: owner.Issuer, Subject: "admin"}
	if err := s.BootstrapPolicy(h.ctx); err != nil {
		t.Fatal(err)
	}
	recipient := func(actor storage.Principal) http.Handler {
		api, err := httpapi.NewCustody(s, custodyAuthentication{actor})
		if err != nil {
			t.Fatal(err)
		}
		return api
	}
	const base = "/api/v1/storage/custody"
	const endpoint = base + "/operations/policy"
	call := func(api http.Handler, method, path, key, body string, authenticate bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if authenticate {
			req.Header.Set("Authorization", "Bearer fixture")
		}
		req.Header.Set("Content-Type", "application/json")
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, req)
		return w
	}
	adminAPI := recipient(admin)
	if res := call(adminAPI, http.MethodGet, endpoint, "", "", false); res.Code != 401 {
		t.Fatalf("anonymous policy access: %d", res.Code)
	}
	if res := call(recipient(owner), http.MethodGet, endpoint, "", "", true); res.Code != 403 {
		t.Fatalf("user gained policy access: %d", res.Code)
	}
	if res := call(adminAPI, http.MethodPut, endpoint, "raise", `{"expected_revision":0,"max_term_seconds":3000000}`, true); res.Code != 400 {
		t.Fatalf("allowed beyond deployment ceiling: %d", res.Code)
	}
	if res := call(adminAPI, http.MethodPut, endpoint, "old-form", `{"expected_revision":0,"max_term_seconds":7200,"reason":"manual"}`, true); res.Code != 400 {
		t.Fatalf("manual reason accepted: %d", res.Code)
	}
	const body = `{"expected_revision":0,"max_term_seconds":7200}`
	var outcomes [2]int
	keys := [2]string{"policy-one", "policy-two"}
	var group sync.WaitGroup
	for idx, key := range keys {
		group.Go(func() {
			outcomes[idx] = call(adminAPI, http.MethodPut, endpoint, key, body, true).Code
		})
	}
	group.Wait()
	winner := keys[0]
	if outcomes == [2]int{409, 200} {
		winner = keys[1]
	} else if outcomes != [2]int{200, 409} {
		t.Fatalf("concurrent publication outcomes: %v", outcomes)
	}
	if res := call(adminAPI, http.MethodPut, endpoint, winner, body, true); res.Code != 200 || !strings.Contains(res.Body.String(), `"revision":1`) {
		t.Fatalf("exact replay failed: %d %s", res.Code, res.Body.String())
	}
	res := call(adminAPI, http.MethodGet, base+"/policy", "", "", false)
	var public custody.Policy
	if err := json.Unmarshal(res.Body.Bytes(), &public); res.Code != 200 || err != nil || public.MaxTermSeconds != 7200 {
		t.Fatalf("public consent form is not current: %d %s", res.Code, res.Body.String())
	}
	auth.denied.Store(true)
	if res := call(adminAPI, http.MethodPut, endpoint, winner, body, true); res.Code != 403 {
		t.Fatalf("policy replay bypassed current authority: %d", res.Code)
	}
	var audited int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM storage.audit WHERE data->'event'->>'type'='storage.custody.term_policy_updated.v1'`).Scan(&audited); err != nil || audited != 1 {
		t.Fatalf("one publication should write one audit row: %d %v", audited, err)
	}
}

func TestCustodyTermPolicyAppliesToOlderOperationWriters(t *testing.T) {
	h, s, _, _, owner, _ := custodyFixture(t)
	admin := storage.Principal{Issuer: owner.Issuer, Subject: "admin"}
	if err := s.BootstrapPolicy(h.ctx); err != nil {
		t.Fatal(err)
	}
	// The older writer upserts operation JSON without consulting the policy.
	const legacyWrite = `INSERT INTO storage.custody_operations(id,data)
 VALUES ($1,jsonb_build_object('Until',clock_timestamp()+$2::interval,'Complete',false))
 ON CONFLICT(id) DO UPDATE SET data=excluded.data`
	if _, err := h.db.ExecContext(h.ctx, legacyWrite, "existing-operation", "2 hours"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetTermPolicy(h.ctx, admin, "shorten-legacy", custody.TermPolicyUpdate{ExpectedRevision: 0, MaxTermSeconds: 3600}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.ExecContext(h.ctx, legacyWrite, "long-new-operation", "2 hours"); err == nil {
		t.Fatal("the old writer accepted a new operation beyond the published term")
	} else {
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != "custody_term_policy_limit" {
			t.Fatalf("wrong policy enforcement failure: %v", err)
		}
	}
	const retryAccepted = `INSERT INTO storage.custody_operations(id,data)
 SELECT id, data || '{"Complete":true}' FROM storage.custody_operations WHERE id='existing-operation'
 ON CONFLICT(id) DO UPDATE SET data=excluded.data`
	if _, err := h.db.ExecContext(h.ctx, retryAccepted); err != nil {
		t.Fatalf("an accepted operation cannot continue: %v", err)
	}
	if _, err := h.db.ExecContext(h.ctx, legacyWrite, "short-new-operation", "30 minutes"); err != nil {
		t.Fatalf("an allowed new operation was rejected: %v", err)
	}
}
