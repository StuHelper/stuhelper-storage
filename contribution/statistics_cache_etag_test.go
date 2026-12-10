package contribution_test

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	contribution "github.com/StuHelper/stuhelper-storage/contribution"
	"github.com/StuHelper/stuhelper-storage/contribution/httpapi"
)

type testAuth struct{}

func (testAuth) Authenticate(*http.Request) (contribution.Principal, error) {
	return user, nil
}

// CACHE-L3-ETAG-01: coalesced L3 ReadThroughCache + strong ETag 304 + immediate invalidation on mutation.
func TestStatisticsL3CacheAndConditionalETag(t *testing.T) {
	h := newFixture(t)
	counting := &countingRepository{Repository: h.repo}
	cfg := h.cfg
	cfg.StatisticsCacheTTL = 5 * time.Second
	svc, err := contribution.New(counting, h.policy, h.bridge, cfg)
	must(t, err)
	h.s = svc

	handler, err := httpapi.New(svc, testAuth{})
	must(t, err)

	// 1. 20 concurrent cold GET requests coalesce into 1 DB scan and return identical strong ETag.
	const callers = 20
	etags := make([]string, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/storage-contributions/statistics", nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("caller %d status=%d", i, rec.Code)
				return
			}
			etags[i] = rec.Header().Get("ETag")
		})
	}
	wg.Wait()
	if got := counting.scans.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced DB scan, got %d", got)
	}
	etag := etags[0]
	if etag == "" {
		t.Fatal("missing ETag on statistics response")
	}
	for i, got := range etags {
		if got != etag {
			t.Fatalf("caller %d etag=%q want %q", i, got, etag)
		}
	}

	// 2. Conditional GET with matching ETag returns 304 with 0 additional DB scans and empty body.
	condReq := httptest.NewRequest(http.MethodGet, "/api/v1/storage-contributions/statistics", nil)
	condReq.Header.Set("If-None-Match", etag)
	condRec := httptest.NewRecorder()
	handler.ServeHTTP(condRec, condReq)
	if condRec.Code != http.StatusNotModified || condRec.Body.Len() != 0 || condRec.Header().Get("ETag") != etag {
		t.Fatalf("expected 304 with matching ETag, got status=%d body=%d etag=%q", condRec.Code, condRec.Body.Len(), condRec.Header().Get("ETag"))
	}
	if got := counting.scans.Load(); got != 1 {
		t.Fatalf("conditional 304 hit DB: scans=%d", got)
	}

	// 3. After mutation, cache invalidates immediately and old ETag receives fresh 200 with new ETag.
	_, err = h.s.Create(h.ctx, user, "etag-invalidate-one", h.request(t, "etag-one"))
	must(t, err)
	afterReq := httptest.NewRequest(http.MethodGet, "/api/v1/storage-contributions/statistics", nil)
	afterReq.Header.Set("If-None-Match", etag)
	afterRec := httptest.NewRecorder()
	handler.ServeHTTP(afterRec, afterReq)
	if afterRec.Code != http.StatusOK {
		t.Fatalf("expected 200 after mutation invalidation, got %d", afterRec.Code)
	}
	if afterRec.Header().Get("ETag") == etag {
		t.Fatalf("expected new ETag after mutation, still got %q", etag)
	}
}
