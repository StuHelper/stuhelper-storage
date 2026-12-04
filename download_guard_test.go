package storage_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/StuHelper/stuhelper-storage/httpapi"
)

type downloadMeter struct {
	begin func(context.Context, string, string, []string, int64) (func(context.Context, int64) error, error)
}

func (m downloadMeter) BeginDownload(ctx context.Context, issuer, subject string, digests []string, size int64) (func(context.Context, int64) error, error) {
	return m.begin(ctx, issuer, subject, digests, size)
}

type burstLimit struct{}

func (burstLimit) Error() string          { return "fixture download limit" }
func (burstLimit) StatusCode() int        { return http.StatusTooManyRequests }
func (burstLimit) RetryAfterSeconds() int { return 19 }

func TestStorageDownloadGuardMetersContentAndRange(t *testing.T) {
	h := harnessFor(t)
	for n := 1; n <= 3; n++ {
		h.instance(t, fmt.Sprintf("guard-i%d", n), fmt.Sprintf("owner-%d", n), 1<<20)
	}
	data := []byte("verified storage payload under download guard")
	obj := h.object(t, "guard-range", data)
	h.ingest(t, obj.ID, data)
	h.reconcile(t)
	h.run(t)
	h.run(t)
	var calls int
	var reserved, written int64
	var reject bool
	meter := downloadMeter{func(_ context.Context, issuer, subject string, digests []string, size int64) (func(context.Context, int64) error, error) {
		if issuer != h.actor.Issuer || subject != h.actor.Subject || !slices.Equal(digests, []string{obj.SHA256}) {
			t.Fatalf("unexpected download identity %s %s %v", issuer, subject, digests)
		}
		calls++
		reserved = size
		if reject {
			return nil, burstLimit{}
		}
		return func(_ context.Context, size int64) error { written = size; return nil }, nil
	}}
	handler, err := httpapi.New(h.s, testAuthentication{}, 1<<20, meter)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, endpoint, value, condition string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "/api/v1/storage/objects/"+obj.ID+endpoint, nil)
		req.Header.Set("Authorization", "Bearer synthetic-test-token")
		req.Header.Set("Range", value)
		req.Header.Set("If-None-Match", condition)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	w := request(http.MethodGet, "/content", "bytes=2-7", "")
	if w.Code != http.StatusPartialContent || !bytes.Equal(w.Body.Bytes(), data[2:8]) || calls != 1 || written != 6 || reserved != 6 {
		t.Fatalf("range status=%d calls=%d reserved=%d written=%d bytes=%q", w.Code, calls, reserved, written, w.Body.Bytes())
	}
	w = request(http.MethodGet, "/content", "bytes=0-2,10-12", "")
	if w.Code != http.StatusPartialContent || calls != 2 || written != int64(w.Body.Len()) || reserved != written {
		t.Fatalf("multipart status=%d calls=%d reserved=%d written=%d body=%d", w.Code, calls, reserved, written, w.Body.Len())
	}
	if w = request(http.MethodGet, "/content", "", `"`+obj.SHA256+`"`); w.Code != http.StatusNotModified || calls != 2 {
		t.Fatalf("conditional status=%d calls=%d", w.Code, calls)
	}
	if w = request(http.MethodGet, "/content", "bytes=900-999", ""); w.Code != http.StatusRequestedRangeNotSatisfiable || calls != 2 {
		t.Fatalf("unsatisfiable status=%d calls=%d", w.Code, calls)
	}
	if w = request(http.MethodHead, "/content", "", ""); w.Code != http.StatusOK || calls != 2 {
		t.Fatalf("head status=%d calls=%d", w.Code, calls)
	}
	if err = h.s.Download(h.ctx, h.actor, obj.ID, io.Discard); err != nil || calls != 2 {
		t.Fatalf("internal transfer counted egress: calls=%d error=%v", calls, err)
	}
	reject = true
	w = request(http.MethodGet, "/content", "", "")
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "19" || w.Header().Get("ETag") != "" || bytes.Contains(w.Body.Bytes(), data) {
		t.Fatalf("rejection leaked content: status=%d headers=%v body=%q", w.Code, w.Header(), w.Body.Bytes())
	}
}
