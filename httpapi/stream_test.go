package httpapi

import (
	storage "github.com/StuHelper/stuhelper-storage"
	"net/http"
	"net/http/httptest"
	"testing"
)

type inspectTimeout struct{ t *testing.T }

func (a inspectTimeout) Authenticate(r *http.Request) (storage.Principal, error) {
	_, bounded := r.Context().Deadline()
	stream := r.URL.Path != "/api/v1/storage/operations"
	if bounded == stream || (storage.TransferHeartbeat(r.Context()) != nil) != stream {
		a.t.Errorf("%s %s: total deadline=%t", r.Method, r.URL.Path, bounded)
	}
	return storage.Principal{}, storage.ErrUnavailable
}
func TestObjectTransfersUseIdleBudget(t *testing.T) {
	h, err := New(&storage.Service{}, inspectTimeout{t}, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []struct{ method, path string }{{"GET", "operations"}, {"GET", "objects/obj/content"}, {"PUT", "objects/obj/content"}, {"GET", "objects/obj/review-content"}} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(op.method, "/api/v1/storage/"+op.path, nil))
		if w.Code != 503 {
			t.Fatal(w.Code)
		}
	}
}
