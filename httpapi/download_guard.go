package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	storage "github.com/StuHelper/stuhelper-storage"
)

// DownloadGuard reserves delivery only on the direct HTTP path. Storage calls
// made by Media and other business services are not additional client egress.
type DownloadGuard interface {
	BeginDownload(ctx context.Context, issuer, subject string, digests []string, estimatedBytes int64) (func(context.Context, int64) error, error)
}

type downloadCircuit interface {
	CheckDownloadCircuit(context.Context) error
}

var errDownloadLimited = errors.New("storage_download_limited")

type downloadWriter struct {
	*trackingWriter
	ctx     context.Context
	guard   DownloadGuard
	actor   storage.Principal
	digest  string
	finish  func(context.Context, int64) error
	written int64
	err     error
}

func (w *downloadWriter) WriteHeader(status int) {
	if w.guard != nil && (status == http.StatusOK || status == http.StatusPartialContent) {
		length, err := strconv.ParseInt(w.Header().Get("Content-Length"), 10, 64)
		if err != nil || length < 0 {
			w.err = storage.ErrUnavailable
			return
		}
		w.finish, err = w.guard.BeginDownload(w.ctx, w.actor.Issuer, w.actor.Subject, []string{w.digest}, length)
		if err != nil || w.finish == nil {
			w.err = downloadProblem(err)
			return
		}
	}
	w.trackingWriter.WriteHeader(status)
}

func (w *downloadWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	n, err := w.trackingWriter.Write(p)
	w.written += int64(n)
	return n, err
}

func (w *downloadWriter) complete() error {
	if w.err != nil {
		for _, header := range []string{"Content-Length", "Content-Type", "Content-Range", "Content-Disposition", "ETag", "Accept-Ranges"} {
			w.Header().Del(header)
		}
		return w.err
	}
	if w.finish == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(w.ctx), 3*time.Second)
	defer cancel()
	if err := w.finish(ctx, w.written); err != nil {
		return storage.ErrUnavailable
	}
	return nil
}

func downloadProblem(err error) error {
	var status interface{ StatusCode() int }
	if errors.As(err, &status) && status.StatusCode() == http.StatusTooManyRequests {
		seconds := 1
		var retry interface{ RetryAfterSeconds() int }
		if errors.As(err, &retry) {
			seconds = max(1, retry.RetryAfterSeconds())
		}
		return storage.RetryAfterError{Err: errDownloadLimited, RetryAfterSeconds: seconds}
	}
	return storage.ErrUnavailable
}
