// Package transferhttp manages idle deadlines for both storage and media.
package transferhttp

import (
	"context"
	storage "github.com/StuHelper/stuhelper-storage"
	"io"
	"net/http"
	"sync"
	"time"
)

type progressReader struct {
	io.ReadCloser
	pulse func()
}

func (b *progressReader) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.pulse()
	}
	return n, err
}

type streamResponseWriter struct {
	http.ResponseWriter
	pulse func()
}

func (w *streamResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *streamResponseWriter) Write(p []byte) (int, error) {
	if w.pulse != nil {
		w.pulse()
	}
	return w.ResponseWriter.Write(p)
}

// Budget bounds metadata operations by total time and transfers by inactivity.
// Call the returned cleanup before returning the connection to the server.
func Budget(w http.ResponseWriter, r *http.Request, timeout time.Duration, upload, streaming bool) (http.ResponseWriter, *http.Request, func()) {
	controller := http.NewResponseController(w)
	var ctx context.Context
	var cancel context.CancelFunc
	var stopIdle func()

	if streaming || upload {
		var cancelCause context.CancelCauseFunc
		ctx, cancelCause = context.WithCancelCause(r.Context())
		cancel = func() { cancelCause(nil) }
		var mu sync.Mutex
		stopped := false
		idle := time.AfterFunc(timeout, func() { cancelCause(context.DeadlineExceeded) })
		pulse := func() {
			mu.Lock()
			if !stopped {
				idle.Reset(timeout)
				deadline := time.Now().Add(timeout)
				_ = controller.SetReadDeadline(deadline)
				_ = controller.SetWriteDeadline(deadline)
			}
			mu.Unlock()
		}
		stopIdle = func() {
			mu.Lock()
			stopped = true
			idle.Stop()
			mu.Unlock()
		}
		ctx = storage.WithTransferHeartbeat(ctx, pulse)
		if streaming {
			w = &streamResponseWriter{ResponseWriter: w, pulse: pulse}
		}
		if upload && r.Body != nil {
			r.Body = &progressReader{r.Body, pulse}
		}
		_ = controller.SetReadDeadline(time.Now().Add(timeout))
		_ = controller.SetWriteDeadline(time.Now().Add(timeout))
	} else {
		ctx, cancel = context.WithTimeout(r.Context(), timeout)
		deadline, _ := ctx.Deadline()
		_ = controller.SetReadDeadline(deadline)
		_ = controller.SetWriteDeadline(deadline)
	}
	expired := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(expired)
		_ = controller.SetReadDeadline(time.Now())
		_ = controller.SetWriteDeadline(time.Now())
	})
	return w, r.WithContext(ctx), func() {
		if stopIdle != nil {
			stopIdle()
		}
		if !stop() {
			<-expired
		}
		cancel()
		_ = controller.SetReadDeadline(time.Time{})
		_ = controller.SetWriteDeadline(time.Time{})
	}
}
