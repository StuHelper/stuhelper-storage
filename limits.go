package storage

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// pacer permits a bounded chunk then spaces subsequent chunks. The aggregate
// limiter is shared by all accounts in this execution process.
type pacer struct {
	mu        sync.Mutex
	rate      int64
	next      time.Time
	waits     atomic.Uint64
	waitNanos atomic.Uint64
}

func newPacer(rate int64) *pacer { return &pacer{rate: rate} }
func (p *pacer) stats() (rate int64, waits, waitNanos uint64) {
	if p == nil {
		return 0, 0, 0
	}
	return p.rate, p.waits.Load(), p.waitNanos.Load()
}
func (p *pacer) wait(ctx context.Context, n int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p == nil {
		return nil
	}
	p.mu.Lock()
	now := time.Now()
	start := p.next
	if start.Before(now) {
		start = now
	}
	p.next = start.Add(time.Duration(float64(n) / float64(p.rate) * float64(time.Second)))
	p.mu.Unlock()
	if delay := time.Until(start); delay > 0 {
		waitStart := time.Now()
		p.waits.Add(1)
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
			p.waitNanos.Add(uint64(max(0, time.Since(waitStart))))
		case <-ctx.Done():
			p.waitNanos.Add(uint64(max(0, time.Since(waitStart))))
			return ctx.Err()
		}
	}
	return ctx.Err()
}

type transferPacer interface {
	wait(context.Context, int) error
}
type transferAdmission func(context.Context, string) (context.Context, transferPacer, func(), error)

type limitedResolver struct {
	inner  Resolver
	global *pacer
	admit  transferAdmission
}

func (r *limitedResolver) Resolve(ctx context.Context, i Instance) (Driver, error) {
	d, err := r.inner.Resolve(ctx, i)
	if err != nil {
		return nil, err
	}
	return &limitedDriver{inner: d, global: r.global, admit: r.admit}, nil
}

type limitedDriver struct {
	inner  Driver
	global *pacer
	admit  transferAdmission
}

func (d *limitedDriver) Find(ctx context.Context, i Instance, intent string, l Locator) (Locator, error) {
	work, _, release, err := d.admit(ctx, i.AccountDomain)
	if err != nil {
		return Locator{}, err
	}
	defer release()
	return d.inner.Find(work, i, intent, l)
}
func (d *limitedDriver) Remove(ctx context.Context, i Instance, l Locator) error {
	work, _, release, err := d.admit(ctx, i.AccountDomain)
	if err != nil {
		return err
	}
	defer release()
	return d.inner.Remove(work, i, l)
}
func (d *limitedDriver) Write(ctx context.Context, i Instance, intent string, size int64, src io.Reader, checkpoint func(Locator) error) (Locator, error) {
	return d.WriteWithFence(ctx, i, intent, size, src, func() error { return nil }, checkpoint)
}
func (d *limitedDriver) WriteWithFence(ctx context.Context, i Instance, intent string, size int64, src io.Reader, issue func() error, checkpoint func(Locator) error) (Locator, error) {
	work, account, release, err := d.admit(ctx, i.AccountDomain)
	if err != nil {
		return Locator{}, err
	}
	defer release()
	return writeWithFence(work, d.inner, i, intent, size, &pacedReader{ctx: work, src: src, global: d.global, account: account}, issue, checkpoint)
}
func (d *limitedDriver) Read(ctx context.Context, i Instance, l Locator, dst io.Writer) (int64, error) {
	work, account, release, err := d.admit(ctx, i.AccountDomain)
	if err != nil {
		return 0, err
	}
	defer release()
	return d.inner.Read(work, i, l, &pacedWriter{ctx: work, dst: dst, global: d.global, account: account})
}

type pacedReader struct {
	ctx     context.Context
	src     io.Reader
	global  *pacer
	account transferPacer
}

func (p *pacedReader) Read(b []byte) (int, error) {
	if err := p.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := p.src.Read(b[:min(len(b), 32<<10)])
	if n > 0 {
		if e := p.global.wait(p.ctx, n); e != nil {
			return 0, e
		}
		if p.account != nil {
			if e := p.account.wait(p.ctx, n); e != nil {
				return 0, e
			}
		}
	}
	return n, err
}

type pacedReadSeeker struct {
	ctx     context.Context
	src     io.ReadSeeker
	global  *pacer
	readErr error
}

func (p *pacedReadSeeker) Read(b []byte) (int, error) {
	if err := p.ctx.Err(); err != nil {
		p.readErr = err
		return 0, err
	}
	n, err := p.src.Read(b[:min(len(b), 32<<10)])
	if n > 0 {
		if e := p.global.wait(p.ctx, n); e != nil {
			p.readErr = e
			return 0, e
		}
	}
	if err != nil && !errors.Is(err, io.EOF) {
		p.readErr = err
	}
	return n, err
}

func (p *pacedReadSeeker) Seek(offset int64, whence int) (int64, error) {
	if err := p.ctx.Err(); err != nil {
		p.readErr = err
		return 0, err
	}
	pos, err := p.src.Seek(offset, whence)
	if err != nil {
		p.readErr = err
	}
	return pos, err
}

type pacedWriter struct {
	ctx     context.Context
	dst     io.Writer
	global  *pacer
	account transferPacer
}

func (p *pacedWriter) Write(b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		n := min(len(b), 32<<10)
		if err := p.global.wait(p.ctx, n); err != nil {
			return total, err
		}
		if err := p.account.wait(p.ctx, n); err != nil {
			return total, err
		}
		written, err := p.dst.Write(b[:n])
		total += written
		b = b[written:]
		if err != nil {
			return total, err
		}
		if written != n {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}
