package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"time"
)

type VerifiedContent struct {
	Size   int64
	SHA256 string
	Body   io.ReadSeeker
}

func streamErr(err error) error {
	var maxBytes *http.MaxBytesError
	if errors.As(err, &maxBytes) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return ErrUnavailable
}

type boundedWriter struct {
	w         io.Writer
	remaining int64
}

func (w *boundedWriter) Write(b []byte) (int, error) {
	if int64(len(b)) > w.remaining {
		return 0, ErrIntegrity
	}
	n, err := w.w.Write(b)
	w.remaining -= int64(n)
	return n, err
}

func stageFromReader(ctx context.Context, dst *stagedFile, src io.Reader, global *pacer, size int64, expectedSHA256 string) error {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(&pacedReader{ctx: ctx, src: src, global: global}, size+1))
	if err != nil {
		if errors.Is(err, ErrIntegrity) {
			return err
		}
		return streamErr(err)
	}
	if n != size || hex.EncodeToString(h.Sum(nil)) != expectedSHA256 {
		return ErrIntegrity
	}
	if _, err = dst.Seek(0, io.SeekStart); err != nil {
		return ErrUnavailable
	}
	return nil
}

// Ingest hashes bounded local staging while streaming before any provider write.
// The staging file is removed on return; retry uses the immutable object's size and digest.
func (s *Service) Ingest(ctx context.Context, p Principal, id, key string, src io.Reader) (Status, error) {
	if contentID(id) {
		return s.ingestContent(ctx, p, id, key, src)
	}
	if !validKey(key) || src == nil {
		return Status{}, ErrInput
	}
	ctx, release, err := s.begin(ctx)
	if err != nil {
		return Status{}, err
	}
	defer release()
	var o Object
	err = s.repo.Transaction(ctx, func(tx Transaction) error {
		var err error
		o, err = s.objectGuard(ctx, tx, p, "storage.objects.upload", id)
		if err != nil {
			return err
		}
		if o.State == "deleted" || o.State == "deleting" {
			return ErrConflict
		}
		return nil
	})
	if err != nil {
		return Status{}, err
	}
	f, err := s.staging.create(o.Size + 1)
	if err != nil {
		return Status{}, err
	}
	defer removeTemporary(f)
	if err = stageFromReader(ctx, f, src, s.bandwidth, o.Size, o.SHA256); err != nil {
		return Status{}, err
	}
	return s.commitStagedIngest(ctx, p, id, o, f)
}

func (s *Service) commitStagedIngest(ctx context.Context, p Principal, id string, o Object, f *stagedFile) (Status, error) {
	marginFloor, err := s.instanceSafetyMarginFloor(ctx)
	if err != nil {
		return Status{}, err
	}
	var job Job
	var replica Replica
	already := false
	err = s.repo.Transaction(ctx, func(tx Transaction) error {
		current, err := s.objectGuard(ctx, tx, p, "storage.objects.upload", id)
		if err != nil {
			return err
		}
		if current.Revision != o.Revision || current.State == "deleting" || current.State == "deleted" {
			return ErrStale
		}
		chosen, exists, err := s.firstIngestReplica(tx, marginFloor, o)
		already = exists
		replica = chosen
		if err != nil || already {
			return err
		}
		replica.State = "writing"
		if err := tx.SaveReplica(replica); err != nil {
			return err
		}
		job = Job{ID: newID(), ObjectID: id, ReplicaID: replica.ID, Intent: replica.Intent, ObjectRevision: replica.ObjectRevision, InstanceRevision: replica.InstanceRevision, CredentialRevision: replica.CredentialRevision, Kind: "ingest", State: "running", Generation: 1, LeaseOwner: newID(), LeaseUntil: s.now().Add(s.cfg.Lease), AvailableAt: s.now(), Attempts: 1}
		return s.queue(tx, job)
	})
	if err != nil {
		return Status{}, err
	}
	if already {
		return s.statusWithAction(ctx, p, id, "storage.objects.upload")
	}
	workCtx, cancel := context.WithTimeout(ctx, s.cfg.Lease)
	defer cancel()
	err = s.writeReplica(workCtx, job, f)
	if err != nil {
		s.observe("ingest", id, job.ID, err)
		cleanupCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		_ = s.failJob(cleanupCtx, job, err)
		return Status{}, err
	}
	return s.statusWithAction(ctx, p, id, "storage.objects.upload")
}

// Download buffers within the configured size/concurrency budget so corrupted
// or replaced remote content cannot partially escape before checksum validation.
func (s *Service) Download(ctx context.Context, p Principal, id string, dst io.Writer) error {
	if dst == nil {
		return ErrInput
	}
	return s.openDownload(ctx, p, id, false, func(c VerifiedContent) error {
		_, err := io.Copy(dst, c.Body)
		return err
	})
}

// OpenDownload stages and verifies the complete object and rechecks current
// authorization before invoking serve with a seekable reader for Range/ETag responses.
func (s *Service) OpenDownload(ctx context.Context, p Principal, id string, serve func(VerifiedContent) error) error {
	return s.openDownload(ctx, p, id, false, serve)
}

// DownloadWithSize reports the verified size before copying the first byte.
func (s *Service) DownloadWithSize(ctx context.Context, p Principal, id string, beforeWrite func(int64), dst io.Writer) error {
	if dst == nil {
		return ErrInput
	}
	return s.OpenDownload(ctx, p, id, func(c VerifiedContent) error {
		if beforeWrite != nil {
			beforeWrite(c.Size)
		}
		_, err := io.Copy(dst, c.Body)
		return err
	})
}

// ReviewDownload uses a separate permission to inspect an unpublished verified
// copy. It never changes publication, references, replica policy or protection,
// and records an audit entry when verified content is released to the reviewer.
func (s *Service) ReviewDownload(ctx context.Context, p Principal, id string, dst io.Writer) error {
	if dst == nil {
		return ErrInput
	}
	return s.OpenReviewDownload(ctx, p, id, func(c VerifiedContent) error {
		_, err := io.Copy(dst, c.Body)
		return err
	})
}

// OpenReviewDownload exposes verified metadata to a delivery adapter after
// recording the review audit and rechecking the current review grant.
func (s *Service) OpenReviewDownload(ctx context.Context, p Principal, id string, serve func(VerifiedContent) error) error {
	return s.openDownload(ctx, p, id, true, serve)
}

// ReviewDownloadWithSize returns the verified byte size after the review audit.
func (s *Service) ReviewDownloadWithSize(ctx context.Context, p Principal, id string, beforeWrite func(int64), dst io.Writer) error {
	if dst == nil {
		return ErrInput
	}
	return s.OpenReviewDownload(ctx, p, id, func(content VerifiedContent) error {
		if beforeWrite != nil {
			beforeWrite(content.Size)
		}
		_, err := io.Copy(dst, content.Body)
		return err
	})
}

func (s *Service) openDownload(ctx context.Context, p Principal, id string, review bool, serve func(VerifiedContent) error) error {
	if serve == nil {
		return ErrInput
	}
	if contentID(id) {
		return s.openContentDownload(ctx, p, id, review, serve)
	}
	return s.openObjectDownload(ctx, p, id, review, review, serve)
}

func (s *Service) openObjectDownload(ctx context.Context, p Principal, id string, review, recordAudit bool, serve func(VerifiedContent) error) error {
	action := "storage.objects.download"
	if review {
		action = "storage.objects.review"
	}
	ctx, release, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer release()
	marginFloor, err := s.instanceSafetyMarginFloor(ctx)
	if err != nil {
		return err
	}
	var o Object
	err = s.repo.Transaction(ctx, func(tx Transaction) error {
		var err error
		o, err = s.objectGuard(ctx, tx, p, action, id)
		if err != nil {
			return err
		}
		st, err := s.status(tx, o, marginFloor)
		if err != nil {
			return err
		}
		if o.State == "deleting" || o.State == "deleted" || st.Healthy == 0 || (!review && !o.Published && !st.CanReference()) {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return err
	}
	f, err := s.readSource(ctx, o, "")
	if err != nil {
		s.observe(action, id, "", err)
		return err
	}
	defer removeTemporary(f)
	err = s.repo.Transaction(ctx, func(tx Transaction) error {
		current, err := s.objectGuard(ctx, tx, p, action, id)
		if err != nil {
			return err
		}
		if current.Revision != o.Revision || current.State == "deleting" || current.State == "deleted" {
			return ErrStale
		}
		if review && recordAudit {
			return s.emitScoped(ctx, tx, p, "storage.object.reviewed", o.ID, current.Revision, "success", current.Protection.Scope)
		}
		return nil
	})
	if err != nil {
		return err
	}
	reader := &pacedReadSeeker{ctx: ctx, src: f, global: s.bandwidth}
	if err := serve(VerifiedContent{Size: o.Size, SHA256: o.SHA256, Body: reader}); err != nil {
		return err
	}
	return reader.readErr
}

func (s *Service) readSource(ctx context.Context, o Object, excluded string) (*stagedFile, error) {
	var replicas []Replica
	err := s.repo.Transaction(ctx, func(tx Transaction) error { var err error; replicas, err = tx.Replicas(o.ID); return err })
	if err != nil {
		return nil, err
	}
	busy := false
	for _, r := range replicas {
		if r.ID == excluded || r.State != "healthy" || r.ObjectRevision != o.Revision || r.VerifiedAt.Before(s.now().Add(-s.cfg.VerificationAge)) {
			continue
		}
		var instance Instance
		err = s.repo.Transaction(ctx, func(tx Transaction) error {
			current, err := tx.Object(o.ID)
			if err != nil {
				return err
			}
			if current.Revision != o.Revision || current.State == "deleting" || current.State == "deleted" {
				return ErrStale
			}
			instance, err = tx.Instance(r.InstanceID)
			if err != nil {
				return err
			}
			if !instance.Allows(o.Protection, s.now()) || instance.CredentialRevision != r.CredentialRevision {
				return ErrDenied
			}
			return nil
		})
		if err != nil {
			continue
		}
		f, err := s.readRemote(ctx, o, instance, r.Remote)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			if errors.Is(err, ErrIntegrity) || errors.Is(err, ErrNotFound) {
				_ = s.markCorrupt(ctx, o, r)
			}
			busy = busy || errors.Is(err, errAccountTransferBusy)
			continue
		}
		err = s.repo.Transaction(ctx, func(tx Transaction) error {
			i, err := tx.Instance(instance.ID)
			if err != nil {
				return err
			}
			if i.Revision != instance.Revision || i.CredentialRevision != instance.CredentialRevision || !i.Allows(o.Protection, s.now()) {
				return ErrStale
			}
			return nil
		})
		if err != nil {
			removeTemporary(f)
			continue
		}
		return f, nil
	}
	if busy {
		return nil, errAccountTransferBusy
	}
	return nil, ErrUnavailable
}

type transferHeartbeatKey struct{}

// WithTransferHeartbeat registers a progress callback on ctx that storage
// invokes as chunks are read from upstream providers during staging.
func WithTransferHeartbeat(ctx context.Context, fn func()) context.Context {
	if fn == nil {
		return ctx
	}
	if prev, ok := ctx.Value(transferHeartbeatKey{}).(func()); ok && prev != nil {
		next := fn
		fn = func() {
			prev()
			next()
		}
	}
	return context.WithValue(ctx, transferHeartbeatKey{}, fn)
}

// TransferHeartbeat returns the transfer progress callback attached to ctx, if any.
func TransferHeartbeat(ctx context.Context) func() {
	if ctx == nil {
		return nil
	}
	fn, _ := ctx.Value(transferHeartbeatKey{}).(func())
	return fn
}

type heartbeatWriter struct {
	dst io.Writer
	fn  func()
}

func (w *heartbeatWriter) Write(p []byte) (int, error) {
	if len(p) > 0 && w.fn != nil {
		w.fn()
	}
	return w.dst.Write(p)
}

func (s *Service) readRemote(ctx context.Context, o Object, i Instance, remote Locator) (*stagedFile, error) {
	driver, err := s.resolver.Resolve(ctx, i)
	if err != nil {
		return nil, err
	}
	f, err := s.staging.create(o.Size + 1)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	w := &boundedWriter{w: io.MultiWriter(f, h), remaining: o.Size}
	var sink io.Writer = w
	if o.Protection.Class == "restricted" {
		c, e := s.cfg.ContentKeys.open(o)
		if e != nil {
			removeTemporary(f)
			return nil, e
		}
		sink = &decryptedWriter{contentCipher: c, dst: w}
	}
	if hb, ok := ctx.Value(transferHeartbeatKey{}).(func()); ok && hb != nil {
		sink = &heartbeatWriter{dst: sink, fn: hb}
	}
	n, err := driver.Read(ctx, i, remote, sink)
	if err == nil && (n != o.storedBytes() || w.remaining != 0 || hex.EncodeToString(h.Sum(nil)) != o.SHA256) {
		err = ErrIntegrity
	}
	if err == nil {
		if _, seekErr := f.Seek(0, io.SeekStart); seekErr != nil {
			err = ErrUnavailable
		}
	}
	if err != nil {
		removeTemporary(f)
		return nil, err
	}
	return f, nil
}
func (s *Service) markCorrupt(ctx context.Context, o Object, r Replica) error {
	return s.repo.Transaction(ctx, func(tx Transaction) error {
		if err := tx.Lock("object:" + o.ID); err != nil {
			return err
		}
		object, err := tx.Object(o.ID)
		if err != nil {
			return err
		}
		replicas, err := tx.Replicas(o.ID)
		if err != nil {
			return err
		}
		current, err := findReplica(replicas, r.ID)
		if err != nil {
			return err
		}
		if current.Remote != r.Remote || (current.State != "healthy" && current.State != "checking") {
			return ErrStale
		}
		current.State = "corrupt"
		if err := tx.SaveReplica(current); err != nil {
			return err
		}
		return s.emitScoped(ctx, tx, Principal{}, "storage.replica.corrupt", object.ID, object.Revision, "failed", object.Protection.Scope)
	})
}

func (s *Service) jobState(ctx context.Context, tx Transaction, expected Job, allowCleanup bool) (Object, Replica, Instance, Job, error) {
	if err := tx.Lock("object:" + expected.ObjectID); err != nil {
		return Object{}, Replica{}, Instance{}, Job{}, err
	}
	o, err := tx.Object(expected.ObjectID)
	if err != nil {
		return o, Replica{}, Instance{}, Job{}, err
	}
	replicas, err := tx.Replicas(o.ID)
	if err != nil {
		return o, Replica{}, Instance{}, Job{}, err
	}
	r, err := findReplica(replicas, expected.ReplicaID)
	if err != nil {
		return o, r, Instance{}, Job{}, err
	}
	i, err := tx.Instance(r.InstanceID)
	if err != nil {
		return o, r, i, Job{}, err
	}
	j, err := tx.Job(expected.ID)
	if err != nil {
		return o, r, i, j, err
	}
	if j.State != "running" || j.Generation != expected.Generation || j.LeaseOwner != expected.LeaseOwner || !j.LeaseUntil.After(s.now()) {
		return o, r, i, j, ErrStale
	}
	if expected.Intent != r.Intent || expected.ObjectRevision != r.ObjectRevision || expected.CredentialRevision != r.CredentialRevision || expected.InstanceRevision != r.InstanceRevision {
		return o, r, i, j, ErrStale
	}
	if !i.Authorized || !i.ExpiresAt.After(s.now()) || i.State == "revoked" || i.CredentialRevision != r.CredentialRevision {
		return o, r, i, j, ErrDenied
	}
	if !allowCleanup && (o.State == "deleting" || o.State == "deleted" || r.ObjectRevision != o.Revision || r.State == "cleanup" || r.State == "deleted" || !i.Allows(o.Protection, s.now()) || i.Revision != r.InstanceRevision) {
		return o, r, i, j, ErrStale
	}
	if !allowCleanup && (j.Kind == "ingest" || j.Kind == "replicate") && i.ContributionControl != nil && (i.ContributionControl.State != "active" || !i.ContributionControl.Until.After(s.now())) {
		return o, r, i, j, ErrStale
	}
	if allowCleanup {
		active, err := tx.ActiveWrites(r.ID, s.now())
		if err != nil {
			return o, r, i, j, err
		}
		if active {
			return o, r, i, j, ErrConflict
		}
	}
	return o, r, i, j, nil
}
func (s *Service) snapshotJob(ctx context.Context, j Job, cleanup bool) (Object, Replica, Instance, error) {
	var o Object
	var r Replica
	var i Instance
	err := s.repo.Transaction(ctx, func(tx Transaction) error {
		var err error
		o, r, i, _, err = s.jobState(ctx, tx, j, cleanup)
		return err
	})
	return o, r, i, err
}

type jobFinalizedError struct {
	err error
}

func (e jobFinalizedError) Error() string { return e.err.Error() }
func (e jobFinalizedError) Unwrap() error { return e.err }

func (s *Service) writeReplica(ctx context.Context, j Job, src io.Reader) error {
	o, r, i, err := s.snapshotJob(ctx, j, false)
	if err != nil {
		return err
	}
	driver, err := s.resolver.Resolve(ctx, i)
	if err != nil {
		return err
	}
	// A retry first reconciles the exact persisted intent. It never blindly starts
	// another remote upload after an ambiguous response or process death.
	if r.IssuedWrite || r.Remote.ID != "" {
		remote, err := driver.Find(ctx, i, r.Intent, r.Remote)
		if err == nil {
			f, err := s.readRemote(ctx, o, i, remote)
			if err != nil {
				return ErrUnknown
			}
			removeTemporary(f)
			return s.complete(ctx, j, remote)
		}
		if !errors.Is(err, ErrNotFound) {
			return ErrUnknown
		}
		if r.IssuedWrite {
			return ErrUnknown
		}
	}
	if src == nil {
		return ErrNotFound
	}
	marginFloor, err := s.instanceSafetyMarginFloor(ctx)
	if err != nil {
		return err
	}
	issue := func() error {
		capacityRejected := false
		txErr := s.repo.Transaction(ctx, func(tx Transaction) error {
			obj, current, inst, jobRow, err := s.jobState(ctx, tx, j, false)
			if err != nil {
				return err
			}
			if current.IssuedWrite {
				return ErrUnknown
			}
			effectiveInst := applySafetyMarginFloor(inst, marginFloor)
			if current.Reserved {
				effectiveInst.Reserved = max(0, effectiveInst.Reserved-obj.storedBytes())
			}
			if !effectiveInst.CanWrite(obj.Protection, obj.storedBytes(), s.now()) {
				// No remote upload has been issued yet: release the stale reservation
				// and retire this unissued replica/job atomically so placement or the
				// verified single-COS publish exception is not blocked by a dead hold.
				if current.Reserved {
					inst.Reserved = max(0, inst.Reserved-obj.storedBytes())
					if err := tx.SaveInstance(inst); err != nil {
						return err
					}
					current.Reserved = false
				}
				current.State = "deleted"
				if err := tx.SaveReplica(current); err != nil {
					return err
				}
				jobRow.State = "done"
				jobRow.CompletedAt = s.now()
				jobRow.ErrorCode = "capacity"
				if err := tx.SaveJob(jobRow); err != nil {
					return err
				}
				capacityRejected = true
				return nil
			}
			current.IssuedWrite = true
			current.State = "writing"
			return tx.SaveReplica(current)
		})
		if txErr != nil {
			return txErr
		}
		if capacityRejected {
			return jobFinalizedError{err: ErrCapacity}
		}
		return nil
	}
	checkpoint := func(remote Locator) error {
		if remote.ID == "" || len(remote.ID) > 2048 || len(remote.Revision) > 512 {
			return ErrInput
		}
		return s.repo.Transaction(ctx, func(tx Transaction) error {
			_, current, _, _, err := s.jobState(ctx, tx, j, false)
			if err != nil {
				return err
			}
			current.Remote = remote
			current.State = "writing"
			return tx.SaveReplica(current)
		})
	}
	if o.Protection.Class == "restricted" {
		c, err := s.cfg.ContentKeys.open(o)
		if err != nil {
			return err
		}
		src = &encryptedReader{contentCipher: c, src: src}
	}
	remote, err := writeWithFence(ctx, driver, i, r.Intent, o.storedBytes(), src, issue, checkpoint)
	if err != nil {
		return err
	}
	if _, _, _, err = s.snapshotJob(ctx, j, false); err != nil {
		return err
	}
	f, err := s.readRemote(ctx, o, i, remote)
	if err != nil {
		return err
	}
	removeTemporary(f)
	return s.complete(ctx, j, remote)
}
func writeWithFence(ctx context.Context, driver Driver, i Instance, intent string, size int64, src io.Reader, issue func() error, checkpoint func(Locator) error) (Locator, error) {
	if writer, ok := driver.(FencedWriter); ok {
		return writer.WriteWithFence(ctx, i, intent, size, src, issue, checkpoint)
	}
	if err := issue(); err != nil {
		return Locator{}, err
	}
	return driver.Write(ctx, i, intent, size, src, checkpoint)
}

func (s *Service) complete(ctx context.Context, j Job, remote Locator) error {
	return s.repo.Transaction(ctx, func(tx Transaction) error {
		o, r, i, current, err := s.jobState(ctx, tx, j, false)
		if err != nil {
			return err
		}
		if remote.ID == "" {
			return ErrInput
		}
		r.Remote = remote
		r.State = "healthy"
		r.VerifiedAt = s.now()
		if r.Reserved {
			i.Reserved -= r.Size
			r.Reserved = false
			i.Used += r.Size
			r.Accounted = true
			if i.IsFallback() {
				i.ProviderFree = i.FallbackLimit - i.Used
			} else if i.ProviderFree >= r.Size {
				i.ProviderFree -= r.Size
			} else {
				i.ProviderFree = 0
			}
		}
		if err := tx.SaveInstance(i); err != nil {
			return err
		}
		if err := tx.SaveReplica(r); err != nil {
			return err
		}
		current.State = "done"
		current.CompletedAt = s.now()
		if err := tx.SaveJob(current); err != nil {
			return err
		}
		if err := s.scheduleHeld(tx, o); err != nil {
			return err
		}
		return s.emitScoped(ctx, tx, Principal{}, "storage.replica.verified", o.ID, o.Revision, "success", o.Protection.Scope)
	})
}

// RunOne claims a durable lease and executes one bounded operation. No in-memory
// queue is required to resume after a worker restart.
func (s *Service) RunOne(ctx context.Context, worker string) (bool, error) {
	if !validID(worker) {
		return false, ErrInput
	}
	ctx, release, err := s.begin(ctx)
	if err != nil {
		return false, err
	}
	defer release()
	j, err := s.repo.Claim(ctx, worker, s.now(), s.cfg.Lease)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	workCtx, cancel := context.WithTimeout(context.WithValue(ctx, backgroundTransferKey{}, true), s.cfg.Lease)
	defer cancel()
	switch j.Kind {
	case "replicate":
		var o Object
		o, _, _, err = s.snapshotJob(workCtx, j, false)
		if err == nil {
			var f *stagedFile
			f, err = s.readSource(workCtx, o, j.ReplicaID)
			if err == nil {
				err = s.writeReplica(workCtx, j, f)
				removeTemporary(f)
			}
		}
	case "ingest":
		err = s.writeReplica(workCtx, j, nil)
	case "verify":
		var o Object
		var r Replica
		var i Instance
		o, r, i, err = s.snapshotJob(workCtx, j, false)
		if err == nil {
			var f *stagedFile
			f, err = s.readRemote(workCtx, o, i, r.Remote)
			if err == nil {
				removeTemporary(f)
				err = s.complete(workCtx, j, r.Remote)
			} else if errors.Is(err, ErrIntegrity) || errors.Is(err, ErrNotFound) {
				_ = s.markCorrupt(workCtx, o, r)
			}
		}
	case "delete":
		err = s.deleteReplica(workCtx, j)
	default:
		err = ErrInput
	}
	if err != nil {
		var finalized jobFinalizedError
		if errors.As(err, &finalized) {
			s.observe("job_"+j.Kind, j.ObjectID, j.ID, finalized.err)
			return true, finalized.err
		}
		s.observe("job_"+j.Kind, j.ObjectID, j.ID, err)
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if recordErr := s.failJob(cleanupCtx, j, err); recordErr != nil {
			return true, recordErr
		}
	}
	return true, err
}
func (s *Service) failJob(ctx context.Context, expected Job, cause error) error {
	return s.repo.Transaction(ctx, func(tx Transaction) error {
		if err := tx.Lock("object:" + expected.ObjectID); err != nil {
			return err
		}
		j, err := tx.Job(expected.ID)
		if err != nil {
			return err
		}
		if j.Generation != expected.Generation || j.LeaseOwner != expected.LeaseOwner || j.State != "running" {
			return ErrStale
		}
		// An ingest has no durable source to retry. If the provider has not
		// received an upload, release the reservation so the caller can resubmit.
		if j.Kind == "ingest" {
			copies, err := tx.Replicas(j.ObjectID)
			if err != nil {
				return err
			}
			r, err := findReplica(copies, j.ReplicaID)
			if err != nil {
				return err
			}
			if r.Intent == j.Intent && r.Reserved && !r.Accounted && !r.IssuedWrite && r.Remote.ID == "" && r.State == "writing" {
				i, err := tx.Instance(r.InstanceID)
				if err != nil {
					return err
				}
				i.Reserved -= r.Size
				r.Reserved = false
				r.State = "deleted"
				if err = tx.SaveInstance(i); err != nil {
					return err
				}
				if err = tx.SaveReplica(r); err != nil {
					return err
				}
				j.State = "done"
				j.CompletedAt = s.now()
				j.ErrorCode = errorCode(cause)
				return tx.SaveJob(j)
			}
		}
		j.ErrorCode = errorCode(cause)
		j.State = "pending"
		if errors.Is(cause, errAccountTransferBusy) {
			// Contention did not consume a provider attempt. Leave the job
			// eligible and let the claiming executor apply its error backoff.
			j.Attempts = max(0, j.Attempts-1)
			j.AvailableAt = s.now()
			return tx.SaveJob(j)
		}
		j.AvailableAt = s.now().Add(time.Duration(min(j.Attempts, 60)) * 5 * time.Second)
		if j.Attempts >= s.cfg.MaxAttempts || errors.Is(cause, ErrDenied) {
			j.State = "blocked"
		}
		// A newer object/instance/intent already superseded this operation. It
		// cannot succeed by retrying and must not remain an actionable blockage.
		if errors.Is(cause, ErrStale) {
			j.State = "done"
			j.CompletedAt = s.now()
		}
		return tx.SaveJob(j)
	})
}
func (s *Service) deleteReplica(ctx context.Context, j Job) error {
	_, r, i, err := s.snapshotJob(ctx, j, true)
	if err != nil {
		return err
	}
	driver, err := s.resolver.Resolve(ctx, i)
	if err != nil {
		return err
	}
	if r.IssuedWrite || r.Remote.ID != "" {
		remote, err := driver.Find(ctx, i, r.Intent, r.Remote)
		if err == nil {
			if _, _, _, err = s.snapshotJob(ctx, j, true); err != nil {
				return err
			}
			if err = driver.Remove(ctx, i, remote); err != nil {
				return err
			}
		}
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		if errors.Is(err, ErrNotFound) && r.IssuedWrite && r.Remote.ID == "" {
			return ErrUnknown
		}
		// Remove's success must mean permanent absence, not a recycle-bin move.
		if _, checkErr := driver.Find(ctx, i, r.Intent, r.Remote); !errors.Is(checkErr, ErrNotFound) {
			if checkErr == nil {
				return ErrUnknown
			}
			return checkErr
		}
	}
	return s.repo.Transaction(ctx, func(tx Transaction) error {
		o, r, i, current, err := s.jobState(ctx, tx, j, true)
		if err != nil {
			return err
		}
		if r.Reserved {
			i.Reserved -= r.Size
			r.Reserved = false
		}
		if r.Accounted {
			i.Used -= r.Size
			if i.IsFallback() {
				i.ProviderFree = i.FallbackLimit - i.Used
			}
			r.Accounted = false
		}
		r.State = "deleted"
		// Capacity increases only after a fresh provider sample, never on optimistic delete.
		if err := tx.SaveInstance(i); err != nil {
			return err
		}
		if err := tx.SaveReplica(r); err != nil {
			return err
		}
		current.State = "done"
		current.CompletedAt = s.now()
		if err := tx.SaveJob(current); err != nil {
			return err
		}
		if o.State == "deleting" {
			replicas, err := tx.Replicas(o.ID)
			if err != nil {
				return err
			}
			done := true
			for _, copy := range replicas {
				if copy.State != "deleted" {
					done = false
				}
			}
			if done {
				o.State = "deleted"
				if err := tx.SaveObject(o); err != nil {
					return err
				}
			}
		}
		return s.emitScoped(ctx, tx, Principal{}, "storage.replica.deleted", o.ID, o.Revision, "success", o.Protection.Scope)
	})
}
