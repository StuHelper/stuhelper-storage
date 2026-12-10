// Package postgres implements the storage-owned transactional ledger.
package postgres

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/StuHelper/stuhelper-platform/migrate"
	"github.com/StuHelper/stuhelper-platform/outbox"
	storage "github.com/StuHelper/stuhelper-storage"
	"github.com/StuHelper/stuhelper-storage/postgres/internal/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Migrate applies the embedded goose migrations for the storage schema.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	return migrate.Up(ctx, pool, migrate.Options{
		Schema: "storage",
		FS:     migrationsFS,
		Dir:    "migrations",
	})
}

type Repository struct {
	Pool     *pgxpool.Pool
	Observer storage.Observer
}

// Migrate applies the embedded goose migrations for the storage schema using r.Pool.
func (r *Repository) Migrate(ctx context.Context) error {
	return Migrate(ctx, r.Pool)
}

var storageOutbox = mustOutbox("storage")

func mustOutbox(schema string) *outbox.Queue {
	q, err := outbox.New(schema)
	if err != nil {
		panic(err)
	}
	return q
}

// Outbox returns the shared platform outbox queue bound to the storage schema.
func (r *Repository) Outbox() *outbox.Queue {
	return storageOutbox
}

type transaction struct {
	tx  pgx.Tx
	q   *db.Queries
	ctx context.Context
	obs storage.Observer
}

func ts(v time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: v.UTC(), Valid: true}
}

func optTS(v time.Time) pgtype.Timestamptz {
	if v.IsZero() {
		return pgtype.Timestamptz{}
	}
	return pgtype.Timestamptz{Time: v.UTC(), Valid: true}
}

func decodeJSON[T any](obs storage.Observer, op string, raw []byte) (T, error) {
	var out T
	if json.Unmarshal(raw, &out) != nil {
		storage.EmitDiagnostic(obs, storage.Diagnostic{Component: "postgres", Operation: op, Category: "decode_failed"})
		return out, storage.ErrUnavailable
	}
	return out, nil
}

func decodeSlice[T any](obs storage.Observer, op string, rows [][]byte) ([]T, error) {
	out := make([]T, 0, len(rows))
	for _, raw := range rows {
		item, err := decodeJSON[T](obs, op, raw)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}

func marshalJSON(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, storage.ErrInput
	}
	return b, nil
}

func observeDB(obs storage.Observer, op string, err error) error {
	if err == nil || errors.Is(err, pgx.ErrNoRows) {
		return safe(err)
	}
	category := "db_unavailable"
	var pg *pgconn.PgError
	switch {
	case errors.As(err, &pg) && len(pg.Code) == 5:
		category = "sqlstate_" + pg.Code
	case errors.Is(err, context.DeadlineExceeded):
		category = "deadline_exceeded"
	case errors.Is(err, context.Canceled):
		category = "canceled"
	}
	storage.EmitDiagnostic(obs, storage.Diagnostic{Component: "postgres", Operation: op, Category: category})
	return safe(err)
}

func (r *Repository) safe(op string, err error) error  { return observeDB(r.Observer, op, err) }
func (t *transaction) safe(op string, err error) error { return observeDB(t.obs, op, err) }

func safe(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return storage.ErrNotFound
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23514":
			if pg.ConstraintName == "custody_term_policy_limit" {
				return storage.ErrInput
			}
		case "23505", "40001", "40P01":
			return storage.ErrConflict
		case "P5S01":
			return storage.ErrRestrictedUnavailable
		}
	}
	return storage.ErrUnavailable
}

func (r *Repository) Transaction(ctx context.Context, f func(storage.Transaction) error) error {
	tx, err := r.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return r.safe("tx_begin", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = f(&transaction{tx: tx, q: db.New(tx), ctx: ctx, obs: r.Observer}); err != nil {
		return err
	}
	return r.safe("tx_commit", tx.Commit(ctx))
}

func (r *Repository) ReadTransaction(ctx context.Context, f func(storage.Transaction) error) error {
	tx, err := r.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return r.safe("read_begin", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = f(&transaction{tx: tx, q: db.New(tx), ctx: ctx, obs: r.Observer}); err != nil {
		return err
	}
	return r.safe("read_commit", tx.Commit(ctx))
}

func (t *transaction) Lock(key string) error {
	return t.safe("advisory_lock", t.q.AcquireAdvisoryLock(t.ctx, "stuhelper-storage:"+key))
}

func (t *transaction) JobSnapshot(id string) (storage.Job, error) {
	raw, err := t.q.GetJobSnapshot(t.ctx, id)
	if err != nil {
		return storage.Job{}, t.safe("read", err)
	}
	return decodeJSON[storage.Job](t.obs, "read_decode", raw)
}

func (t *transaction) InstanceReplicas(id string) (int64, error) {
	count, err := t.q.CountInstanceReplicas(t.ctx, id)
	return count, t.safe("instance_replicas", err)
}

func (t *transaction) HeldReservationBytes(id string) (int64, error) {
	n, err := t.q.SumHeldReservationBytes(t.ctx, id)
	return n, t.safe("held_capacity", err)
}

func (t *transaction) ActiveWrites(replicaID string, now time.Time) (bool, error) {
	active, err := t.q.HasActiveWrites(t.ctx, db.HasActiveWritesParams{Column1: replicaID, LeaseUntil: ts(now)})
	return active, t.safe("active_writes", err)
}

type instanceRecord struct {
	Draining bool `json:"closure_draining,omitempty"`
	storage.Instance
	QuotaObservation storage.QuotaObservation `json:"quota_observation,omitzero"`
}

func (r instanceRecord) instance() storage.Instance {
	r.Instance.ClosureDraining = r.Draining
	r.Instance.QuotaObservation = r.QuotaObservation
	return r.Instance
}

func decodeInstances(obs storage.Observer, rows [][]byte) ([]storage.Instance, error) {
	items, err := decodeSlice[instanceRecord](obs, "list_decode", rows)
	if err != nil {
		return nil, err
	}
	result := make([]storage.Instance, 0, len(items))
	for _, row := range items {
		result = append(result, row.instance())
	}
	return result, nil
}

func (t *transaction) Instance(id string) (storage.Instance, error) {
	raw, err := t.q.GetInstanceForUpdate(t.ctx, id)
	if err != nil {
		return storage.Instance{}, t.safe("read", err)
	}
	row, err := decodeJSON[instanceRecord](t.obs, "read_decode", raw)
	return row.instance(), err
}

func (t *transaction) InstanceSnapshot(id string) (storage.Instance, error) {
	raw, err := t.q.GetInstanceSnapshot(t.ctx, id)
	if err != nil {
		return storage.Instance{}, t.safe("read", err)
	}
	row, err := decodeJSON[instanceRecord](t.obs, "read_decode", raw)
	return row.instance(), err
}

func (t *transaction) InstanceSnapshots(ids []string) ([]storage.Instance, error) {
	rows, err := t.q.ListInstanceSnapshots(t.ctx, ids)
	if err != nil {
		return nil, t.safe("list", err)
	}
	return decodeInstances(t.obs, rows)
}

func (t *transaction) ContributionCandidates(owner string, now time.Time, limit int, after string) ([]storage.Instance, error) {
	rows, err := t.q.ListContributionCandidates(t.ctx, db.ListContributionCandidatesParams{
		ID:      after,
		Column2: owner,
		Column3: ts(now),
		Limit:   int32(limit),
	})
	if err != nil {
		return nil, t.safe("list", err)
	}
	return decodeInstances(t.obs, rows)
}

func (t *transaction) ContributionAdmissionPolicy() (storage.ContributionAdmissionPolicy, error) {
	raw, err := t.q.GetContributionAdmissionPolicy(t.ctx)
	if err != nil {
		return storage.ContributionAdmissionPolicy{}, t.safe("read", err)
	}
	return decodeJSON[storage.ContributionAdmissionPolicy](t.obs, "read_decode", raw)
}

func (t *transaction) SaveContributionAdmissionPolicy(policy storage.ContributionAdmissionPolicy) error {
	b, err := marshalJSON(policy)
	if err != nil {
		return err
	}
	return t.safe("save", t.q.SaveContributionAdmissionPolicy(t.ctx, b))
}

func (t *transaction) Instances(limit int, after string) ([]storage.Instance, error) {
	rows, err := t.q.ListInstances(t.ctx, db.ListInstancesParams{ID: after, Limit: int32(limit)})
	if err != nil {
		return nil, t.safe("list", err)
	}
	return decodeInstances(t.obs, rows)
}

func (t *transaction) FallbackAlertPercent(id string) (int, error) {
	percent, err := t.q.GetFallbackAlertPercent(t.ctx, id)
	return int(percent), t.safe("read_fallback_alert", err)
}

func (t *transaction) SaveFallbackAlert(id string, revision int64, percent int) error {
	// The caller holds the instance row lock. Both the immutable revision and
	// the legacy projection become visible together on commit.
	if err := t.q.InsertFallbackAlertRevision(t.ctx, db.InsertFallbackAlertRevisionParams{
		InstanceID:   id,
		Revision:     revision,
		AlertPercent: int32(percent),
	}); err != nil {
		return t.safe("append_fallback_alert", err)
	}
	count, err := t.q.ProjectFallbackAlert(t.ctx, db.ProjectFallbackAlertParams{
		ID:      id,
		Column2: revision,
		Column3: int32(percent),
	})
	if err != nil {
		return t.safe("project_fallback_alert", err)
	}
	if count != 1 {
		return storage.ErrConflict
	}
	return nil
}

func (t *transaction) SaveInstance(v storage.Instance) error {
	row := instanceRecord{Instance: v, QuotaObservation: v.QuotaObservation}
	b, err := marshalJSON(row)
	if err != nil {
		return err
	}
	return t.safe("save", t.q.SaveInstance(t.ctx, db.SaveInstanceParams{
		ID:            v.ID,
		AccountDomain: v.AccountDomain,
		Data:          b,
	}))
}

func (t *transaction) DeleteRevokedInstance(id string) error {
	busy, err := t.q.IsInstanceBusy(t.ctx, id)
	if err != nil {
		return safe(err)
	}
	if busy {
		return storage.ErrConflict
	}
	if err := t.q.DeleteDoneJobsForInstance(t.ctx, id); err != nil {
		return safe(err)
	}
	if err := t.q.DeleteDeletedReplicasForInstance(t.ctx, id); err != nil {
		return safe(err)
	}
	rows, err := t.q.DeleteRevokedInstanceRow(t.ctx, id)
	if err != nil {
		return safe(err)
	}
	if rows == 0 {
		return storage.ErrConflict
	}
	return nil
}

func (t *transaction) Object(id string) (storage.Object, error) {
	raw, err := t.q.GetObjectForUpdate(t.ctx, id)
	if err != nil {
		return storage.Object{}, t.safe("read", err)
	}
	return decodeJSON[storage.Object](t.obs, "read_decode", raw)
}

func (t *transaction) ObjectSnapshot(id string) (storage.Object, error) {
	raw, err := t.q.GetObjectSnapshot(t.ctx, id)
	if err != nil {
		return storage.Object{}, t.safe("read", err)
	}
	return decodeJSON[storage.Object](t.obs, "read_decode", raw)
}

func (t *transaction) Objects(limit int, after string) ([]storage.Object, error) {
	rows, err := t.q.ListObjects(t.ctx, db.ListObjectsParams{ID: after, Limit: int32(limit)})
	if err != nil {
		return nil, t.safe("list", err)
	}
	return decodeSlice[storage.Object](t.obs, "list_decode", rows)
}

func (t *transaction) ActiveObjects(limit int, after string) ([]storage.Object, error) {
	rows, err := t.q.ListActiveObjects(t.ctx, db.ListActiveObjectsParams{ID: after, Limit: int32(limit)})
	if err != nil {
		return nil, t.safe("list", err)
	}
	return decodeSlice[storage.Object](t.obs, "list_decode", rows)
}

func (t *transaction) SaveObject(v storage.Object) error {
	b, err := marshalJSON(v)
	if err != nil {
		return err
	}
	return t.safe("save", t.q.SaveObject(t.ctx, db.SaveObjectParams{ID: v.ID, Data: b}))
}

func (t *transaction) Replicas(id string) ([]storage.Replica, error) {
	rows, err := t.q.ListReplicasByObject(t.ctx, id)
	if err != nil {
		return nil, t.safe("list", err)
	}
	return decodeSlice[storage.Replica](t.obs, "list_decode", rows)
}

func (t *transaction) ReplicasByObjects(ids []string) (map[string][]storage.Replica, error) {
	out := make(map[string][]storage.Replica, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := t.q.ListReplicasByObjects(t.ctx, ids)
	if err != nil {
		return nil, t.safe("list", err)
	}
	items, err := decodeSlice[storage.Replica](t.obs, "list_decode", rows)
	if err != nil {
		return nil, err
	}
	for _, r := range items {
		out[r.ObjectID] = append(out[r.ObjectID], r)
	}
	return out, nil
}

func (t *transaction) SaveReplica(v storage.Replica) error {
	b, err := marshalJSON(v)
	if err != nil {
		return err
	}
	return t.safe("save", t.q.SaveReplica(t.ctx, db.SaveReplicaParams{
		ID:         v.ID,
		ObjectID:   v.ObjectID,
		InstanceID: v.InstanceID,
		Data:       b,
	}))
}

func (t *transaction) Job(id string) (storage.Job, error) {
	raw, err := t.q.GetJobForUpdate(t.ctx, id)
	if err != nil {
		return storage.Job{}, t.safe("read", err)
	}
	return decodeJSON[storage.Job](t.obs, "read_decode", raw)
}

func (t *transaction) SaveJob(v storage.Job) error {
	b, err := marshalJSON(v)
	if err != nil {
		return err
	}
	var completedAt pgtype.Timestamptz
	if v.State == "done" && !v.CompletedAt.IsZero() {
		completedAt = ts(v.CompletedAt)
	}
	return t.safe("save", t.q.SaveJob(t.ctx, db.SaveJobParams{
		ID:          v.ID,
		ObjectID:    v.ObjectID,
		State:       v.State,
		AvailableAt: ts(v.AvailableAt),
		LeaseUntil:  ts(v.LeaseUntil),
		Data:        b,
		CompletedAt: completedAt,
	}))
}

func (t *transaction) OutstandingJobs(exclude string, limit int) (int, error) {
	count, err := t.q.CountOutstandingJobs(t.ctx, db.CountOutstandingJobsParams{ID: exclude, Limit: int32(limit)})
	return int(count), t.safe("outstanding_jobs", err)
}

func (t *transaction) JobTotals() (storage.JobTotals, error) {
	row, err := t.q.GetJobTotals(t.ctx)
	return storage.JobTotals{
		Pending: row.PendingCount,
		Running: row.RunningCount,
		Blocked: row.BlockedCount,
	}, t.safe("job_totals", err)
}

func (t *transaction) FailedJobs(limit int, after string) ([]storage.Job, error) {
	return t.FailedJobsFiltered(limit, after, "", "", "")
}

func (t *transaction) FailedJobsFiltered(limit int, after, state, kind, errorCode string) ([]storage.Job, error) {
	rows, err := t.q.ListFailedJobsFiltered(t.ctx, db.ListFailedJobsFilteredParams{
		ID:      after,
		Column2: state,
		Column3: kind,
		Column4: errorCode,
		Limit:   int32(limit),
	})
	if err != nil {
		return nil, t.safe("list", err)
	}
	return decodeSlice[storage.Job](t.obs, "list_decode", rows)
}

func (t *transaction) Idempotency(key string) (storage.Idempotency, error) {
	raw, err := t.q.GetIdempotencyForUpdate(t.ctx, key)
	if err != nil {
		return storage.Idempotency{}, t.safe("read", err)
	}
	return decodeJSON[storage.Idempotency](t.obs, "read_decode", raw)
}

func (t *transaction) SaveIdempotency(v storage.Idempotency) error {
	b, err := marshalJSON(v)
	if err != nil {
		return err
	}
	return t.safe("save", t.q.SaveIdempotency(t.ctx, db.SaveIdempotencyParams{
		Key:       v.Key,
		ExpiresAt: optTS(v.ExpiresAt),
		Data:      b,
	}))
}

func (t *transaction) PurgeRetention(cutoffs storage.RetentionCutoffs, limit int) (storage.RetentionResult, error) {
	var out storage.RetentionResult
	n, err := t.q.PurgeExpiredIdempotency(t.ctx, db.PurgeExpiredIdempotencyParams{
		ExpiresAt: ts(cutoffs.IdempotencyBefore),
		Limit:     int32(limit),
	})
	if err != nil {
		return out, safe(err)
	}
	out.Idempotency = int(n)

	n, err = t.q.PurgeDeliveredOutbox(t.ctx, db.PurgeDeliveredOutboxParams{
		Column1: ts(cutoffs.DeliveredOutboxBefore),
		Column2: int32(limit),
	})
	if err != nil {
		return out, safe(err)
	}
	out.DeliveredOutbox = int(n)

	n, err = t.q.PurgeCompletedJobs(t.ctx, db.PurgeCompletedJobsParams{
		CompletedAt: ts(cutoffs.CompletedJobsBefore),
		Limit:       int32(limit),
	})
	if err != nil {
		return out, safe(err)
	}
	out.CompletedJobs = int(n)

	orphans, err := t.q.PurgeOrphanCustodyOperations(t.ctx, db.PurgeOrphanCustodyOperationsParams{
		OrphanPurgeAfter: ts(cutoffs.IdempotencyBefore),
		Limit:            int32(limit),
	})
	if err != nil {
		return out, safe(err)
	}
	remaining := limit - int(orphans)
	if remaining < 0 {
		remaining = 0
	}
	completed, err := t.q.PurgeCompletedCustodyOperations(t.ctx, db.PurgeCompletedCustodyOperationsParams{
		CompletedAt: ts(cutoffs.CompletedCustodyBefore),
		Limit:       int32(remaining),
	})
	if err != nil {
		return out, safe(err)
	}
	out.CustodyOperations = int(orphans + completed)
	return out, nil
}

func (t *transaction) Event(v storage.Event) error {
	v.SpecVersion = "1.0"
	v.Source = "stuhelper://storage"
	v.Subject = "object/" + v.ObjectID
	if strings.HasPrefix(v.Type, "storage.custody.") {
		v.Subject = "custody/" + v.ObjectID
	}
	if strings.HasPrefix(v.Type, "storage.instance.") {
		v.Subject = "instance/" + v.ObjectID
	}
	v.DataContentType = "application/json"
	revision, err := t.q.NextEventStreamRevision(t.ctx, v.Subject)
	if err != nil {
		return t.safe("event_stream", err)
	}
	v.Data = storage.EventData{Revision: revision, PolicyRevision: v.Revision, ObjectID: v.ObjectID, JobID: v.JobID}
	v.Type += ".v1"
	payload, err := marshalJSON(v)
	if err != nil {
		return err
	}
	if _, err := storageOutbox.Enqueue(t.ctx, t.tx, outbox.Event{
		Topic:       v.Type,
		AggregateID: v.Subject,
		Revision:    revision,
		Payload:     payload,
	}); err != nil {
		return t.safe("save", err)
	}
	result := v.AuditResult
	switch result {
	case "success", "denied", "failed", "unknown":
	default:
		result = "unknown"
	}
	school := v.AuditSchool
	if school == "" {
		school = "*"
	}
	auditData, err := marshalJSON(struct {
		Event         storage.Event       `json:"event"`
		Actor         storage.Principal   `json:"actor"`
		TrustDecision *storage.TrustState `json:"trust_decision,omitempty"`
	}{v, v.Actor, v.TrustDecision})
	if err != nil {
		return err
	}
	if err := t.q.InsertAudit(t.ctx, db.InsertAuditParams{
		ID:          v.ID,
		Reason:      v.Reason,
		Result:      result,
		AuditSchool: school,
		Data:        auditData,
	}); err != nil {
		return t.safe("save", err)
	}
	return nil
}

// OutboxQueue returns the shared platform outbox queue for the storage schema.
func (r *Repository) OutboxQueue() (*outbox.Queue, error) {
	return outbox.New("storage")
}

func (r *Repository) Claim(ctx context.Context, owner string, now time.Time, lease time.Duration) (storage.Job, error) {
	var result storage.Job
	err := r.Transaction(ctx, func(tx storage.Transaction) error {
		t := tx.(*transaction)
		raw, err := t.q.ClaimNextJob(t.ctx, ts(now))
		if err != nil {
			return t.safe("read", err)
		}
		j, err := decodeJSON[storage.Job](t.obs, "read_decode", raw)
		if err != nil {
			return err
		}
		j.State = "running"
		j.Generation++
		j.Attempts++
		j.LeaseOwner = owner
		j.LeaseUntil = now.Add(lease)
		if err = t.SaveJob(j); err != nil {
			return err
		}
		result = j
		return nil
	})
	return result, err
}

func (r *Repository) PendingEvents(ctx context.Context, limit int) ([]storage.Event, error) {
	return r.PendingEventsExcluding(ctx, limit, nil)
}

// PendingEventsExcluding starts a delivery pass. Only persisted acknowledgements
// suppress delivery between passes. Removing a subject from backoff makes
// all of its pending rows visible, including rows before a prior page cursor.
func (r *Repository) PendingEventsExcluding(ctx context.Context, limit int, excludeSubjects []string) ([]storage.Event, error) {
	return r.PendingEventsAfter(ctx, limit, 0, excludeSubjects)
}

// PendingEventsAfter pages within a pass with a fixed exclusion set. Begin
// each new pass with PendingEventsExcluding: allocation order can differ from
// commit order across subjects, and excluded subjects can become deliverable.
func (r *Repository) PendingEventsAfter(ctx context.Context, limit int, afterSeq int64, excludeSubjects []string) ([]storage.Event, error) {
	if limit < 1 || limit > 100 || afterSeq < 0 || len(excludeSubjects) > 1000 {
		return nil, storage.ErrInput
	}
	if excludeSubjects == nil {
		excludeSubjects = []string{}
	}
	var out []storage.Event
	err := r.Transaction(ctx, func(tx storage.Transaction) error {
		t := tx.(*transaction)
		rows, err := t.q.ListPendingOutboxEventsAfter(t.ctx, db.ListPendingOutboxEventsAfterParams{
			Column1: afterSeq,
			Column2: excludeSubjects,
			Limit:   int32(limit),
		})
		if err != nil {
			return safe(err)
		}
		out = make([]storage.Event, 0, len(rows))
		for _, row := range rows {
			var item storage.Event
			if json.Unmarshal(row.Payload, &item) != nil {
				return storage.ErrUnavailable
			}
			item.Sequence = row.Seq
			out = append(out, item)
		}
		return nil
	})
	return out, err
}

func (r *Repository) AcknowledgeEvent(ctx context.Context, id string) error {
	return r.safe("acknowledge_event", db.New(r.Pool).AcknowledgeOutboxEvent(ctx, id))
}
