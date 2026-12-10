// Package postgres owns contribution metadata and its independent runtime identity.
package postgres

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"time"

	"github.com/StuHelper/stuhelper-platform/migrate"
	contribution "github.com/StuHelper/stuhelper-storage/contribution"
	"github.com/StuHelper/stuhelper-storage/contribution/postgres/internal/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Migrate applies the embedded goose migrations for the contribution schema.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	return migrate.Up(ctx, pool, migrate.Options{
		Schema: "contribution",
		FS:     migrationsFS,
		Dir:    "migrations",
	})
}

type Repository struct {
	Pool *pgxpool.Pool
}

// Migrate applies the embedded goose migrations for the contribution schema using r.Pool.
func (r *Repository) Migrate(ctx context.Context) error {
	return Migrate(ctx, r.Pool)
}

type transaction struct {
	tx  pgx.Tx
	q   *db.Queries
	ctx context.Context
}

func ts(v time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: v.UTC(), Valid: true}
}

func decodeOne[T any](raw []byte) (T, error) {
	var v T
	if json.Unmarshal(raw, &v) != nil {
		return v, contribution.ErrUnavailable
	}
	return v, nil
}

func decodeMany[T any](rows [][]byte) ([]T, error) {
	out := make([]T, 0, len(rows))
	for _, raw := range rows {
		item, err := decodeOne[T](raw)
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
		return nil, contribution.ErrInput
	}
	return b, nil
}

func (t *transaction) Record(id string) (contribution.Record, error) {
	raw, err := t.q.GetContributionForUpdate(t.ctx, id)
	if err != nil {
		return contribution.Record{}, safe(err)
	}
	return decodeOne[contribution.Record](raw)
}

// Sweep revisits busy rows in the next pass without blocking receipt cleanup.
func (t *transaction) TrySweepRecord(id string) (contribution.Record, error) {
	raw, err := t.q.TrySweepContribution(t.ctx, id)
	if err != nil {
		return contribution.Record{}, safe(err)
	}
	return decodeOne[contribution.Record](raw)
}

func (t *transaction) SaveRecord(r contribution.Record) error {
	b, err := marshalJSON(r)
	if err != nil {
		return err
	}
	return safe(t.q.SaveContribution(t.ctx, db.SaveContributionParams{
		ID:         r.View.ID,
		OwnerKey:   contribution.OwnerDomain(r.Owner),
		InstanceID: r.InstanceID,
		Data:       b,
	}))
}

func (t *transaction) List(p contribution.Principal, n int, after string) ([]contribution.Record, error) {
	rows, err := t.q.ListContributionsByOwner(t.ctx, db.ListContributionsByOwnerParams{
		OwnerKey: contribution.OwnerDomain(p),
		ID:       after,
		Limit:    int32(n),
	})
	if err != nil {
		return nil, safe(err)
	}
	return decodeMany[contribution.Record](rows)
}

func (t *transaction) Scan(n int, after string) ([]contribution.Record, error) {
	rows, err := t.q.ScanContributions(t.ctx, db.ScanContributionsParams{ID: after, Limit: int32(n)})
	if err != nil {
		return nil, safe(err)
	}
	return decodeMany[contribution.Record](rows)
}

func (t *transaction) ScanFiltered(n int, after, state, adapter string) ([]contribution.Record, error) {
	rows, err := t.q.ScanContributionsFiltered(t.ctx, db.ScanContributionsFilteredParams{
		ID:      after,
		Column2: state,
		Column3: adapter,
		Limit:   int32(n),
	})
	if err != nil {
		return nil, safe(err)
	}
	return decodeMany[contribution.Record](rows)
}

func (t *transaction) BoundInstances(p contribution.Principal, ids []string) (map[string]bool, error) {
	out := make(map[string]bool)
	items, err := t.q.ListBoundInstances(t.ctx, db.ListBoundInstancesParams{
		OwnerKey: contribution.OwnerDomain(p),
		Column2:  ids,
	})
	if err != nil {
		return nil, safe(err)
	}
	for _, id := range items {
		out[id] = true
	}
	return out, nil
}

func (t *transaction) Counts(p contribution.Principal) (total, owned int, err error) {
	row, err := t.q.GetContributionCounts(t.ctx, contribution.OwnerDomain(p))
	return int(row.TotalCount), int(row.OwnedCount), safe(err)
}

func (t *transaction) OwnerActivations(p contribution.Principal, since time.Time) (int, error) {
	rows, err := t.q.ListOwnerContributionData(t.ctx, contribution.OwnerDomain(p))
	if err != nil {
		return 0, safe(err)
	}
	count := 0
	for _, raw := range rows {
		var envelope struct {
			Activations []time.Time `json:"Activations"`
		}
		if json.Unmarshal(raw, &envelope) != nil {
			return 0, contribution.ErrUnavailable
		}
		for _, at := range envelope.Activations {
			if at.After(since) {
				count++
			}
		}
	}
	return count, nil
}

func (t *transaction) Job(id string) (contribution.Job, error) {
	raw, err := t.q.GetJobForUpdate(t.ctx, id)
	if err != nil {
		return contribution.Job{}, safe(err)
	}
	return decodeOne[contribution.Job](raw)
}

func (t *transaction) JobsByIDs(ids []string) (map[string]contribution.Job, error) {
	out := map[string]contribution.Job{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := t.q.ListJobsByIDs(t.ctx, ids)
	if err != nil {
		return nil, safe(err)
	}
	items, err := decodeMany[contribution.Job](rows)
	if err != nil {
		return nil, err
	}
	for _, j := range items {
		out[j.ID] = j
	}
	return out, nil
}

func (t *transaction) SaveJob(j contribution.Job) error {
	b, err := marshalJSON(j)
	if err != nil {
		return err
	}
	return safe(t.q.SaveJob(t.ctx, db.SaveJobParams{
		ID:          j.ID,
		State:       j.State,
		AvailableAt: ts(j.AvailableAt),
		LeaseUntil:  ts(j.LeaseUntil),
		Data:        b,
	}))
}

func (t *transaction) Replay(key string) (contribution.Replay, error) {
	raw, err := t.q.GetReplay(t.ctx, key)
	if err != nil {
		return contribution.Replay{}, safe(err)
	}
	return decodeOne[contribution.Replay](raw)
}

func (t *transaction) SaveReplay(r contribution.Replay) error {
	b, err := marshalJSON(r)
	if err != nil {
		return err
	}
	return safe(t.q.SaveReplay(t.ctx, db.SaveReplayParams{
		Key:       r.Key,
		ExpiresAt: ts(r.ExpiresAt),
		Data:      b,
	}))
}

func (t *transaction) PruneReplaysCount(now time.Time, n int) (int, error) {
	c, e := t.q.PruneReplays(t.ctx, db.PruneReplaysParams{ExpiresAt: ts(now), Limit: int32(n)})
	return int(c), safe(e)
}

func (t *transaction) PruneReplays(now time.Time, n int) error {
	_, e := t.PruneReplaysCount(now, n)
	return e
}

func (t *transaction) Audit(a contribution.AuditEntry) error {
	result := a.Result
	if result == "" {
		result = "unknown"
	}
	target := a.Target
	if target == "" {
		target = "unknown"
	}
	b, err := marshalJSON(struct {
		Actor      contribution.Principal        `json:"actor"`
		Action     string                        `json:"action"`
		Target     string                        `json:"target"`
		Time       time.Time                     `json:"time"`
		Transition *contribution.AuditTransition `json:"transition,omitempty"`
	}{a.Actor, a.Action, target, a.Time.UTC(), a.Transition})
	if err != nil {
		return err
	}
	return safe(t.q.InsertAudit(t.ctx, db.InsertAuditParams{
		ID:     a.ID,
		Reason: a.Reason,
		Result: result,
		Data:   b,
	}))
}

func (r *Repository) Claim(ctx context.Context, worker string, now time.Time, lease time.Duration) (contribution.Job, error) {
	var out contribution.Job
	e := r.Transaction(ctx, func(tx contribution.Transaction) error {
		raw, e := tx.(*transaction).q.ClaimNextJob(ctx, ts(now))
		if e != nil {
			return safe(e)
		}
		j, e := decodeOne[contribution.Job](raw)
		if e != nil {
			return e
		}
		j.Generation++
		j.Attempts++
		j.LeaseOwner = worker
		j.LeaseUntil = now.Add(lease)
		j.State = "running"
		out = j
		return tx.SaveJob(j)
	})
	return out, e
}

func (r *Repository) CheckRuntime(ctx context.Context) error {
	q := db.New(r.Pool)
	role, err := q.CheckRuntimeRoleAndSchema(ctx)
	if err != nil || role.Rolsuper.Bool || role.Rolcreatedb.Bool || role.Rolcreaterole.Bool || role.Rolbypassrls.Bool || role.OwnerSchema || !role.UseSchema || role.CreateSchema || role.ForeignAccess {
		return contribution.ErrDenied
	}
	auditPrivs, err := q.CheckRuntimeAuditPrivs(ctx)
	if err != nil || !auditPrivs.CanRead || !auditPrivs.CanWrite || auditPrivs.CanChange {
		return contribution.ErrDenied
	}
	policyPrivs, err := q.CheckRuntimePolicyPrivs(ctx)
	if err != nil || !policyPrivs.CanRead || !policyPrivs.CanWrite || policyPrivs.CanChange {
		return contribution.ErrDenied
	}
	epochPrivs, err := q.CheckRuntimeEpochPrivs(ctx)
	if err != nil || !epochPrivs.CanRead || epochPrivs.CanChange {
		return contribution.ErrDenied
	}
	for _, table := range []string{"contributions", "jobs", "replays"} {
		for _, priv := range []string{"SELECT", "INSERT", "UPDATE", "DELETE"} {
			allowed, err := q.HasTablePrivilege(ctx, db.HasTablePrivilegeParams{
				Column1: "contribution." + table,
				Column2: priv,
			})
			if err != nil || !allowed {
				return contribution.ErrDenied
			}
		}
	}
	return nil
}

func safe(e error) error {
	if e == nil {
		return nil
	}
	if errors.Is(e, pgx.ErrNoRows) {
		return contribution.ErrNotFound
	}
	if errors.Is(e, context.Canceled) || errors.Is(e, context.DeadlineExceeded) {
		return e
	}
	var pg *pgconn.PgError
	if errors.As(e, &pg) && (pg.Code == "23505" || pg.Code == "40001" || pg.Code == "40P01") {
		return contribution.ErrConflict
	}
	return contribution.ErrUnavailable
}

func (r *Repository) Transaction(ctx context.Context, run func(contribution.Transaction) error) error {
	tx, e := r.Pool.BeginTx(ctx, pgx.TxOptions{})
	if e != nil {
		return safe(e)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if e = run(&transaction{tx: tx, q: db.New(tx), ctx: ctx}); e != nil {
		return e
	}
	return safe(tx.Commit(ctx))
}

func (t *transaction) Lock(key string) error {
	return safe(t.q.AcquireAdvisoryLock(t.ctx, "stuhelper-contribution:"+key))
}

func (t *transaction) UnsettledOwnerClosures(p contribution.Principal, limit int) ([]contribution.Record, error) {
	rows, err := t.q.ListUnsettledOwnerClosures(t.ctx, db.ListUnsettledOwnerClosuresParams{
		OwnerKey: contribution.OwnerDomain(p),
		Limit:    int32(limit),
	})
	if err != nil {
		return nil, safe(err)
	}
	return decodeMany[contribution.Record](rows)
}
