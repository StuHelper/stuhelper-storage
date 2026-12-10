package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	storage "github.com/StuHelper/stuhelper-storage"
	"github.com/StuHelper/stuhelper-storage/custody"
	"github.com/StuHelper/stuhelper-storage/postgres/internal/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// CustodyRepository shares only storage-owned tables and its append-only audit.
// A short registry lock bounds enrollment and serializes account claims. Network
// work is deliberately outside these transactions.
type CustodyRepository struct{ Repository *Repository }
type custodyTx struct{ *transaction }

func (r *CustodyRepository) Transaction(ctx context.Context, f func(custody.Tx) error) error {
	return r.Repository.Transaction(ctx, func(tx storage.Transaction) error {
		t := tx.(*transaction) // Repository.Transaction always creates this concrete transaction.
		if e := t.Lock("custody-registry"); e != nil {
			return e
		}
		return f(&custodyTx{t})
	})
}

func (t *custodyTx) TermPolicy() (custody.TermPolicyRevision, error) {
	row, err := t.q.GetCustodyTermPolicy(t.ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return custody.TermPolicyRevision{}, storage.ErrNotFound
	}
	return custody.TermPolicyRevision{Revision: row.Revision, MaxTermSeconds: row.MaxTermSeconds}, t.safe("custody_term_policy", err)
}

func (t *custodyTx) AppendTermPolicy(revision custody.TermPolicyRevision) error {
	return t.safe("append_custody_term_policy", t.q.AppendCustodyTermPolicy(t.ctx, db.AppendCustodyTermPolicyParams{
		Revision:       revision.Revision,
		MaxTermSeconds: revision.MaxTermSeconds,
	}))
}

func (t *custodyTx) Binding(id string) (custody.Binding, error) {
	raw, err := t.q.GetCustodyBinding(t.ctx, id)
	if err != nil {
		return custody.Binding{}, t.safe("read", err)
	}
	return decodeJSON[custody.Binding](t.obs, "read_decode", raw)
}

func (t *custodyTx) Operation(id string) (custody.Operation, error) {
	raw, err := t.q.GetCustodyOperation(t.ctx, id)
	if err != nil {
		return custody.Operation{}, t.safe("read", err)
	}
	return decodeJSON[custody.Operation](t.obs, "read_decode", raw)
}

func (t *custodyTx) SaveBinding(b custody.Binding) error {
	if err := t.allowCustodyWrite(b.Owner); err != nil {
		return err
	}
	data, e := json.Marshal(b)
	if e != nil {
		return storage.ErrInput
	}
	return t.safe("save_binding", t.q.SaveCustodyBinding(t.ctx, db.SaveCustodyBindingParams{
		ID:           b.ID,
		OwnerIssuer:  b.Owner.Issuer,
		OwnerSubject: b.Owner.Subject,
		Column4:      b.AccountDomain,
		Data:         data,
	}))
}

func (t *custodyTx) HasPendingWrites(id string, now time.Time) (bool, error) {
	pending, err := t.q.HasCustodyPendingWrites(t.ctx, db.HasCustodyPendingWritesParams{
		Column1: id,
		Column2: ts(now),
	})
	return pending, t.safe("custody_pending_writes", err)
}

func (t *custodyTx) DeleteBinding(id string, owner storage.Principal, keepAttemptsSince time.Time) error {
	rows, e := t.q.DeleteCustodyBindingRow(t.ctx, db.DeleteCustodyBindingRowParams{
		ID:           id,
		OwnerIssuer:  owner.Issuer,
		OwnerSubject: owner.Subject,
	})
	if e != nil {
		return safe(e)
	}
	if rows == 0 {
		return storage.ErrNotFound
	}
	return t.safe("mark_orphan_operations", t.q.MarkOrphanCustodyOperations(t.ctx, db.MarkOrphanCustodyOperationsParams{
		Column1: id,
		Column2: ts(keepAttemptsSince),
	}))
}

func (t *custodyTx) SaveOperation(o custody.Operation) error {
	if err := t.allowCustodyWrite(o.Owner); err != nil {
		return err
	}
	data, e := json.Marshal(o)
	if e != nil {
		return storage.ErrInput
	}
	var completedAt pgtype.Timestamptz
	if o.Complete {
		stamp := o.CompletedAt
		if stamp.IsZero() {
			stamp = o.AttemptedAt
		}
		if !stamp.IsZero() {
			completedAt = ts(stamp)
		}
	}
	return t.safe("save_operation", t.q.SaveCustodyOperation(t.ctx, db.SaveCustodyOperationParams{
		ID:          o.ID,
		Data:        data,
		CompletedAt: completedAt,
	}))
}

func (t *custodyTx) OwnedBinding(p storage.Principal, id string) (custody.Binding, error) {
	raw, err := t.q.GetOwnedCustodyBinding(t.ctx, db.GetOwnedCustodyBindingParams{
		OwnerIssuer:  p.Issuer,
		OwnerSubject: p.Subject,
		Column3:      custody.OwnerDomain(p),
		ID:           id,
	})
	if err != nil {
		return custody.Binding{}, t.safe("read", err)
	}
	return decodeJSON[custody.Binding](t.obs, "read_decode", raw)
}

func (t *custodyTx) List(p storage.Principal, n int, after string) ([]custody.Binding, error) {
	if !p.Valid() {
		rows, err := t.q.ListAllCustodyBindings(t.ctx, db.ListAllCustodyBindingsParams{ID: after, Limit: int32(n)})
		if err != nil {
			return nil, t.safe("list", err)
		}
		return decodeSlice[custody.Binding](t.obs, "list_decode", rows)
	}
	rows, err := t.q.ListOwnedCustodyBindings(t.ctx, db.ListOwnedCustodyBindingsParams{
		OwnerIssuer:  p.Issuer,
		OwnerSubject: p.Subject,
		Column3:      custody.OwnerDomain(p),
		ID:           after,
		Limit:        int32(n),
	})
	if err != nil {
		return nil, t.safe("list", err)
	}
	out := make([]custody.Binding, 0, len(rows))
	for _, row := range rows {
		item, err := decodeJSON[custody.Binding](t.obs, "list_decode", row.Data)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}

func (t *custodyTx) Count(p storage.Principal) (int, error) {
	if !p.Valid() {
		n, err := t.q.CountAllActiveCustodyBindings(t.ctx)
		return int(n), t.safe("custody_count", err)
	}
	n, err := t.q.CountOwnedActiveCustodyBindings(t.ctx, db.CountOwnedActiveCustodyBindingsParams{
		OwnerIssuer:  p.Issuer,
		OwnerSubject: p.Subject,
	})
	return int(n), t.safe("custody_count", err)
}

func (t *custodyTx) OperationCount() (int, error) {
	n, err := t.q.CountPendingCustodyOperations(t.ctx)
	return int(n), t.safe("custody_operation_count", err)
}

func (t *custodyTx) RecentAttempts(p storage.Principal, since time.Time) (int, error) {
	cutoff := since.UTC().Truncate(time.Microsecond)
	rows, err := t.q.ListRecentCustodyOperations(t.ctx, db.ListRecentCustodyOperationsParams{
		Column1: p.Issuer,
		Column2: p.Subject,
		Column3: ts(cutoff),
	})
	if err != nil {
		return 0, t.safe("custody_recent_attempts", err)
	}
	total := 0
	for _, raw := range rows {
		var op custody.Operation
		if json.Unmarshal(raw, &op) != nil {
			return 0, storage.ErrUnavailable
		}
		if op.AttemptTimes != nil {
			for _, at := range op.AttemptTimes {
				if !at.UTC().Before(cutoff) {
					total++
				}
			}
		} else {
			total += op.Attempts
		}
	}
	return total, nil
}

func (t *custodyTx) OldestRecentAttempt(p storage.Principal, since time.Time) (time.Time, error) {
	cutoff := since.UTC().Truncate(time.Microsecond)
	rows, err := t.q.ListOwnerCustodyOperations(t.ctx, db.ListOwnerCustodyOperationsParams{
		Column1: p.Issuer,
		Column2: p.Subject,
	})
	if err != nil {
		return time.Time{}, safe(err)
	}
	var oldest time.Time
	for _, raw := range rows {
		var op custody.Operation
		if json.Unmarshal(raw, &op) != nil {
			return time.Time{}, storage.ErrUnavailable
		}
		times := op.AttemptTimes
		if times == nil {
			if !op.AttemptedAt.IsZero() {
				times = []time.Time{op.AttemptedAt}
			}
		}
		for _, at := range times {
			u := at.UTC()
			if !u.Before(cutoff) && (oldest.IsZero() || u.Before(oldest)) {
				oldest = u
			}
		}
	}
	return oldest, nil
}

func (t *custodyTx) Idempotency(key string) (storage.Idempotency, error) {
	return t.transaction.Idempotency(key)
}

func (t *custodyTx) SaveIdempotency(v storage.Idempotency) error {
	return t.transaction.SaveIdempotency(v)
}

func (t *custodyTx) allowCustodyWrite(owner storage.Principal) error {
	domain := custody.OwnerDomain(owner)
	if err := t.Lock("closure:" + domain); err != nil {
		return err
	}
	blocked, err := t.q.IsOwnerClosureFinalizing(t.ctx, domain)
	if err != nil {
		return t.safe("custody_closure", err)
	}
	if blocked {
		return storage.ErrConflict
	}
	return nil
}
