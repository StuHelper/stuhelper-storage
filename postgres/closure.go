package postgres

import (
	"context"
	"time"

	storage "github.com/StuHelper/stuhelper-storage"
	"github.com/StuHelper/stuhelper-storage/postgres/internal/db"
)

func (t *transaction) SetOwnerClosure(owner, closureID string, cancel bool) error {
	if err := t.Lock("closure:" + owner); err != nil {
		return err
	}
	effective, err := t.q.UpsertOwnerClosure(t.ctx, db.UpsertOwnerClosureParams{
		ClosureID:   closureID,
		OwnerDomain: owner,
		Cancelled:   cancel,
	})
	if err != nil {
		return t.safe("closure_state", err)
	}
	if !effective {
		effective, err = t.q.HasActiveOwnerClosure(t.ctx, owner)
		if err != nil {
			return t.safe("closure_read", err)
		}
	}
	return t.safe("closure_instances", t.q.SetOwnerInstancesClosureDraining(t.ctx, db.SetOwnerInstancesClosureDrainingParams{
		Column1:         owner,
		ClosureDraining: effective,
	}))
}

func (t *transaction) OwnerDrainComplete(owner, closureID string) (bool, error) {
	done, err := t.q.IsOwnerDrainComplete(t.ctx, db.IsOwnerDrainCompleteParams{
		OwnerDomain: owner,
		ClosureID:   closureID,
	})
	return done, t.safe("closure_drain", err)
}

func (t *transaction) OwnerInstances(owner, after string, limit int) ([]storage.Instance, error) {
	rows, err := t.q.ListOwnerInstances(t.ctx, db.ListOwnerInstancesParams{
		Column1: owner,
		ID:      after,
		Limit:   int32(limit),
	})
	if err != nil {
		return nil, t.safe("list", err)
	}
	return decodeInstances(t.obs, rows)
}

// Serialize the empty check with acquiring custody operation leases. An
// unfinished operation may still create a candidate credential and must settle.
func (t *transaction) FinalizeOwnerDrain(owner, closureID, issuer, subject string) (bool, error) {
	if err := t.Lock("closure:" + owner); err != nil {
		return false, err
	}
	done, err := t.OwnerDrainComplete(owner, closureID)
	if err != nil || !done {
		return false, err
	}
	pending, err := t.q.HasPendingOwnerCustodyOperations(t.ctx, db.HasPendingOwnerCustodyOperationsParams{
		Column1: issuer,
		Column2: subject,
	})
	if err != nil || pending {
		return false, t.safe("closure_custody", err)
	}
	err = t.q.MarkOwnerClosureFinalizing(t.ctx, db.MarkOwnerClosureFinalizingParams{
		ClosureID:   closureID,
		OwnerDomain: owner,
	})
	return err == nil, t.safe("closure_finalize", err)
}

func (t *transaction) OwnerCleanup(owner, closureID string) (storage.OwnerCleanup, error) {
	row, err := t.q.GetOwnerCleanup(t.ctx, db.GetOwnerCleanupParams{
		OwnerDomain: owner,
		ClosureID:   closureID,
	})
	return storage.OwnerCleanup{
		InstanceCursor: row.InstanceCursor,
		BindingCursor:  row.BindingCursor,
		InstancesDone:  row.InstancesDone,
		BindingsDone:   row.BindingsDone,
	}, t.safe("closure_cursor", err)
}

func (t *transaction) AdvanceOwnerCleanup(owner, closureID string, prior, next storage.OwnerCleanup) error {
	n, err := t.q.AdvanceOwnerCleanup(t.ctx, db.AdvanceOwnerCleanupParams{
		OwnerDomain: owner,
		ClosureID:   closureID,
		Column3:     prior.InstanceCursor,
		Column4:     prior.BindingCursor,
		Column5:     prior.InstancesDone,
		Column6:     prior.BindingsDone,
		Column7:     next.InstanceCursor,
		Column8:     next.BindingCursor,
		Column9:     next.InstancesDone,
		Column10:    next.BindingsDone,
	})
	if err != nil {
		return t.safe("closure_checkpoint", err)
	}
	if n != 1 {
		return storage.ErrConflict
	}
	return nil
}

func (r *Repository) RecordClosureCompletion(ctx context.Context, owner, id string, at time.Time) error {
	return db.New(r.Pool).RecordClosureCompletion(ctx, db.RecordClosureCompletionParams{
		OwnerDomain: owner,
		ClosureID:   id,
		CompletedAt: ts(at),
	})
}

func (r *Repository) PruneClosureMarkers(ctx context.Context, limit int) (int64, error) {
	return db.New(r.Pool).PruneClosureMarkers(ctx, int32(limit))
}
