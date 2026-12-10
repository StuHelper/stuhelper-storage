package postgres

import (
	storage "github.com/StuHelper/stuhelper-storage"
	"github.com/StuHelper/stuhelper-storage/postgres/internal/db"
)

func (t *transaction) RestrictedIntake(lock bool) (storage.RestrictedIntake, error) {
	if lock {
		// Admission must finish its transaction before an UPDATE can pause intake.
		row, err := t.q.GetRestrictedIntakeForShare(t.ctx)
		return storage.RestrictedIntake{Revision: row.Revision, Paused: row.Paused}, t.safe("read_restricted_intake", err)
	}
	row, err := t.q.GetRestrictedIntake(t.ctx)
	return storage.RestrictedIntake{Revision: row.Revision, Paused: row.Paused}, t.safe("read_restricted_intake", err)
}

func (t *transaction) UpdateRestrictedIntake(desired storage.RestrictedIntake) error {
	count, err := t.q.UpdateRestrictedIntake(t.ctx, db.UpdateRestrictedIntakeParams{
		Paused:   desired.Paused,
		Revision: desired.Revision,
	})
	if err != nil {
		return t.safe("update_restricted_intake", err)
	}
	if count != 1 {
		return storage.ErrConflict
	}
	return nil
}
