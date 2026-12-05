package postgres

import storage "github.com/StuHelper/stuhelper-storage"

func (t *transaction) RestrictedIntake(lock bool) (storage.RestrictedIntake, error) {
	const selectState = `SELECT revision, paused FROM storage.restricted_intake WHERE singleton`
	query := selectState
	if lock {
		// Admission must finish its transaction before an UPDATE can pause intake.
		query += ` FOR SHARE`
	}
	var state storage.RestrictedIntake
	err := t.tx.QueryRowContext(t.ctx, query).Scan(&state.Revision, &state.Paused)
	return state, t.safe("read_restricted_intake", err)
}

func (t *transaction) UpdateRestrictedIntake(desired storage.RestrictedIntake) error {
	result, err := t.tx.ExecContext(t.ctx, `UPDATE storage.restricted_intake SET paused=$1, revision=revision+1 WHERE singleton AND revision=$2`, desired.Paused, desired.Revision)
	if err != nil {
		return t.safe("update_restricted_intake", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return t.safe("update_restricted_intake", err)
	}
	if count != 1 {
		return storage.ErrConflict
	}
	return nil
}
