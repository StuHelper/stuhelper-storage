package postgres

import (
	"errors"
	"time"

	storage "github.com/StuHelper/stuhelper-storage"
	"github.com/StuHelper/stuhelper-storage/postgres/internal/db"
	"github.com/jackc/pgx/v5"
)

func (t *transaction) TransferPolicy() (storage.TransferPolicy, error) {
	row, err := t.q.GetTransferPolicy(t.ctx)
	return storage.TransferPolicy{
		Revision:              row.Revision,
		AccountTransfers:      int(row.AccountTransfers),
		AccountBytesPerSecond: row.AccountBytesPerSecond,
	}, t.safe("transfer_policy_read", err)
}

func (t *transaction) SaveTransferPolicy(p storage.TransferPolicy) error {
	return t.safe("transfer_policy_write", t.q.SaveTransferPolicy(t.ctx, db.SaveTransferPolicyParams{
		Revision:              p.Revision,
		AccountTransfers:      int32(p.AccountTransfers),
		AccountBytesPerSecond: p.AccountBytesPerSecond,
	}))
}

func (t *transaction) AdmitAccountTransfer(account, id string, limit int, rate int64, ttl time.Duration) error {
	// The caller holds the policy transaction lock. Expired rows no longer count.
	if err := t.q.DeleteExpiredAccountTransferLeases(t.ctx); err != nil {
		return t.safe("transfer_admission_cleanup", err)
	}
	count, err := t.q.AdmitAccountTransfer(t.ctx, db.AdmitAccountTransferParams{
		ID:             id,
		AccountDomain:  account,
		BytesPerSecond: rate,
		Column4:        int64(limit),
		Column5:        ttl.Seconds(),
	})
	if err != nil {
		return t.safe("transfer_admission", err)
	}
	if count == 0 {
		return storage.ErrCapacity
	}
	return nil
}

func (t *transaction) RenewAccountTransfer(id string, ttl time.Duration) error {
	count, err := t.q.RenewAccountTransfer(t.ctx, db.RenewAccountTransferParams{
		ID:      id,
		Column2: ttl.Seconds(),
	})
	if err != nil {
		return t.safe("transfer_lease_renew", err)
	}
	if count != 1 {
		return storage.ErrUnavailable
	}
	return nil
}

func (t *transaction) ReleaseAccountTransfer(id string) error {
	return t.safe("transfer_lease_release", t.q.ReleaseAccountTransfer(t.ctx, id))
}

func (t *transaction) ReserveAccountBytes(lease string, bytes int) (time.Duration, error) {
	seconds, err := t.q.ReserveAccountBytes(t.ctx, db.ReserveAccountBytesParams{
		ID:      lease,
		Column2: float64(bytes),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, storage.ErrUnavailable
	}
	return time.Duration(seconds * float64(time.Second)), t.safe("transfer_account_pacing", err)
}
