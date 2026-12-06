package postgres

import (
	"database/sql"
	"errors"
	"time"

	"github.com/StuHelper/stuhelper-storage"
)

func (t *transaction) TransferPolicy() (storage.TransferPolicy, error) {
	var out storage.TransferPolicy
	err := t.tx.QueryRowContext(t.ctx, `SELECT revision,account_transfers,account_bytes_per_second
		FROM storage.transfer_policy_revisions ORDER BY revision DESC LIMIT 1`).
		Scan(&out.Revision, &out.AccountTransfers, &out.AccountBytesPerSecond)
	return out, t.safe("transfer_policy_read", err)
}

func (t *transaction) SaveTransferPolicy(p storage.TransferPolicy) error {
	_, err := t.tx.ExecContext(t.ctx, `INSERT INTO storage.transfer_policy_revisions(revision,account_transfers,account_bytes_per_second)
		VALUES($1,$2,$3)`, p.Revision, p.AccountTransfers, p.AccountBytesPerSecond)
	return t.safe("transfer_policy_write", err)
}

func (t *transaction) AdmitAccountTransfer(account, id string, limit int, rate int64, ttl time.Duration) error {
	// The caller holds the policy transaction lock. Expired rows no longer count.
	if _, err := t.tx.ExecContext(t.ctx, `DELETE FROM storage.account_transfer_leases WHERE expires_at<=statement_timestamp()`); err != nil {
		return t.safe("transfer_admission_cleanup", err)
	}
	res, err := t.tx.ExecContext(t.ctx, `INSERT INTO storage.account_transfer_leases(id,account_domain,bytes_per_second,expires_at)
		SELECT $1,$2,$3,statement_timestamp()+make_interval(secs=>$5)
		FROM storage.account_transfer_leases WHERE account_domain=$2 AND expires_at>statement_timestamp()
		HAVING count(*)<$4 AND coalesce(max(bytes_per_second),0)<=$3`, id, account, rate, limit, ttl.Seconds())
	if err != nil {
		return t.safe("transfer_admission", err)
	}
	count, err := res.RowsAffected()
	if err != nil {
		return t.safe("transfer_admission_count", err)
	}
	if count == 0 {
		return storage.ErrCapacity
	}
	return nil
}

func (t *transaction) RenewAccountTransfer(id string, ttl time.Duration) error {
	res, err := t.tx.ExecContext(t.ctx, `UPDATE storage.account_transfer_leases SET expires_at=statement_timestamp()+make_interval(secs=>$2)
		WHERE id=$1 AND expires_at>statement_timestamp()`, id, ttl.Seconds())
	if err != nil {
		return t.safe("transfer_lease_renew", err)
	}
	count, err := res.RowsAffected()
	if err != nil {
		return t.safe("transfer_lease_count", err)
	}
	if count != 1 {
		return storage.ErrUnavailable
	}
	return nil
}

func (t *transaction) ReleaseAccountTransfer(id string) error {
	_, err := t.tx.ExecContext(t.ctx, `DELETE FROM storage.account_transfer_leases WHERE id=$1`, id)
	return t.safe("transfer_lease_release", err)
}

func (t *transaction) ReserveAccountBytes(lease string, bytes int) (time.Duration, error) {
	var seconds float64
	err := t.tx.QueryRowContext(t.ctx, `INSERT INTO storage.account_transfer_pacing(account_domain,next_at)
		SELECT account_domain,statement_timestamp()+make_interval(secs=>greatest(0.000001,$2::float8/bytes_per_second))
		FROM storage.account_transfer_leases WHERE id=$1 AND expires_at>statement_timestamp()
		ON CONFLICT(account_domain) DO UPDATE SET next_at=
			greatest(storage.account_transfer_pacing.next_at,statement_timestamp())+(excluded.next_at-statement_timestamp())
		RETURNING greatest(0,extract(epoch FROM next_at-clock_timestamp()))::float8`, lease, bytes).Scan(&seconds)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, storage.ErrUnavailable
	}
	return time.Duration(seconds * float64(time.Second)), t.safe("transfer_account_pacing", err)
}
