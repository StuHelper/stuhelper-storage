package postgres

import (
	contribution "github.com/StuHelper/stuhelper-storage/contribution"
	"github.com/StuHelper/stuhelper-storage/contribution/postgres/internal/db"
)

func (t *transaction) CurrentPolicyRevision() (contribution.PolicyRevision, error) {
	raw, err := t.q.GetCurrentPolicyRevision(t.ctx)
	if err != nil {
		return contribution.PolicyRevision{}, safe(err)
	}
	row, err := decodeOne[contribution.PolicyWrite](raw)
	return row.PolicyRevision, err
}

func (t *transaction) PolicyRevisionByRequest(key string) (contribution.PolicyWrite, error) {
	raw, err := t.q.GetPolicyRevisionByRequest(t.ctx, key)
	if err != nil {
		return contribution.PolicyWrite{}, safe(err)
	}
	return decodeOne[contribution.PolicyWrite](raw)
}

func (t *transaction) AppendPolicyRevision(write contribution.PolicyWrite) error {
	b, err := marshalJSON(write)
	if err != nil {
		return err
	}
	return safe(t.q.AppendPolicyRevision(t.ctx, db.AppendPolicyRevisionParams{
		Revision:   write.Revision,
		RequestKey: write.RequestKey,
		Data:       b,
	}))
}
