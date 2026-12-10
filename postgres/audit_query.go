package postgres

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"unicode"

	a "github.com/StuHelper/stuhelper-storage/auditquery"
	"github.com/StuHelper/stuhelper-storage/postgres/internal/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var _ a.Reader = (*Repository)(nil)

func auditText(v string, n int) bool {
	return len(v) <= n && !strings.ContainsFunc(v, unicode.IsControl)
}

// ReadAudit reads only explicitly projected fields inside a repeatable-read
// transaction. Visibility excludes late commits; epoch invalidates changed data.
func (r *Repository) ReadAudit(ctx context.Context, q a.Request) (out a.Batch, err error) {
	out.Records = []a.Record{}
	if q.Limit < 1 || q.Limit > 101 || len(q.Scopes) > 1000 || q.Until.IsZero() || (!q.From.IsZero() && !q.From.Before(q.Until)) || len(q.Snapshot) > 256 {
		return out, a.ErrInvalid
	}
	for _, v := range []string{q.Actor, q.Target} {
		if !auditText(v, 2048) {
			return out, a.ErrInvalid
		}
	}
	if !auditText(q.Action, 128) {
		return out, a.ErrInvalid
	}
	for _, s := range q.Scopes {
		for _, v := range []string{s.School, s.Group, s.Module} {
			if v == "" || !auditText(v, 256) {
				return out, a.ErrInvalid
			}
		}
	}
	if q.Before != nil && (q.Before.Time.IsZero() || q.Before.ID == "" || !auditText(q.Before.ID, 256) || q.Before.Source == "" || !auditText(q.Before.Source, 64)) {
		return out, a.ErrInvalid
	}
	defer func() {
		if err != nil && err != a.ErrInvalid {
			if ctx.Err() != nil {
				err = ctx.Err()
			} else {
				err = a.ErrUnavailable
			}
		}
	}()
	tx, err := r.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return out, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	queries := db.New(tx)
	epoch, err := queries.GetAuditRetentionEpoch(ctx)
	if err != nil {
		return out, err
	}
	var visibility string
	if q.Snapshot == "" {
		visibility, err = queries.GetCurrentSnapshot(ctx)
		if err != nil {
			return out, err
		}
	} else {
		previous, token, ok := strings.Cut(q.Snapshot, "|")
		if !ok || previous != strconv.FormatInt(epoch, 10) {
			return out, a.ErrUnavailable
		}
		visibility = token
	}
	out.Snapshot = strconv.FormatInt(epoch, 10) + "|" + visibility
	if len(out.Snapshot) > 256 {
		return out, a.ErrUnavailable
	}
	scopes, _ := json.Marshal(append([]a.Scope{}, q.Scopes...))
	var from, before pgtype.Timestamptz
	if !q.From.IsZero() {
		from = ts(q.From)
	}
	source, id := "", ""
	if q.Before != nil {
		before = ts(q.Before.Time)
		source = q.Before.Source
		id = q.Before.ID
	}
	rows, err := queries.ListAuditRecords(ctx, db.ListAuditRecordsParams{
		Column1:    visibility,
		Column2:    scopes,
		Column3:    q.Actor,
		Column4:    q.Target,
		Column5:    q.Action,
		Column6:    ts(q.Until),
		Column7:    source,
		Column8:    id,
		Limit:      int32(q.Limit),
		FromTime:   from,
		BeforeTime: before,
	})
	if err != nil {
		return out, err
	}
	for _, row := range rows {
		v := a.Record{
			ID:        row.ID,
			Source:    "storage",
			Actor:     row.AuditActor,
			Target:    row.AuditTarget,
			Action:    row.AuditAction,
			Scope:     a.Scope{School: row.AuditSchool, Group: row.AuditGroup, Module: "storage"},
			Reason:    row.Reason,
			Result:    row.Result,
			CreatedAt: row.AuditTime.Time,
		}
		// Invalid or oversized free-text reasons are omitted from the public summary.
		if !auditText(v.Reason, 512) {
			v.Reason = ""
		}
		out.Records = append(out.Records, v)
	}
	err = tx.Commit(ctx)
	return out, err
}
