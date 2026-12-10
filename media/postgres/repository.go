// Package postgres owns media metadata and migrations, using a separate role.
package postgres

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/StuHelper/stuhelper-platform/migrate"
	"github.com/StuHelper/stuhelper-platform/outbox"
	media "github.com/StuHelper/stuhelper-storage/media"
	"github.com/StuHelper/stuhelper-storage/media/postgres/internal/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Migrate applies the embedded goose migrations for the media schema.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	return migrate.Up(ctx, pool, migrate.Options{
		Schema: "media",
		FS:     migrationsFS,
		Dir:    "migrations",
	})
}

type Repository struct{ Pool *pgxpool.Pool }

// Migrate applies the embedded goose migrations for the media schema using r.Pool.
func (r *Repository) Migrate(ctx context.Context) error {
	return Migrate(ctx, r.Pool)
}

var mediaOutbox = mustOutbox("media")

func mustOutbox(schema string) *outbox.Queue {
	q, err := outbox.New(schema)
	if err != nil {
		panic(err)
	}
	return q
}

// Outbox returns the shared platform outbox queue bound to the media schema.
func (r *Repository) Outbox() *outbox.Queue {
	return mediaOutbox
}

type transaction struct {
	tx  pgx.Tx
	q   *db.Queries
	ctx context.Context
}

type fileRecord struct {
	Retired bool `json:"retired,omitempty"`
	media.File
	Owner       media.Principal `json:"owner"`
	NextVersion int             `json:"next_version"`
}

type versionRecord struct {
	Prepared    bool   `json:"prepared,omitempty"`
	Shared      bool   `json:"shared,omitempty"`
	ReuseSource string `json:"reuse_source,omitempty"`
	ReuseObject string `json:"reuse_object,omitempty"`
	media.Version
	ObjectID                  string                       `json:"object_id"`
	HandleRetainLimit         time.Time                    `json:"handle_retain_limit,omitzero"`
	PendingApprovalTTLSeconds int                          `json:"pending_approval_ttl_seconds,omitempty"`
	ObjectIssued              bool                         `json:"object_issued"`
	TypeValidated             bool                         `json:"type_validated"`
	AvatarScreeningOutcome    media.AvatarScreeningOutcome `json:"avatar_screening_outcome,omitempty"`
	UploadKey                 string                       `json:"upload_key,omitempty"`
	UploadGeneration          int64                        `json:"upload_generation"`
	UploadUntil               time.Time                    `json:"upload_until"`
	ChunkKey                  string                       `json:"chunk_key,omitempty"`
	ChunkOffset               int64                        `json:"chunk_offset,omitempty"`
	ChunkSize                 int64                        `json:"chunk_size,omitempty"`
	ChunkSHA256               string                       `json:"chunk_sha256,omitempty"`
	ChunkIngestPending        bool                         `json:"chunk_ingest_pending,omitempty"`
	Profile                   media.Profile                `json:"profile"`
	References                []media.Reference            `json:"references"`
}

func record(v media.Version) versionRecord {
	return versionRecord{
		Version: v, Prepared: v.Prepared, Shared: v.Shared, ReuseSource: v.ReuseSource, ReuseObject: v.ReuseObject,
		ObjectID: v.ObjectID, HandleRetainLimit: v.HandleRetainLimit, ObjectIssued: v.ObjectIssued, TypeValidated: v.TypeValidated, AvatarScreeningOutcome: v.AvatarScreeningOutcome,
		PendingApprovalTTLSeconds: v.PendingApprovalTTLSeconds,
		UploadKey:                 v.UploadKey, UploadGeneration: v.UploadGeneration, UploadUntil: v.UploadUntil,
		ChunkKey: v.ChunkKey, ChunkOffset: v.ChunkOffset, ChunkSize: v.ChunkSize, ChunkSHA256: v.ChunkSHA256,
		ChunkIngestPending: v.ChunkIngestPending, Profile: v.Profile, References: v.References,
	}
}

func (r versionRecord) value() media.Version {
	v := r.Version
	v.Prepared = r.Prepared
	v.Shared = r.Shared
	v.ReuseSource = r.ReuseSource
	v.ReuseObject = r.ReuseObject
	v.ObjectID = r.ObjectID
	v.HandleRetainLimit = r.HandleRetainLimit
	v.PendingApprovalTTLSeconds = r.PendingApprovalTTLSeconds
	v.ObjectIssued = r.ObjectIssued
	v.TypeValidated = r.TypeValidated
	v.AvatarScreeningOutcome = r.AvatarScreeningOutcome
	v.UploadKey = r.UploadKey
	v.UploadGeneration = r.UploadGeneration
	v.UploadUntil = r.UploadUntil
	v.ChunkKey = r.ChunkKey
	v.ChunkOffset = r.ChunkOffset
	v.ChunkSize = r.ChunkSize
	v.ChunkSHA256 = r.ChunkSHA256
	v.ChunkIngestPending = r.ChunkIngestPending
	v.Profile = r.Profile
	v.References = r.References
	return v
}

func ts(v time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: v.UTC(), Valid: true}
}

func safe(e error) error {
	if e == nil {
		return nil
	}
	if errors.Is(e, pgx.ErrNoRows) {
		return media.ErrNotFound
	}
	if errors.Is(e, context.Canceled) || errors.Is(e, context.DeadlineExceeded) {
		return e
	}
	var pg *pgconn.PgError
	if errors.As(e, &pg) && (pg.Code == "23505" || pg.Code == "40001" || pg.Code == "40P01") {
		return media.ErrConflict
	}
	return media.ErrUnavailable
}

func decodeOne[T any](raw []byte) (T, error) {
	var v T
	if json.Unmarshal(raw, &v) != nil {
		return v, media.ErrUnavailable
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
		return nil, media.ErrInput
	}
	return b, nil
}

func (r *Repository) Transaction(ctx context.Context, run func(media.Transaction) error) error {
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
	return safe(t.q.AcquireAdvisoryLock(t.ctx, "media:"+key))
}

func owner(p media.Principal) string {
	b, _ := json.Marshal(p)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (t *transaction) File(id string) (media.File, error) {
	raw, e := t.q.GetFile(t.ctx, id)
	if e != nil {
		return media.File{}, safe(e)
	}
	r, e := decodeOne[fileRecord](raw)
	return r.value(), e
}

type snapshotRow struct {
	File      fileRecord
	Version   versionRecord
	Reference media.Reference
}

func (r fileRecord) value() media.File {
	f := r.File
	f.Retired = r.Retired
	f.Owner = r.Owner
	f.NextVersion = r.NextVersion
	return f
}

func (t *transaction) ReadVersion(id string, byUpload bool) (media.File, media.Version, error) {
	var raw []byte
	var e error
	if byUpload {
		raw, e = t.q.ReadVersionByUploadID(t.ctx, id)
	} else {
		raw, e = t.q.ReadVersionByID(t.ctx, id)
	}
	if e != nil {
		return media.File{}, media.Version{}, safe(e)
	}
	r, e := decodeOne[snapshotRow](raw)
	return r.File.value(), r.Version.value(), e
}

func (t *transaction) ReadFile(id string) (media.FileView, error) {
	raw, e := t.q.ReadFileWithVersions(t.ctx, id)
	if e != nil {
		return media.FileView{}, safe(e)
	}
	r, e := decodeOne[struct {
		File     fileRecord
		Versions []versionRecord
	}](raw)
	if e != nil {
		return media.FileView{}, e
	}
	out := media.FileView{File: r.File.value()}
	for _, v := range r.Versions {
		out.Versions = append(out.Versions, v.value())
	}
	return out, nil
}

func (t *transaction) ReadReferences(ids []string) (map[string]media.ReferenceSnapshot, error) {
	rawRows, e := t.q.ReadReferencesByIDs(t.ctx, ids)
	if e != nil {
		return nil, safe(e)
	}
	rows, e := decodeMany[snapshotRow](rawRows)
	if e != nil {
		return nil, e
	}
	out := make(map[string]media.ReferenceSnapshot, len(rows))
	for _, row := range rows {
		out[row.Reference.ID] = media.ReferenceSnapshot{File: row.File.value(), Version: row.Version.value(), Reference: row.Reference}
	}
	return out, nil
}

func (t *transaction) Files(p media.Principal, filter media.FileListFilter) ([]media.FileListing, error) {
	type row struct {
		fileRecord
		Protections []media.Protection `json:"protections"`
	}
	noCursor := filter.Cursor == ""
	cursorTime := time.Time{}
	cursorID := ""
	if !noCursor {
		var err error
		cursorTime, cursorID, err = media.ParseFileCursor(filter.Cursor)
		if err != nil {
			return nil, err
		}
	}
	rawRows, e := t.q.ListFiles(t.ctx, db.ListFilesParams{
		OwnerKey: owner(p),
		Column2:  noCursor,
		Column3:  ts(cursorTime),
		Column4:  cursorID,
		Column5:  filter.Purpose,
		Column6:  filter.State,
		Limit:    int32(filter.Limit),
	})
	if e != nil {
		return nil, safe(e)
	}
	rows, e := decodeMany[row](rawRows)
	if e != nil {
		return nil, e
	}
	out := make([]media.FileListing, 0, len(rows))
	for _, r := range rows {
		f := r.File
		f.Owner = r.Owner
		f.NextVersion = r.NextVersion
		var first media.Protection
		if len(r.Protections) > 0 {
			first = r.Protections[0]
		}
		out = append(out, media.FileListing{File: f, Protection: first, Protections: r.Protections})
	}
	return out, nil
}

func (t *transaction) ProfileAvatarReviewCandidates(protection media.Protection, cursor string, limit int) ([]media.ProfileAvatarReviewCandidate, error) {
	var cursorTime time.Time
	var cursorID string
	if cursor != "" {
		var err error
		cursorTime, cursorID, err = media.ParseFileCursor(cursor)
		if err != nil {
			return nil, err
		}
	}
	scope, err := json.Marshal(protection)
	if err != nil {
		return nil, media.ErrInput
	}
	rawRows, err := t.q.ListProfileAvatarReviewCandidates(t.ctx, db.ListProfileAvatarReviewCandidatesParams{
		Column1: scope,
		Column2: cursor == "",
		Column3: ts(cursorTime),
		Column4: cursorID,
		Limit:   int32(limit),
	})
	if err != nil {
		return nil, safe(err)
	}
	rows, err := decodeMany[snapshotRow](rawRows)
	if err != nil {
		return nil, err
	}
	out := make([]media.ProfileAvatarReviewCandidate, 0, len(rows))
	for _, row := range rows {
		out = append(out, media.ProfileAvatarReviewCandidate{File: row.File.value(), Version: row.Version.value()})
	}
	return out, nil
}

func (t *transaction) SaveFile(v media.File) error {
	clean := v
	clean.CreatedAt = clean.CreatedAt.UTC().Truncate(time.Microsecond)
	clean.VersionCount = 0
	clean.LatestVersion = nil
	b, err := marshalJSON(fileRecord{clean.Retired, clean, clean.Owner, clean.NextVersion})
	if err != nil {
		return err
	}
	return safe(t.q.SaveFile(t.ctx, db.SaveFileParams{
		ID:        clean.ID,
		OwnerKey:  owner(clean.Owner),
		CreatedAt: ts(clean.CreatedAt),
		Data:      b,
	}))
}

func (t *transaction) Version(id string) (media.Version, error) {
	raw, e := t.q.GetVersion(t.ctx, id)
	if e != nil {
		return media.Version{}, safe(e)
	}
	v, e := decodeOne[versionRecord](raw)
	return v.value(), e
}

func (t *transaction) Upload(id string) (media.Version, error) {
	raw, e := t.q.GetVersionByUploadID(t.ctx, id)
	if e != nil {
		return media.Version{}, safe(e)
	}
	v, e := decodeOne[versionRecord](raw)
	return v.value(), e
}

func (t *transaction) Reference(id string) (media.Version, media.Reference, error) {
	raw, e := t.q.GetReference(t.ctx, id)
	if e != nil {
		return media.Version{}, media.Reference{}, safe(e)
	}
	ref, e := decodeOne[media.Reference](raw)
	if e != nil {
		return media.Version{}, ref, e
	}
	v, e := t.Version(ref.VersionID)
	return v, ref, e
}

func (t *transaction) Versions(id string) ([]media.Version, error) {
	rawRows, e := t.q.ListVersionsByFile(t.ctx, id)
	if e != nil {
		return nil, safe(e)
	}
	vs, e := decodeMany[versionRecord](rawRows)
	if e != nil {
		return nil, e
	}
	out := make([]media.Version, 0, len(vs))
	for _, v := range vs {
		out = append(out, v.value())
	}
	return out, nil
}

func (t *transaction) ScanVersions(n int, after string) ([]media.Version, error) {
	rawRows, e := t.q.ScanVersions(t.ctx, db.ScanVersionsParams{ID: after, Limit: int32(n)})
	if e != nil {
		return nil, safe(e)
	}
	vs, e := decodeMany[versionRecord](rawRows)
	if e != nil {
		return nil, e
	}
	out := make([]media.Version, 0, len(vs))
	for _, v := range vs {
		out = append(out, v.value())
	}
	return out, nil
}

func (t *transaction) SaveVersion(v media.Version) error {
	b, err := marshalJSON(record(v))
	if err != nil {
		return err
	}
	if e := t.q.SaveVersion(t.ctx, db.SaveVersionParams{
		ID:       v.ID,
		FileID:   v.FileID,
		UploadID: v.UploadID,
		Number:   int32(v.Number),
		State:    v.State,
		Data:     b,
	}); e != nil {
		return safe(e)
	}
	for _, r := range v.References {
		rb, err := marshalJSON(r)
		if err != nil {
			return err
		}
		if e := t.q.SaveReference(t.ctx, db.SaveReferenceParams{
			ID:        r.ID,
			VersionID: r.VersionID,
			Data:      rb,
		}); e != nil {
			return safe(e)
		}
	}
	return nil
}

func (t *transaction) Counts(p media.Principal) (files, open int, err error) {
	row, err := t.q.GetOwnerCounts(t.ctx, owner(p))
	return int(row.FileCount), int(row.OpenCount), safe(err)
}

func (t *transaction) ReadPurposePolicy(purpose string) (media.PurposePolicy, error) {
	raw, err := t.q.ReadPurposePolicy(t.ctx, purpose)
	if err != nil {
		return media.PurposePolicy{}, safe(err)
	}
	return decodeOne[media.PurposePolicy](raw)
}

func (t *transaction) SavePurposePolicy(purpose string, policy media.PurposePolicy) error {
	b, err := marshalJSON(policy)
	if err != nil {
		return err
	}
	return safe(t.q.SavePurposePolicy(t.ctx, db.SavePurposePolicyParams{
		Purpose:  purpose,
		Revision: policy.Revision,
		Data:     b,
	}))
}

func (t *transaction) ReadLifecyclePolicy() (media.LifecyclePolicy, error) {
	raw, err := t.q.ReadLifecyclePolicy(t.ctx)
	if err != nil {
		return media.LifecyclePolicy{}, safe(err)
	}
	return decodeOne[media.LifecyclePolicy](raw)
}

func (t *transaction) SaveLifecyclePolicy(policy media.LifecyclePolicy) error {
	b, err := marshalJSON(policy)
	if err != nil {
		return err
	}
	return safe(t.q.SaveLifecyclePolicy(t.ctx, db.SaveLifecyclePolicyParams{
		Revision: policy.Revision,
		Data:     b,
	}))
}

func (t *transaction) ReadOperationalPolicy() (media.OperationalPolicy, error) {
	raw, err := t.q.ReadOperationalPolicy(t.ctx)
	if err != nil {
		return media.OperationalPolicy{}, safe(err)
	}
	return decodeOne[media.OperationalPolicy](raw)
}

func (t *transaction) SaveOperationalPolicy(policy media.OperationalPolicy) error {
	b, err := marshalJSON(policy)
	if err != nil {
		return err
	}
	return safe(t.q.SaveOperationalPolicy(t.ctx, db.SaveOperationalPolicyParams{
		Revision: policy.Revision,
		Data:     b,
	}))
}

func (t *transaction) Replay(k string, now time.Time) (media.Replay, error) {
	raw, err := t.q.GetReplay(t.ctx, db.GetReplayParams{Key: k, ExpiresAt: ts(now)})
	if err != nil {
		return media.Replay{}, safe(err)
	}
	return decodeOne[media.Replay](raw)
}

func (t *transaction) SaveReplay(v media.Replay) error {
	b, err := marshalJSON(v)
	if err != nil {
		return err
	}
	return safe(t.q.SaveReplay(t.ctx, db.SaveReplayParams{
		Key:       v.Key,
		ExpiresAt: ts(v.CreatedAt.Add(24 * time.Hour)),
		Data:      b,
	}))
}

func (t *transaction) PruneReplays(now time.Time, limit int) error {
	_, err := t.q.PruneReplays(t.ctx, db.PruneReplaysParams{ExpiresAt: ts(now), Limit: int32(limit)})
	return safe(err)
}

func (t *transaction) Job(id string) (media.Job, error) {
	raw, err := t.q.GetJobForUpdate(t.ctx, id)
	if err != nil {
		return media.Job{}, safe(err)
	}
	return decodeOne[media.Job](raw)
}

func (t *transaction) SaveJob(j media.Job) error {
	b, err := marshalJSON(j)
	if err != nil {
		return err
	}
	return safe(t.q.SaveJob(t.ctx, db.SaveJobParams{
		VersionID:   j.VersionID,
		State:       j.State,
		AvailableAt: ts(j.AvailableAt),
		LeaseUntil:  ts(j.LeaseUntil),
		Data:        b,
	}))
}

func (t *transaction) JobTotals(now time.Time) (media.JobTotals, error) {
	var out media.JobTotals
	row, err := t.q.GetJobTotals(t.ctx)
	if err != nil {
		return out, safe(err)
	}
	out.Pending = row.PendingCount
	out.Running = row.RunningCount
	out.Blocked = row.BlockedCount
	if row.OldestPendingAt.Valid {
		stamp := row.OldestPendingAt.Time.UTC()
		out.OldestPendingAt = &stamp
		if now.After(stamp) {
			out.OldestPendingAgeSeconds = int64(now.Sub(stamp) / time.Second)
		}
	}
	return out, nil
}

func (t *transaction) FailedJobs(limit int, after string) ([]media.Job, error) {
	rawRows, err := t.q.ListFailedJobs(t.ctx, db.ListFailedJobsParams{VersionID: after, Limit: int32(limit)})
	if err != nil {
		return nil, safe(err)
	}
	return decodeMany[media.Job](rawRows)
}

func (t *transaction) OutboxStatus(now time.Time) (media.OutboxStatus, error) {
	var out media.OutboxStatus
	row, err := t.q.GetOutboxStatus(t.ctx)
	if err != nil {
		return out, safe(err)
	}
	out.Pending = row.PendingCount
	if row.OldestPendingAt.Valid {
		stamp := row.OldestPendingAt.Time.UTC()
		out.OldestPendingAt = &stamp
		if now.After(stamp) {
			out.OldestPendingAgeSeconds = int64(now.Sub(stamp) / time.Second)
		}
	}
	return out, nil
}

func (t *transaction) BeginVersionCleanup(id string) (bool, error) {
	already, err := t.q.GetVersionCleanupStartedForUpdate(t.ctx, id)
	if err != nil {
		return false, safe(err)
	}
	if already {
		return true, nil
	}
	n, err := t.q.MarkVersionCleanupStarted(t.ctx, id)
	return n == 1, safe(err)
}

func (t *transaction) PruneHistory(now, cutoff time.Time, limit int) (media.PruneResult, error) {
	var out media.PruneResult
	deletedReplays, err := t.q.PruneReplays(t.ctx, db.PruneReplaysParams{ExpiresAt: ts(now), Limit: int32(limit)})
	if err != nil {
		return out, safe(err)
	}
	out.DeletedReplays = deletedReplays
	deletedEvents, err := t.q.PruneDeliveredOutbox(t.ctx, db.PruneDeliveredOutboxParams{
		Column1: ts(cutoff),
		Column2: int32(limit),
	})
	if err != nil {
		return out, safe(err)
	}
	out.DeletedEvents = deletedEvents
	err = t.q.CallPruneTerminalMetadata(t.ctx, int32(limit))
	return out, safe(err)
}

func (t *transaction) Event(e media.Event) error {
	e.SpecVersion = "1.0"
	e.Source = "stuhelper://media"
	e.DataContentType = "application/json"
	e.Data.Revision = e.Revision
	payload, err := marshalJSON(e)
	if err != nil {
		return err
	}
	rev := e.Revision
	if rev < 1 {
		rev = 1
	}
	if _, err := mediaOutbox.Enqueue(t.ctx, t.tx, outbox.Event{
		Topic:       e.Type,
		AggregateID: e.Subject,
		Revision:    rev,
		Payload:     payload,
	}); err != nil {
		return safe(err)
	}
	if err := t.q.NotifyOutbox(t.ctx, media.OutboxChannel); err != nil {
		return safe(err)
	}
	return t.Audit(e)
}

func (t *transaction) Audit(e media.Event) error {
	b, err := marshalJSON(struct {
		Event media.Event     `json:"event"`
		Actor media.Principal `json:"actor"`
	}{e, e.Actor})
	if err != nil {
		return err
	}
	return safe(t.q.InsertAudit(t.ctx, db.InsertAuditParams{ID: e.ID, Column2: b}))
}

func (r *Repository) Claim(ctx context.Context, worker string, now time.Time, lease time.Duration) (media.Job, error) {
	var out media.Job
	e := r.Transaction(ctx, func(tx media.Transaction) error {
		t := tx.(*transaction)
		raw, e := t.q.ClaimNextJob(t.ctx, ts(now))
		if e != nil {
			return safe(e)
		}
		j, e := decodeOne[media.Job](raw)
		if e != nil {
			return e
		}
		j.Generation++
		j.LeaseOwner = worker
		j.LeaseUntil = now.Add(lease)
		j.State = "running"
		out = j
		return tx.SaveJob(j)
	})
	return out, e
}

func (r *Repository) PendingEvents(ctx context.Context, n int) ([]media.Event, error) {
	return r.PendingOutbox(ctx, n, nil)
}

func (r *Repository) PendingOutbox(ctx context.Context, n int, excluded []string) ([]media.Event, error) {
	if n < 1 || n > 100 || len(excluded) > 1000 {
		return nil, media.ErrInput
	}
	if excluded == nil {
		excluded = []string{}
	}
	var out []media.Event
	e := r.Transaction(ctx, func(tx media.Transaction) error {
		rawRows, err := tx.(*transaction).q.ListPendingOutboxEvents(ctx, db.ListPendingOutboxEventsParams{
			Limit:   int32(n),
			Column2: excluded,
		})
		if err != nil {
			return safe(err)
		}
		out, err = decodeMany[media.Event](rawRows)
		return err
	})
	return out, e
}

func (r *Repository) AcknowledgeEvent(ctx context.Context, id string) error {
	return safe(db.New(r.Pool).AcknowledgeOutboxEvent(ctx, id))
}

func (r *Repository) CheckRuntime(ctx context.Context) error {
	q := db.New(r.Pool)
	role, err := q.CheckRuntimeRoleAndSchema(ctx)
	if err != nil || role.Rolsuper.Bool || role.Rolcreatedb.Bool || role.Rolcreaterole.Bool || role.OwnerSchema || role.ForeignAccess {
		return media.ErrDenied
	}
	for _, table := range []string{"media.audit", "media.operational_policy_revisions", "media.lifecycle_policy_revisions", "media.upload_purpose_policy_revisions"} {
		privs, err := q.CheckAppendOnlyTablePrivs(ctx, table)
		if err != nil || !privs.CanRead || !privs.CanAppend || privs.CanChange {
			return media.ErrDenied
		}
	}
	outboxOK, err := q.CheckRuntimeOutboxPrivs(ctx)
	if err != nil || !outboxOK {
		return media.ErrDenied
	}
	return nil
}

// Only the owner's small matching set is considered. Current authorization and
// complete profile equality are checked by Service before selecting a candidate.
func (t *transaction) ReuseCandidates(p media.Principal, r media.UploadRequest) ([]media.Version, error) {
	rows, err := t.ReadReuseCandidates(p, r)
	if err != nil {
		return nil, err
	}
	out := make([]media.Version, 0, len(rows))
	for _, row := range rows {
		out = append(out, row.Version)
	}
	return out, nil
}

func (t *transaction) ReadReuseCandidates(p media.Principal, r media.UploadRequest) ([]media.ReuseCandidate, error) {
	rows, err := t.q.ReadReuseCandidates(t.ctx, db.ReadReuseCandidatesParams{
		OwnerKey: owner(p),
		Column2:  r.Purpose,
		Column3:  r.SHA256,
		Column4:  r.Size,
		Column5:  r.ContentType,
	})
	if err != nil {
		return nil, safe(err)
	}
	out := make([]media.ReuseCandidate, 0, len(rows))
	for _, row := range rows {
		f, err := decodeOne[fileRecord](row.FileData)
		if err != nil {
			return nil, err
		}
		v, err := decodeOne[versionRecord](row.VersionData)
		if err != nil {
			return nil, err
		}
		out = append(out, media.ReuseCandidate{File: f.value(), Version: v.value()})
	}
	return out, nil
}
