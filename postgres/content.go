package postgres

import (
	"time"

	storage "github.com/StuHelper/stuhelper-storage"
	"github.com/StuHelper/stuhelper-storage/postgres/internal/db"
)

func (t *transaction) ContentGroup(id string) (storage.ContentGroup, error) {
	raw, err := t.q.GetContentGroup(t.ctx, id)
	if err != nil {
		return storage.ContentGroup{}, t.safe("read", err)
	}
	return decodeJSON[storage.ContentGroup](t.obs, "read_decode", raw)
}

func (t *transaction) ActiveContentGroup(fingerprint string) (storage.ContentGroup, error) {
	raw, err := t.q.GetActiveContentGroup(t.ctx, fingerprint)
	if err != nil {
		return storage.ContentGroup{}, t.safe("read", err)
	}
	return decodeJSON[storage.ContentGroup](t.obs, "read_decode", raw)
}

func (t *transaction) SaveContentGroup(g storage.ContentGroup) error {
	b, err := marshalJSON(g)
	if err != nil {
		return err
	}
	return t.safe("save", t.q.SaveContentGroup(t.ctx, db.SaveContentGroupParams{
		ID:          g.ID,
		Fingerprint: g.Fingerprint,
		Active:      g.State == "active",
		Data:        b,
	}))
}

func (t *transaction) ContentHandle(id string) (storage.ContentHandle, error) {
	raw, err := t.q.GetContentHandle(t.ctx, id)
	if err != nil {
		return storage.ContentHandle{}, t.safe("read", err)
	}
	return decodeJSON[storage.ContentHandle](t.obs, "read_decode", raw)
}

func (t *transaction) SaveContentHandle(h storage.ContentHandle) error {
	b, err := marshalJSON(h)
	if err != nil {
		return err
	}
	return t.safe("save", t.q.SaveContentHandle(t.ctx, db.SaveContentHandleParams{
		ID:      h.ID,
		GroupID: h.GroupID,
		Column3: h.SourceGroup,
		Column4: h.PendingGroup,
		Active:  h.State == "active",
		Data:    b,
	}))
}

func (t *transaction) ContentGroupHeld(id string) (bool, error) {
	held, err := t.q.IsContentGroupHeld(t.ctx, id)
	return held, t.safe("content_group_held", err)
}

func (t *transaction) ContentCleanup(limit int, after string) ([]storage.ContentGroup, error) {
	rows, err := t.q.ListContentCleanup(t.ctx, db.ListContentCleanupParams{ID: after, Limit: int32(limit)})
	if err != nil {
		return nil, t.safe("list", err)
	}
	return decodeSlice[storage.ContentGroup](t.obs, "list_decode", rows)
}

func (t *transaction) ExpiredContentHandles(limit int, before time.Time) ([]storage.ContentHandle, error) {
	rows, err := t.q.ListExpiredContentHandles(t.ctx, db.ListExpiredContentHandlesParams{
		Column1: ts(before),
		Limit:   int32(limit),
	})
	if err != nil {
		return nil, t.safe("list", err)
	}
	return decodeSlice[storage.ContentHandle](t.obs, "list_decode", rows)
}
