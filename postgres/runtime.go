package postgres

import (
	"context"
	"strings"

	storage "github.com/StuHelper/stuhelper-storage"
	"github.com/StuHelper/stuhelper-storage/postgres/internal/db"
)

// CheckRuntime rejects migration/admin identities and missing schema grants.
// It does not create schemas, change permissions, or inspect another module.
func (r *Repository) CheckRuntime(ctx context.Context) error {
	q := db.New(r.Pool)
	allowed, err := q.CheckRuntimeRoleFlags(ctx)
	if err != nil {
		return r.safe("check_runtime", err)
	}
	if !allowed {
		return storage.ErrDenied
	}
	allowed, err = q.CheckRuntimeSchemaAndAuditPrivs(ctx)
	if err != nil {
		return r.safe("check_runtime", err)
	}
	if !allowed {
		return storage.ErrDenied
	}
	allowed, err = q.CheckRuntimeRestrictedIntakePrivs(ctx)
	if err != nil {
		return r.safe("check_restricted_intake", err)
	}
	if !allowed {
		return storage.ErrDenied
	}
	allowed, err = q.CheckRuntimePolicyRevisionPrivs(ctx)
	if err != nil {
		return r.safe("check_storage_policy_revisions", err)
	}
	if !allowed {
		return storage.ErrDenied
	}
	allowed, err = q.CheckRuntimeOutboxPrivs(ctx)
	if err != nil {
		return r.safe("check_storage_outbox", err)
	}
	if !allowed {
		return storage.ErrDenied
	}
	for _, table := range []string{"content_groups", "content_handles", "custody_bindings", "custody_operations", "instances", "contribution_admission_policy", "objects", "replicas", "jobs", "idempotency", "event_streams", "audit", "account_transfer_leases", "account_transfer_pacing"} {
		privileges := "SELECT,INSERT,UPDATE,DELETE"
		if table == "audit" {
			privileges = "SELECT,INSERT"
		}
		if table == "account_transfer_pacing" {
			privileges = "SELECT,INSERT,UPDATE"
		}
		// has_table_privilege with a list means ANY privilege, so test each.
		for _, privilege := range strings.Split(privileges, ",") {
			allowed, err = q.HasTablePrivilege(ctx, db.HasTablePrivilegeParams{
				Column1: "storage." + table,
				Column2: privilege,
			})
			if err != nil {
				return r.safe("check_runtime", err)
			}
			if !allowed {
				return storage.ErrDenied
			}
		}
	}
	return nil
}
