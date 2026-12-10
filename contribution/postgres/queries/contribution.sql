-- name: AcquireAdvisoryLock :exec
SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0));

-- name: GetContributionForUpdate :one
SELECT data FROM contribution.contributions WHERE id = $1 FOR UPDATE;

-- name: TrySweepContribution :one
SELECT data FROM contribution.contributions WHERE id = $1 FOR UPDATE SKIP LOCKED;

-- name: SaveContribution :exec
INSERT INTO contribution.contributions(id, owner_key, instance_id, data)
VALUES($1, $2, $3, $4)
ON CONFLICT(id) DO UPDATE SET data = EXCLUDED.data;

-- name: ListContributionsByOwner :many
SELECT data
FROM contribution.contributions
WHERE owner_key = $1 AND id > $2
ORDER BY id
LIMIT $3;

-- name: ScanContributions :many
SELECT data
FROM contribution.contributions
WHERE id > $1
ORDER BY id
LIMIT $2;

-- name: ScanContributionsFiltered :many
SELECT data
FROM contribution.contributions
WHERE id > $1
  AND ($2::text = '' OR data->'View'->>'state' = $2::text)
  AND ($3::text = '' OR data->'View'->>'adapter' = $3::text)
ORDER BY id
LIMIT $4;

-- name: ListBoundInstances :many
SELECT instance_id
FROM contribution.contributions
WHERE owner_key = $1 AND instance_id = ANY($2::text[]);

-- name: GetContributionCounts :one
SELECT
    count(*) FILTER(WHERE COALESCE(data->'View'->>'state', '') <> 'exited')::bigint AS total_count,
    count(*) FILTER(WHERE owner_key = $1 AND COALESCE(data->'View'->>'state', '') <> 'exited')::bigint AS owned_count
FROM contribution.contributions;

-- name: ListOwnerContributionData :many
SELECT c.data
FROM contribution.contributions c
WHERE c.owner_key = $1;

-- name: GetJobForUpdate :one
SELECT data FROM contribution.jobs WHERE id = $1 FOR UPDATE;

-- name: ListJobsByIDs :many
SELECT data FROM contribution.jobs WHERE id = ANY($1::text[]);

-- name: SaveJob :exec
INSERT INTO contribution.jobs(id, state, available_at, lease_until, data)
VALUES($1, $2, $3, $4, $5)
ON CONFLICT(id) DO UPDATE SET
    state = EXCLUDED.state,
    available_at = EXCLUDED.available_at,
    lease_until = EXCLUDED.lease_until,
    data = EXCLUDED.data;

-- name: ClaimNextJob :one
SELECT data
FROM contribution.jobs
WHERE (state = 'pending' AND available_at <= $1)
   OR (state = 'running' AND lease_until <= $1)
ORDER BY available_at, id
FOR UPDATE SKIP LOCKED
LIMIT 1;

-- name: GetReplay :one
SELECT data FROM contribution.replays WHERE key = $1;

-- name: SaveReplay :exec
INSERT INTO contribution.replays(key, expires_at, data)
VALUES($1, $2, $3)
ON CONFLICT(key) DO UPDATE SET
    expires_at = EXCLUDED.expires_at,
    data = EXCLUDED.data;

-- name: PruneReplays :execrows
DELETE FROM contribution.replays
WHERE key IN (
    SELECT r.key FROM contribution.replays r
    WHERE r.expires_at <= $1
    ORDER BY r.expires_at
    LIMIT $2
    FOR UPDATE SKIP LOCKED
);

-- name: InsertAudit :exec
INSERT INTO contribution.audit(id, reason, result, data)
VALUES($1, $2, $3, $4);

-- name: ListUnsettledOwnerClosures :many
SELECT c.data
FROM contribution.contributions c
LEFT JOIN contribution.jobs j ON j.id = c.id
WHERE c.owner_key = $1
  AND c.data->'View'->>'state' <> 'exited'
  AND (
      c.data->'View'->>'state' = 'revoked'
      AND c.data->'View'->>'desired_state' = 'revoked'
      AND (c.data->'View'->>'applied_revision')::bigint = (c.data->'View'->>'control_revision')::bigint
      AND COALESCE(j.state, '') = 'complete'
  ) IS NOT TRUE
ORDER BY CASE WHEN c.data->'View'->>'desired_state' = 'revoked' THEN 1 ELSE 0 END, c.id
LIMIT $2;

-- Policy revisions
-- name: GetCurrentPolicyRevision :one
SELECT data FROM contribution.policy_revisions ORDER BY revision DESC LIMIT 1;

-- name: GetPolicyRevisionByRequest :one
SELECT data FROM contribution.policy_revisions WHERE request_key = $1;

-- name: AppendPolicyRevision :exec
INSERT INTO contribution.policy_revisions(revision, request_key, data)
VALUES($1, $2, $3);

-- Audit query
-- name: GetAuditRetentionEpoch :one
SELECT revision FROM contribution.audit_retention WHERE singleton;

-- name: GetCurrentSnapshot :one
SELECT pg_current_snapshot()::text;

-- name: ListAuditRecords :many
SELECT
    id::text AS id,
    audit_actor,
    audit_target,
    audit_action,
    audit_school,
    audit_group,
    reason,
    result,
    audit_time
FROM contribution.audit a
WHERE pg_visible_in_snapshot(recorded_xid, ($1::text)::pg_snapshot)
  AND EXISTS(
      SELECT 1
      FROM jsonb_to_recordset($2::jsonb) s(school text, "group" text, module text)
      WHERE (s.school = '*' OR s.school = a.audit_school)
        AND (s."group" = '*' OR s."group" = a.audit_group)
        AND s.module IN ('*', 'storage-contribution')
  )
  AND ($3::text = '' OR audit_actor = $3::text)
  AND ($4::text = '' OR audit_target = $4::text)
  AND ($5::text = '' OR audit_action = $5::text)
  AND (sqlc.narg('from_time')::timestamptz IS NULL OR audit_time >= sqlc.narg('from_time')::timestamptz)
  AND audit_time < $6::timestamptz
  AND (
      sqlc.narg('before_time')::timestamptz IS NULL
      OR (audit_time, 'storage-contribution' COLLATE "C", id::text COLLATE "C") < (sqlc.narg('before_time')::timestamptz, $7::text COLLATE "C", $8::text COLLATE "C")
  )
ORDER BY audit_time DESC, id::text COLLATE "C" DESC
LIMIT $9;

-- Runtime checks
-- name: CheckRuntimeRoleAndSchema :one
SELECT
    rolsuper,
    rolcreatedb,
    rolcreaterole,
    rolbypassrls,
    COALESCE((
        SELECT nspowner = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = current_user)
        FROM pg_catalog.pg_namespace WHERE nspname = 'contribution'
    ), true)::boolean AS owner_schema,
    has_schema_privilege(current_user, 'contribution', 'USAGE')::boolean AS use_schema,
    has_schema_privilege(current_user, 'contribution', 'CREATE')::boolean AS create_schema,
    EXISTS(
        SELECT 1 FROM pg_catalog.pg_namespace
        WHERE nspname NOT IN ('storage', 'media', 'contribution')
          AND nspname <> 'information_schema'
          AND NOT starts_with(nspname, 'pg_')
          AND has_schema_privilege(current_user, oid, 'USAGE,CREATE')
    )::boolean AS foreign_access
FROM pg_catalog.pg_roles
WHERE rolname = current_user;

-- name: CheckRuntimeAuditPrivs :one
SELECT
    has_table_privilege(current_user, 'contribution.audit', 'SELECT')::boolean AS can_read,
    has_table_privilege(current_user, 'contribution.audit', 'INSERT')::boolean AS can_write,
    has_table_privilege(current_user, 'contribution.audit', 'UPDATE,DELETE,TRUNCATE')::boolean AS can_change;

-- name: CheckRuntimePolicyPrivs :one
SELECT
    has_table_privilege(current_user, 'contribution.policy_revisions', 'SELECT')::boolean AS can_read,
    has_table_privilege(current_user, 'contribution.policy_revisions', 'INSERT')::boolean AS can_write,
    has_table_privilege(current_user, 'contribution.policy_revisions', 'UPDATE,DELETE,TRUNCATE')::boolean AS can_change;

-- name: CheckRuntimeEpochPrivs :one
SELECT
    has_table_privilege(current_user, 'contribution.audit_retention', 'SELECT')::boolean AS can_read,
    has_table_privilege(current_user, 'contribution.audit_retention', 'INSERT,UPDATE,DELETE,TRUNCATE')::boolean AS can_change;

-- name: HasTablePrivilege :one
SELECT has_table_privilege(current_user, $1::text, $2::text)::boolean;
