-- name: AcquireAdvisoryLock :exec
SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0));

-- name: NotifyOutbox :exec
SELECT pg_notify($1::text, '');

-- name: GetFile :one
SELECT data FROM media.files WHERE id = $1;

-- name: ReadVersionByID :one
SELECT jsonb_build_object('file', f.data, 'version', v.data)::jsonb
FROM media.versions v
JOIN media.files f ON f.id = v.file_id
WHERE v.id = $1;

-- name: ReadVersionByUploadID :one
SELECT jsonb_build_object('file', f.data, 'version', v.data)::jsonb
FROM media.versions v
JOIN media.files f ON f.id = v.file_id
WHERE v.upload_id = $1;

-- name: ReadFileWithVersions :one
SELECT jsonb_build_object(
    'file', f.data,
    'versions', (SELECT jsonb_agg(v.data ORDER BY number) FROM media.versions v WHERE v.file_id = f.id)
)::jsonb
FROM media.files f
WHERE f.id = $1;

-- name: ReadReferencesByIDs :many
SELECT jsonb_build_object('reference', r.data, 'version', v.data, 'file', f.data)::jsonb
FROM media.references r
JOIN media.versions v ON v.id = r.version_id
JOIN media.files f ON f.id = v.file_id
WHERE r.id = ANY($1::text[]);

-- name: ListFiles :many
SELECT (
    f.data || jsonb_build_object(
        'created_at', f.created_at,
        'protections', counts.protections,
        'version_count', counts.cnt,
        'latest_version', jsonb_build_object(
            'id', latest_v.data->>'id',
            'number', latest_v.number,
            'filename', latest_v.data->>'filename',
            'content_type', latest_v.data->>'content_type',
            'size', (latest_v.data->>'size')::bigint,
            'state', latest_v.state,
            'approved', (latest_v.data->>'approved')::boolean,
            'error_code', COALESCE(latest_v.data->>'error_code', '')
        )
    )
)::jsonb
FROM media.files f
JOIN LATERAL (
    SELECT number, state, data
    FROM media.versions
    WHERE file_id = f.id
    ORDER BY number DESC
    LIMIT 1
) latest_v ON true
JOIN LATERAL (
    SELECT
        count(*)::int AS cnt,
        jsonb_agg(DISTINCT CASE WHEN COALESCE((data->>'approved')::boolean, false) THEN data->'profile'->'published' ELSE data->'profile'->'quarantine' END) AS protections
    FROM media.versions
    WHERE file_id = f.id
) counts ON true
WHERE f.owner_key = $1
  AND NOT (f.data @> '{"retired":true}')
  AND ($2::boolean OR (f.created_at, f.id) < ($3::timestamptz, $4::text))
  AND ($5::text = '' OR f.data->>'purpose' = $5::text)
  AND ($6::text = '' OR latest_v.state = $6::text)
ORDER BY f.created_at DESC, f.id DESC
LIMIT $7;

-- name: ListProfileAvatarReviewCandidates :many
SELECT jsonb_build_object('file', f.data || jsonb_build_object('created_at', f.created_at), 'version', v.data)::jsonb
FROM media.files f
JOIN media.versions v ON f.id = v.file_id
WHERE f.data->>'purpose' = 'profile_avatar'
  AND NOT (f.data @> '{"retired":true}' OR f.data @> '{"disabled":true}' OR f.data @> '{"deleting":true}')
  AND v.state = 'awaiting_approval'
  AND v.data->>'avatar_screening_outcome' IN ('pass', 'refer')
  AND v.data->'profile'->'quarantine' = $1::jsonb
  AND COALESCE(v.data->>'object_id', '') <> ''
  AND ($2::boolean OR (f.created_at, v.id) > ($3::timestamptz, $4::text))
ORDER BY f.created_at, v.id
LIMIT $5;

-- name: SaveFile :exec
INSERT INTO media.files(id, owner_key, created_at, data)
VALUES($1, $2, $3, $4)
ON CONFLICT(id) DO UPDATE SET data = EXCLUDED.data;

-- name: GetVersion :one
SELECT data FROM media.versions WHERE id = $1;

-- name: GetVersionByUploadID :one
SELECT data FROM media.versions WHERE upload_id = $1;

-- name: GetReference :one
SELECT data FROM media.references WHERE id = $1;

-- name: ListVersionsByFile :many
SELECT data FROM media.versions WHERE file_id = $1 ORDER BY number LIMIT 101;

-- name: ScanVersions :many
SELECT data FROM media.versions WHERE id > $1 ORDER BY id LIMIT $2;

-- name: SaveVersion :exec
INSERT INTO media.versions(id, file_id, upload_id, number, state, data)
VALUES($1, $2, $3, $4, $5, $6)
ON CONFLICT(id) DO UPDATE SET state = EXCLUDED.state, data = EXCLUDED.data;

-- name: SaveReference :exec
INSERT INTO media.references(id, version_id, data)
VALUES($1, $2, $3)
ON CONFLICT(id) DO UPDATE SET data = EXCLUDED.data;

-- name: GetOwnerCounts :one
SELECT
    (SELECT count(*) FROM media.files f WHERE f.owner_key = $1 AND NOT (f.data @> '{"retired":true}'))::bigint AS file_count,
    (SELECT count(*) FROM media.versions v JOIN media.files f ON f.id = v.file_id WHERE f.owner_key = $1 AND (v.state IN ('created', 'uploading') OR (v.state = 'verifying' AND COALESCE(v.data->>'avatar_screening_outcome', '') <> 'pending')))::bigint AS open_count;

-- name: ReadPurposePolicy :one
SELECT data
FROM media.upload_purpose_policy_revisions
WHERE purpose = $1
ORDER BY revision DESC
LIMIT 1;

-- name: SavePurposePolicy :exec
INSERT INTO media.upload_purpose_policy_revisions(purpose, revision, data)
VALUES($1, $2, $3);

-- name: ReadLifecyclePolicy :one
SELECT data
FROM media.lifecycle_policy_revisions
ORDER BY revision DESC
LIMIT 1;

-- name: SaveLifecyclePolicy :exec
INSERT INTO media.lifecycle_policy_revisions(revision, data)
VALUES($1, $2);

-- name: ReadOperationalPolicy :one
SELECT data
FROM media.operational_policy_revisions
ORDER BY revision DESC
LIMIT 1;

-- name: SaveOperationalPolicy :exec
INSERT INTO media.operational_policy_revisions(revision, data)
VALUES($1, $2);

-- name: GetReplay :one
SELECT data FROM media.replays WHERE key = $1 AND expires_at > $2;

-- name: SaveReplay :exec
INSERT INTO media.replays(key, expires_at, data)
VALUES($1, $2, $3)
ON CONFLICT(key) DO UPDATE SET expires_at = EXCLUDED.expires_at, data = EXCLUDED.data;

-- name: PruneReplays :execrows
WITH expired AS (
    SELECT r2.key FROM media.replays r2
    WHERE r2.expires_at <= $1
    ORDER BY r2.expires_at, r2.key
    LIMIT $2
    FOR UPDATE SKIP LOCKED
)
DELETE FROM media.replays r USING expired e WHERE r.key = e.key;

-- name: GetJobForUpdate :one
SELECT data FROM media.jobs WHERE version_id = $1 FOR UPDATE;

-- name: ClaimNextJob :one
SELECT data
FROM media.jobs
WHERE (state = 'pending' AND available_at <= $1)
   OR (state = 'running' AND lease_until <= $1)
ORDER BY available_at, version_id
FOR UPDATE SKIP LOCKED
LIMIT 1;

-- name: SaveJob :exec
INSERT INTO media.jobs(version_id, state, available_at, lease_until, data)
VALUES($1, $2, $3, $4, $5)
ON CONFLICT(version_id) DO UPDATE SET
    state = EXCLUDED.state,
    available_at = EXCLUDED.available_at,
    lease_until = EXCLUDED.lease_until,
    data = EXCLUDED.data;

-- name: GetJobTotals :one
SELECT
    count(*) FILTER (WHERE state = 'pending')::bigint AS pending_count,
    count(*) FILTER (WHERE state = 'running')::bigint AS running_count,
    count(*) FILTER (WHERE state = 'blocked')::bigint AS blocked_count,
    (MIN(available_at) FILTER (WHERE state = 'pending'))::timestamptz AS oldest_pending_at
FROM media.jobs;

-- name: ListFailedJobs :many
SELECT data
FROM media.jobs
WHERE (state = 'blocked' OR COALESCE((data->>'Attempts')::int, 0) > 0)
  AND version_id > $1
ORDER BY version_id
LIMIT $2;

-- name: GetOutboxStatus :one
SELECT
    count(*)::bigint AS pending_count,
    MIN(NULLIF(payload->>'time', '')::timestamptz)::timestamptz AS oldest_pending_at
FROM media.outbox_events
WHERE status IN ('pending', 'delivering', 'dead_letter');

-- name: GetVersionCleanupStartedForUpdate :one
SELECT cleanup_started FROM media.versions WHERE id = $1 FOR UPDATE;

-- name: MarkVersionCleanupStarted :execrows
UPDATE media.versions
SET cleanup_started = true
WHERE id = $1
  AND NOT EXISTS(
      SELECT 1 FROM media.retention_holds
      WHERE kind = 'content' AND object_id = $1 AND until_at > statement_timestamp()
  );

-- name: PruneDeliveredOutbox :one
SELECT media.prune_delivered_outbox($1::timestamptz, $2::integer)::bigint;

-- name: CallPruneTerminalMetadata :exec
SELECT media.prune_terminal_metadata($1::integer);

-- name: InsertAudit :exec
INSERT INTO media.audit(id, data, occurred_at)
VALUES($1, $2::jsonb, ($2::jsonb#>>'{event,time}')::timestamptz);

-- name: ListPendingOutboxEvents :many
SELECT o.payload
FROM media.outbox_events o
WHERE o.status = 'pending'
  AND o.next_attempt_at <= clock_timestamp()
  AND NOT (o.aggregate_id = ANY(COALESCE($2::text[], ARRAY[]::text[])))
  AND NOT EXISTS (
      SELECT 1 FROM media.outbox_events earlier
      WHERE earlier.aggregate_id = o.aggregate_id
        AND (
            earlier.status IN ('delivering', 'dead_letter')
            OR (earlier.status = 'pending' AND earlier.next_attempt_at > clock_timestamp())
        )
        AND earlier.seq < o.seq
  )
ORDER BY o.seq ASC
LIMIT $1;

-- name: AcknowledgeOutboxEvent :exec
UPDATE media.outbox_events
SET status = 'delivered',
    lease_owner = NULL,
    lease_until = NULL,
    sent_at = COALESCE(sent_at, statement_timestamp())
WHERE (payload->>'id' = $1::text OR id::text = $1::text)
  AND (status = 'pending' OR (status = 'delivering' AND (lease_until IS NULL OR lease_until <= statement_timestamp())));

-- name: CheckRuntimeRoleAndSchema :one
SELECT
    rolsuper,
    rolcreatedb,
    rolcreaterole,
    COALESCE((
        SELECT pg_has_role(current_user, nspowner, 'MEMBER') OR has_schema_privilege(current_user, oid, 'CREATE')
        FROM pg_catalog.pg_namespace WHERE nspname = 'media'
    ), true)::boolean AS owner_schema,
    EXISTS(
        SELECT 1 FROM pg_catalog.pg_namespace
        WHERE nspname NOT IN ('storage', 'media', 'contribution', 'public', 'information_schema')
          AND NOT starts_with(nspname, 'pg_')
          AND has_schema_privilege(current_user, oid, 'USAGE,CREATE')
    )::boolean AS foreign_access
FROM pg_catalog.pg_roles
WHERE rolname = current_user;

-- name: CheckAppendOnlyTablePrivs :one
SELECT
    has_table_privilege($1::text, 'SELECT')::boolean AS can_read,
    has_table_privilege($1::text, 'INSERT')::boolean AS can_append,
    has_table_privilege($1::text, 'UPDATE,DELETE,TRUNCATE')::boolean AS can_change;

-- name: CheckRuntimeOutboxPrivs :one
SELECT (
    has_table_privilege(current_user, 'media.outbox_events', 'SELECT')
    AND has_table_privilege(current_user, 'media.outbox_events', 'INSERT')
    AND has_table_privilege(current_user, 'media.outbox_events', 'UPDATE')
    AND NOT has_table_privilege(current_user, 'media.outbox_events', 'DELETE,TRUNCATE')
    AND has_table_privilege(current_user, 'media.inbox_receipts', 'SELECT')
    AND has_table_privilege(current_user, 'media.inbox_receipts', 'INSERT')
    AND NOT has_table_privilege(current_user, 'media.inbox_receipts', 'UPDATE,DELETE,TRUNCATE')
    AND has_table_privilege(current_user, 'media.inbox_revisions', 'SELECT')
    AND has_table_privilege(current_user, 'media.inbox_revisions', 'INSERT')
    AND has_table_privilege(current_user, 'media.inbox_revisions', 'UPDATE')
    AND NOT has_table_privilege(current_user, 'media.inbox_revisions', 'DELETE,TRUNCATE')
    AND has_function_privilege(current_user, 'media.prune_delivered_outbox(timestamptz, integer)', 'EXECUTE')
)::boolean;

-- name: ReadReuseCandidates :many
SELECT f.data AS file_data, v.data AS version_data
FROM media.versions v
JOIN media.files f ON f.id = v.file_id
WHERE v.owner_key = $1
  AND f.owner_key = $1
  AND f.data->>'purpose' = $2::text
  AND v.data->>'sha256' = $3::text
  AND (v.data->>'size')::bigint = $4::bigint
  AND v.data->>'content_type' = $5::text
  AND v.state IN ('awaiting_approval', 'approved', 'ready')
  AND NOT (f.data->>'disabled')::boolean
  AND NOT (f.data->>'deleting')::boolean
ORDER BY v.id
LIMIT 10;
