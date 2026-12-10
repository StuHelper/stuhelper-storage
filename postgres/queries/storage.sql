-- name: AcquireAdvisoryLock :exec
SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0));

-- name: NotifyOutbox :exec
SELECT pg_notify('storage_outbox', $1::text);

-- name: GetJobSnapshot :one
SELECT data FROM storage.jobs WHERE id = $1;

-- name: GetJobForUpdate :one
SELECT data FROM storage.jobs WHERE id = $1 FOR UPDATE;

-- name: ClaimNextJob :one
SELECT data
FROM storage.jobs
WHERE (state = 'pending' AND available_at <= $1)
   OR (state = 'running' AND lease_until <= $1)
ORDER BY available_at, id
LIMIT 1
FOR UPDATE SKIP LOCKED;

-- name: SaveJob :exec
INSERT INTO storage.jobs(id, object_id, state, available_at, lease_until, completed_at, data)
VALUES(
    $1,
    $2,
    $3,
    $4,
    $5,
    CASE WHEN $3::text = 'done' THEN COALESCE(sqlc.narg('completed_at')::timestamptz, now()) END,
    $6
)
ON CONFLICT(id) DO UPDATE SET
    state = EXCLUDED.state,
    available_at = EXCLUDED.available_at,
    lease_until = EXCLUDED.lease_until,
    completed_at = CASE WHEN EXCLUDED.state = 'done' THEN COALESCE(storage.jobs.completed_at, EXCLUDED.completed_at) ELSE NULL END,
    data = EXCLUDED.data;

-- name: CountOutstandingJobs :one
SELECT count(*)::bigint
FROM (
    SELECT 1 FROM storage.jobs
    WHERE id <> $1 AND state IN ('pending', 'running')
    LIMIT $2
) bounded;

-- name: GetJobTotals :one
SELECT
    count(*) FILTER (WHERE state = 'pending')::bigint AS pending_count,
    count(*) FILTER (WHERE state = 'running')::bigint AS running_count,
    count(*) FILTER (WHERE state = 'blocked')::bigint AS blocked_count
FROM storage.jobs
WHERE state IN ('pending', 'running', 'blocked');

-- name: ListFailedJobsFiltered :many
SELECT data
FROM storage.jobs
WHERE id > $1
  AND state IN ('pending', 'running', 'blocked')
  AND COALESCE(data->>'error_code', '') <> ''
  AND ($2::text = '' OR state = $2::text)
  AND ($3::text = '' OR data->>'kind' = $3::text)
  AND ($4::text = '' OR data->>'error_code' = $4::text)
ORDER BY id
LIMIT $5;

-- name: CountInstanceReplicas :one
SELECT count(*)::bigint
FROM storage.replicas
WHERE instance_id = $1 AND data->>'state' <> 'deleted';

-- name: SumHeldReservationBytes :one
SELECT COALESCE(sum((data->>'size')::bigint), 0)::bigint
FROM storage.replicas
WHERE instance_id = $1
  AND data->>'state' = 'held'
  AND (data->>'reserved')::boolean
  AND NOT (data->>'issued_write')::boolean;

-- name: HasActiveWrites :one
SELECT EXISTS(
    SELECT 1 FROM storage.jobs
    WHERE data->>'replica_id' = $1::text
      AND data->>'kind' IN ('ingest', 'replicate')
      AND state = 'running'
      AND lease_until > $2
);

-- name: GetInstanceForUpdate :one
SELECT (CASE WHEN closure_draining THEN data || '{"closure_draining":true}'::jsonb ELSE data END)::jsonb AS data
FROM storage.instances
WHERE id = $1
FOR UPDATE;

-- name: GetInstanceSnapshot :one
SELECT (CASE WHEN closure_draining THEN data || '{"closure_draining":true}'::jsonb ELSE data END)::jsonb AS data
FROM storage.instances
WHERE id = $1;

-- name: ListInstanceSnapshots :many
SELECT (CASE WHEN closure_draining THEN data || '{"closure_draining":true}'::jsonb ELSE data END)::jsonb AS data
FROM storage.instances
WHERE id = ANY($1::text[]);

-- name: ListContributionCandidates :many
SELECT i.data
FROM storage.instances i
WHERE NOT i.closure_draining
  AND i.id > $1
  AND i.data->>'owner_domain' = $2::text
  AND i.data->>'ownership' = 'contributor'
  AND i.data->>'state' = 'paused'
  AND (i.data->>'authorized')::boolean
  AND (i.data->>'expires_at')::timestamptz > $3::timestamptz
  AND (i.data->'contribution_control' IS NULL OR i.data->'contribution_control' = 'null'::jsonb)
  AND (i.data->>'used')::bigint = 0
  AND (i.data->>'reserved')::bigint = 0
  AND NOT EXISTS(SELECT 1 FROM storage.replicas r WHERE r.instance_id = i.id AND r.data->>'state' <> 'deleted')
ORDER BY i.id
LIMIT $4;

-- name: GetContributionAdmissionPolicy :one
SELECT data FROM storage.contribution_admission_policy WHERE singleton;

-- name: SaveContributionAdmissionPolicy :exec
INSERT INTO storage.contribution_admission_policy(singleton, data)
VALUES(true, $1)
ON CONFLICT(singleton) DO UPDATE SET data = EXCLUDED.data;

-- name: ListInstances :many
SELECT (CASE WHEN closure_draining THEN data || '{"closure_draining":true}'::jsonb ELSE data END)::jsonb AS data
FROM storage.instances
WHERE id > $1
ORDER BY id
LIMIT $2;

-- name: GetFallbackAlertPercent :one
SELECT alert_percent
FROM storage.fallback_alert_revisions
WHERE instance_id = $1
ORDER BY revision DESC
LIMIT 1;

-- name: InsertFallbackAlertRevision :exec
INSERT INTO storage.fallback_alert_revisions(instance_id, revision, alert_percent)
VALUES($1, $2, $3);

-- name: ProjectFallbackAlert :execrows
UPDATE storage.instances
SET data = jsonb_set(jsonb_set(data, '{alert_percent}', to_jsonb($3::integer)), '{revision}', to_jsonb($2::bigint))
WHERE id = $1
  AND data->>'adapter' = 'cos'
  AND data->>'ownership' = 'fallback';

-- name: SaveInstance :exec
INSERT INTO storage.instances(id, account_domain, data)
VALUES($1, $2, $3)
ON CONFLICT(id) DO UPDATE SET
    account_domain = EXCLUDED.account_domain,
    data = EXCLUDED.data;

-- name: IsInstanceBusy :one
SELECT (
    EXISTS(SELECT 1 FROM storage.replicas r1 WHERE r1.instance_id = $1 AND r1.data->>'state' <> 'deleted')
    OR EXISTS(
        SELECT 1
        FROM storage.jobs j
        JOIN storage.replicas r2 ON r2.id = j.data->>'replica_id'
        WHERE r2.instance_id = $1 AND j.state <> 'done'
    )
)::boolean;

-- name: DeleteDoneJobsForInstance :exec
DELETE FROM storage.jobs
WHERE state = 'done'
  AND data->>'replica_id' IN (SELECT r.id FROM storage.replicas r WHERE r.instance_id = $1);

-- name: DeleteDeletedReplicasForInstance :exec
DELETE FROM storage.replicas
WHERE instance_id = $1 AND data->>'state' = 'deleted';

-- name: DeleteRevokedInstanceRow :execrows
DELETE FROM storage.instances
WHERE id = $1
  AND data->>'state' = 'revoked'
  AND NOT (data->>'authorized')::boolean
  AND (data->>'used')::bigint = 0
  AND (data->>'reserved')::bigint = 0;

-- name: GetObjectForUpdate :one
SELECT data FROM storage.objects WHERE id = $1 FOR UPDATE;

-- name: GetObjectSnapshot :one
SELECT data FROM storage.objects WHERE id = $1;

-- name: ListObjects :many
SELECT data FROM storage.objects WHERE id > $1 ORDER BY id LIMIT $2;

-- name: ListActiveObjects :many
SELECT data FROM storage.objects WHERE id > $1 AND data->>'state' <> 'deleted' ORDER BY id LIMIT $2;

-- name: SaveObject :exec
INSERT INTO storage.objects(id, data)
VALUES($1, $2)
ON CONFLICT(id) DO UPDATE SET data = EXCLUDED.data;

-- name: ListReplicasByObject :many
SELECT data FROM storage.replicas WHERE object_id = $1 ORDER BY instance_id;

-- name: ListReplicasByObjects :many
SELECT data FROM storage.replicas WHERE object_id = ANY($1::text[]) ORDER BY object_id, instance_id;

-- name: SaveReplica :exec
INSERT INTO storage.replicas(id, object_id, instance_id, data)
VALUES($1, $2, $3, $4)
ON CONFLICT(id) DO UPDATE SET data = EXCLUDED.data;

-- name: GetIdempotencyForUpdate :one
SELECT data FROM storage.idempotency WHERE key = $1 FOR UPDATE;

-- name: SaveIdempotency :exec
INSERT INTO storage.idempotency(key, expires_at, data)
VALUES($1, $2, $3)
ON CONFLICT(key) DO UPDATE SET
    expires_at = EXCLUDED.expires_at,
    data = EXCLUDED.data;

-- name: PurgeExpiredIdempotency :execrows
DELETE FROM storage.idempotency
WHERE ctid IN (
    SELECT i.ctid FROM storage.idempotency i
    WHERE i.expires_at <= $1
    ORDER BY i.expires_at
    LIMIT $2
    FOR UPDATE SKIP LOCKED
);

-- name: PurgeDeliveredOutbox :one
SELECT storage.prune_delivered_outbox($1::timestamptz, $2::integer)::bigint;

-- name: PurgeCompletedJobs :execrows
DELETE FROM storage.jobs
WHERE ctid IN (
    SELECT j.ctid FROM storage.jobs j
    WHERE j.state = 'done' AND j.completed_at <= $1
    ORDER BY j.completed_at
    LIMIT $2
    FOR UPDATE SKIP LOCKED
);

-- name: PurgeOrphanCustodyOperations :execrows
DELETE FROM storage.custody_operations
WHERE ctid IN (
    SELECT o.ctid FROM storage.custody_operations o
    WHERE o.orphan_purge_after < $1
    ORDER BY o.orphan_purge_after
    LIMIT $2
    FOR UPDATE SKIP LOCKED
);

-- name: PurgeCompletedCustodyOperations :execrows
DELETE FROM storage.custody_operations
WHERE ctid IN (
    SELECT o.ctid
    FROM storage.custody_operations o
    WHERE o.orphan_purge_after IS NULL
      AND COALESCE((o.data->>'Complete')::boolean, false)
      AND o.completed_at <= $1
      AND NOT EXISTS (
          SELECT 1 FROM storage.custody_bindings b
          WHERE b.data->>'request_id' = o.id AND b.data->>'state' <> 'ready'
      )
    ORDER BY o.completed_at
    LIMIT $2
    FOR UPDATE SKIP LOCKED
);

-- name: NextEventStreamRevision :one
INSERT INTO storage.event_streams(subject, revision)
VALUES($1, 1)
ON CONFLICT(subject) DO UPDATE SET revision = storage.event_streams.revision + 1
RETURNING revision;

-- name: InsertAudit :exec
INSERT INTO storage.audit(id, reason, result, audit_school, data)
VALUES($1, $2, $3, $4, $5);

-- name: ListPendingOutboxEventsAfter :many
SELECT o.seq, o.payload
FROM storage.outbox_events o
WHERE o.status = 'pending'
  AND o.next_attempt_at <= clock_timestamp()
  AND o.seq > $1::bigint
  AND NOT (o.aggregate_id = ANY($2::text[]))
  AND NOT EXISTS (
      SELECT 1 FROM storage.outbox_events earlier
      WHERE earlier.aggregate_id = o.aggregate_id
        AND (
            earlier.status IN ('delivering', 'dead_letter')
            OR (earlier.status = 'pending' AND earlier.next_attempt_at > clock_timestamp())
        )
        AND earlier.seq < o.seq
  )
ORDER BY o.seq ASC
LIMIT $3;

-- name: AcknowledgeOutboxEvent :exec
UPDATE storage.outbox_events
SET status = 'delivered',
    lease_owner = NULL,
    lease_until = NULL,
    sent_at = COALESCE(sent_at, GREATEST(now(), COALESCE(NULLIF(payload->>'time', '')::timestamptz, now())))
WHERE (payload->>'id' = $1::text OR id::text = $1::text)
  AND (status = 'pending' OR (status = 'delivering' AND (lease_until IS NULL OR lease_until <= statement_timestamp())));

-- Content groups & handles
-- name: GetContentGroup :one
SELECT data FROM storage.content_groups WHERE id = $1;

-- name: GetActiveContentGroup :one
SELECT data FROM storage.content_groups WHERE fingerprint = $1 AND active;

-- name: SaveContentGroup :exec
INSERT INTO storage.content_groups(id, fingerprint, active, data)
VALUES($1, $2, $3, $4)
ON CONFLICT(id) DO UPDATE SET active = EXCLUDED.active, data = EXCLUDED.data;

-- name: GetContentHandle :one
SELECT data FROM storage.content_handles WHERE id = $1;

-- name: SaveContentHandle :exec
INSERT INTO storage.content_handles(id, group_id, source_group_id, pending_group_id, active, data)
VALUES($1, $2, NULLIF($3::text, ''), NULLIF($4::text, ''), $5, $6)
ON CONFLICT(id) DO UPDATE SET
    group_id = EXCLUDED.group_id,
    source_group_id = EXCLUDED.source_group_id,
    pending_group_id = EXCLUDED.pending_group_id,
    active = EXCLUDED.active,
    data = EXCLUDED.data;

-- name: IsContentGroupHeld :one
SELECT (
    EXISTS(SELECT 1 FROM storage.content_handles h WHERE h.group_id = $1 AND h.active)
    OR EXISTS(SELECT 1 FROM storage.content_handles h WHERE h.source_group_id = $1 AND h.active)
    OR EXISTS(SELECT 1 FROM storage.content_handles h WHERE h.pending_group_id = $1 AND h.active)
    OR EXISTS(SELECT 1 FROM storage.content_handles h WHERE h.data->>'prepared_group' = $1::text AND h.active)
)::boolean;

-- name: ListContentCleanup :many
SELECT data
FROM storage.content_groups
WHERE NOT active AND data->>'state' = 'deleting' AND id > $1
ORDER BY data->>'cleanup_checked_at', id
LIMIT $2;

-- name: ListExpiredContentHandles :many
SELECT data
FROM storage.content_handles
WHERE active
  AND jsonb_array_length(data->'references') = 0
  AND (data->>'created_at')::timestamptz <= $1::timestamptz
ORDER BY data->>'created_at', id
LIMIT $2;

-- Custody
-- name: GetCustodyTermPolicy :one
SELECT revision, max_term_seconds
FROM storage.custody_term_policy_revisions
ORDER BY revision DESC
LIMIT 1;

-- name: AppendCustodyTermPolicy :exec
INSERT INTO storage.custody_term_policy_revisions(revision, max_term_seconds)
VALUES($1, $2);

-- name: GetCustodyBinding :one
SELECT data FROM storage.custody_bindings WHERE id = $1;

-- name: GetCustodyOperation :one
SELECT data FROM storage.custody_operations WHERE id = $1;

-- name: SaveCustodyBinding :exec
INSERT INTO storage.custody_bindings(id, owner_issuer, owner_subject, account_domain, data)
VALUES($1, $2, $3, NULLIF($4::text, ''), $5)
ON CONFLICT(id) DO UPDATE SET
    account_domain = EXCLUDED.account_domain,
    data = EXCLUDED.data
WHERE storage.custody_bindings.owner_issuer = EXCLUDED.owner_issuer
  AND storage.custody_bindings.owner_subject = EXCLUDED.owner_subject;

-- name: HasCustodyPendingWrites :one
SELECT EXISTS(
    SELECT 1 FROM storage.custody_operations
    WHERE data->>'BindingID' = $1::text
      AND NOT (data->>'Complete')::boolean
      AND ((data->>'LeaseUntil')::timestamptz > $2::timestamptz OR COALESCE(data->'Result', 'null'::jsonb) <> 'null'::jsonb)
);

-- name: DeleteCustodyBindingRow :execrows
DELETE FROM storage.custody_bindings
WHERE id = $1 AND owner_issuer = $2 AND owner_subject = $3;

-- name: MarkOrphanCustodyOperations :exec
UPDATE storage.custody_operations
SET orphan_purge_after = COALESCE((data->>'AttemptedAt')::timestamptz, $2::timestamptz) + interval '5 minutes'
WHERE data->>'BindingID' = $1::text;

-- name: SaveCustodyOperation :exec
INSERT INTO storage.custody_operations(id, completed_at, data)
VALUES($1, sqlc.narg('completed_at')::timestamptz, $2)
ON CONFLICT(id) DO UPDATE SET
    completed_at = EXCLUDED.completed_at,
    data = EXCLUDED.data;

-- name: GetOwnedCustodyBinding :one
SELECT b.data
FROM storage.custody_bindings b
WHERE b.owner_issuer = $1 AND b.owner_subject = $2 AND b.id = $4
UNION ALL
SELECT jsonb_build_object(
    'id', i.id,
    'adapter', 'bhpan',
    'state', 'ready',
    'revision', (i.data->>'credential_revision')::bigint,
    'authorization_expires_at', i.data->'expires_at',
    'request_id', '',
    'last_error', '',
    'Owner', jsonb_build_object('issuer', $1::text, 'subject', $2::text),
    'AccountDomain', i.account_domain,
    'Instance', i.data
) AS data
FROM storage.instances i
WHERE i.id = $4
  AND i.data->>'ownership' = 'contributor'
  AND i.data->>'owner_domain' = $3::text
  AND i.data->>'adapter' = 'bhpan'
  AND i.data->>'state' <> 'revoked'
  AND COALESCE(i.data->>'contribution_approval', '') <> ''
  AND NOT EXISTS (SELECT 1 FROM storage.custody_bindings b2 WHERE b2.id = i.id)
LIMIT 1;

-- name: ListAllCustodyBindings :many
SELECT data FROM storage.custody_bindings WHERE id > $1 ORDER BY id LIMIT $2;

-- name: ListOwnedCustodyBindings :many
SELECT b.id, b.data
FROM storage.custody_bindings b
WHERE b.owner_issuer = $1 AND b.owner_subject = $2 AND b.id > $4
UNION ALL
SELECT i.id, jsonb_build_object(
    'id', i.id,
    'adapter', 'bhpan',
    'state', 'ready',
    'revision', (i.data->>'credential_revision')::bigint,
    'authorization_expires_at', i.data->'expires_at',
    'request_id', '',
    'last_error', '',
    'Owner', jsonb_build_object('issuer', $1::text, 'subject', $2::text),
    'AccountDomain', i.account_domain,
    'Instance', i.data
) AS data
FROM storage.instances i
WHERE i.id > $4
  AND i.data->>'ownership' = 'contributor'
  AND i.data->>'owner_domain' = $3::text
  AND i.data->>'adapter' = 'bhpan'
  AND i.data->>'state' <> 'revoked'
  AND COALESCE(i.data->>'contribution_approval', '') <> ''
  AND NOT EXISTS (SELECT 1 FROM storage.custody_bindings b2 WHERE b2.id = i.id)
ORDER BY 1
LIMIT $5;

-- name: CountAllActiveCustodyBindings :one
SELECT count(*)::bigint
FROM storage.custody_bindings b
WHERE COALESCE(b.data->'Instance'->>'id', '') <> ''
   OR b.data->>'state' = 'pending'
   OR (b.data->>'state' = 'blocked' AND EXISTS(
       SELECT 1 FROM storage.custody_operations o
       WHERE o.id = b.data->>'request_id'
         AND o.data->'Result' IS NOT NULL
         AND o.data->'Result' <> 'null'::jsonb
   ));

-- name: CountOwnedActiveCustodyBindings :one
SELECT count(*)::bigint
FROM storage.custody_bindings b
WHERE b.owner_issuer = $1 AND b.owner_subject = $2
  AND (
      COALESCE(b.data->'Instance'->>'id', '') <> ''
      OR b.data->>'state' = 'pending'
      OR (b.data->>'state' = 'blocked' AND EXISTS(
          SELECT 1 FROM storage.custody_operations o
          WHERE o.id = b.data->>'request_id'
            AND o.data->'Result' IS NOT NULL
            AND o.data->'Result' <> 'null'::jsonb
      ))
  );

-- name: CountPendingCustodyOperations :one
SELECT count(*)::bigint
FROM storage.custody_operations o
WHERE NOT COALESCE((o.data->>'Complete')::boolean, false)
  AND EXISTS(
      SELECT 1 FROM storage.custody_bindings b
      WHERE b.id = o.data->>'BindingID'
        AND b.data->>'request_id' = o.id
        AND (
            b.data->>'state' = 'pending'
            OR (b.data->>'state' = 'blocked' AND o.data->'Result' <> 'null'::jsonb)
        )
  );

-- name: ListRecentCustodyOperations :many
SELECT o.data
FROM storage.custody_operations o
WHERE o.data->'Owner'->>'issuer' = $1::text
  AND o.data->'Owner'->>'subject' = $2::text
  AND (o.data->>'AttemptedAt')::timestamptz >= $3::timestamptz;

-- name: ListOwnerCustodyOperations :many
SELECT o.data
FROM storage.custody_operations o
WHERE o.data->'Owner'->>'issuer' = $1::text
  AND o.data->'Owner'->>'subject' = $2::text;

-- name: IsOwnerClosureFinalizing :one
SELECT EXISTS(
    SELECT 1 FROM storage.owner_closures
    WHERE owner_domain = $1 AND finalizing AND NOT cancelled
);

-- Owner closures
-- name: UpsertOwnerClosure :one
INSERT INTO storage.owner_closures(closure_id, owner_domain, cancelled)
VALUES($1, $2, $3)
ON CONFLICT(closure_id) DO UPDATE SET
    cancelled = storage.owner_closures.cancelled OR EXCLUDED.cancelled,
    changed_at = CASE
        WHEN NOT storage.owner_closures.cancelled AND EXCLUDED.cancelled THEN statement_timestamp()
        ELSE storage.owner_closures.changed_at
    END
WHERE storage.owner_closures.owner_domain = EXCLUDED.owner_domain
RETURNING (NOT cancelled)::boolean AS effective;

-- name: HasActiveOwnerClosure :one
SELECT EXISTS(
    SELECT 1 FROM storage.owner_closures
    WHERE owner_domain = $1 AND NOT cancelled
);

-- name: SetOwnerInstancesClosureDraining :exec
UPDATE storage.instances
SET closure_draining = $2
WHERE data->>'ownership' = 'contributor'
  AND data->>'owner_domain' = $1::text
  AND closure_draining <> $2;

-- name: IsOwnerDrainComplete :one
SELECT (
    EXISTS(SELECT 1 FROM storage.owner_closures WHERE owner_domain = $1 AND closure_id = $2 AND NOT cancelled)
    AND NOT EXISTS(
        SELECT 1 FROM storage.instances i
        WHERE i.data->>'ownership' = 'contributor'
          AND i.data->>'owner_domain' = $1::text
          AND (
              NOT i.closure_draining
              OR (i.data->>'used')::bigint <> 0
              OR (i.data->>'reserved')::bigint <> 0
              OR EXISTS(SELECT 1 FROM storage.replicas r WHERE r.instance_id = i.id AND r.data->>'state' <> 'deleted')
          )
    )
)::boolean;

-- name: ListOwnerInstances :many
SELECT (CASE WHEN closure_draining THEN data || '{"closure_draining":true}'::jsonb ELSE data END)::jsonb AS data
FROM storage.instances
WHERE data->>'ownership' = 'contributor'
  AND data->>'owner_domain' = $1::text
  AND id > $2
ORDER BY id
LIMIT $3;

-- name: HasPendingOwnerCustodyOperations :one
SELECT EXISTS(
    SELECT 1 FROM storage.custody_operations
    WHERE completed_at IS NULL
      AND data->'Owner'->>'issuer' = $1::text
      AND data->'Owner'->>'subject' = $2::text
);

-- name: MarkOwnerClosureFinalizing :exec
UPDATE storage.owner_closures
SET finalizing = true
WHERE closure_id = $1 AND owner_domain = $2 AND NOT cancelled;

-- name: GetOwnerCleanup :one
SELECT instance_cursor, binding_cursor, instances_done, bindings_done
FROM storage.owner_closures
WHERE owner_domain = $1 AND closure_id = $2 AND finalizing AND NOT cancelled;

-- name: AdvanceOwnerCleanup :execrows
UPDATE storage.owner_closures
SET instance_cursor = $7::text,
    binding_cursor = $8::text,
    instances_done = $9::boolean,
    bindings_done = $10::boolean
WHERE owner_domain = $1
  AND closure_id = $2
  AND finalizing
  AND NOT cancelled
  AND instance_cursor = $3::text
  AND binding_cursor = $4::text
  AND instances_done = $5::boolean
  AND bindings_done = $6::boolean;

-- name: RecordClosureCompletion :exec
UPDATE storage.owner_closures
SET completed_at = $3
WHERE owner_domain = $1
  AND closure_id = $2
  AND instances_done
  AND bindings_done
  AND completed_at IS NULL;

-- name: PruneClosureMarkers :one
WITH due AS (
    SELECT closure_id
    FROM storage.owner_closures
    WHERE ((COALESCE(completed_at, CASE WHEN cancelled THEN changed_at END) AT TIME ZONE 'Asia/Shanghai') + interval '12 months') AT TIME ZONE 'Asia/Shanghai' <= statement_timestamp()
    ORDER BY COALESCE(completed_at, changed_at), closure_id
    LIMIT $1
    FOR UPDATE SKIP LOCKED
), removed AS (
    DELETE FROM storage.owner_closures o USING due WHERE o.closure_id = due.closure_id RETURNING 1
)
SELECT count(*)::bigint FROM removed;

-- Restricted intake
-- name: GetRestrictedIntake :one
SELECT revision, paused FROM storage.restricted_intake WHERE singleton;

-- name: GetRestrictedIntakeForShare :one
SELECT revision, paused FROM storage.restricted_intake WHERE singleton FOR SHARE;

-- name: UpdateRestrictedIntake :execrows
UPDATE storage.restricted_intake
SET paused = $1, revision = revision + 1
WHERE singleton AND revision = $2;

-- Transfer policy & pacing
-- name: GetTransferPolicy :one
SELECT revision, account_transfers, account_bytes_per_second
FROM storage.transfer_policy_revisions
ORDER BY revision DESC
LIMIT 1;

-- name: SaveTransferPolicy :exec
INSERT INTO storage.transfer_policy_revisions(revision, account_transfers, account_bytes_per_second)
VALUES($1, $2, $3);

-- name: DeleteExpiredAccountTransferLeases :exec
DELETE FROM storage.account_transfer_leases
WHERE expires_at <= statement_timestamp();

-- name: AdmitAccountTransfer :execrows
INSERT INTO storage.account_transfer_leases(id, account_domain, bytes_per_second, expires_at)
SELECT $1, $2, $3, statement_timestamp() + make_interval(secs => $5::float8)
FROM storage.account_transfer_leases
WHERE account_domain = $2 AND expires_at > statement_timestamp()
HAVING count(*) < $4::bigint AND coalesce(max(bytes_per_second), 0) <= $3;

-- name: RenewAccountTransfer :execrows
UPDATE storage.account_transfer_leases
SET expires_at = statement_timestamp() + make_interval(secs => $2::float8)
WHERE id = $1 AND expires_at > statement_timestamp();

-- name: ReleaseAccountTransfer :exec
DELETE FROM storage.account_transfer_leases WHERE id = $1;

-- name: ReserveAccountBytes :one
INSERT INTO storage.account_transfer_pacing(account_domain, next_at)
SELECT account_domain, statement_timestamp() + make_interval(secs => greatest(0.000001, $2::float8 / bytes_per_second))
FROM storage.account_transfer_leases
WHERE id = $1 AND expires_at > statement_timestamp()
ON CONFLICT(account_domain) DO UPDATE SET
    next_at = greatest(storage.account_transfer_pacing.next_at, statement_timestamp()) + (EXCLUDED.next_at - statement_timestamp())
RETURNING greatest(0, extract(epoch FROM next_at - clock_timestamp()))::float8;

-- Audit query
-- name: GetAuditRetentionEpoch :one
SELECT revision FROM storage.audit_retention WHERE singleton;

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
FROM storage.audit a
WHERE pg_visible_in_snapshot(recorded_xid, ($1::text)::pg_snapshot)
  AND EXISTS(
      SELECT 1
      FROM jsonb_to_recordset($2::jsonb) s(school text, "group" text, module text)
      WHERE (s.school = '*' OR s.school = a.audit_school)
        AND (s."group" = '*' OR s."group" = a.audit_group)
        AND s.module IN ('*', 'storage')
  )
  AND ($3::text = '' OR audit_actor = $3::text)
  AND ($4::text = '' OR audit_target = $4::text)
  AND ($5::text = '' OR audit_action = $5::text)
  AND (sqlc.narg('from_time')::timestamptz IS NULL OR audit_time >= sqlc.narg('from_time')::timestamptz)
  AND audit_time < $6::timestamptz
  AND (
      sqlc.narg('before_time')::timestamptz IS NULL
      OR (audit_time, 'storage' COLLATE "C", id::text COLLATE "C") < (sqlc.narg('before_time')::timestamptz, $7::text COLLATE "C", $8::text COLLATE "C")
  )
ORDER BY audit_time DESC, id::text COLLATE "C" DESC
LIMIT $9;

-- Runtime privilege checks
-- name: CheckRuntimeRoleFlags :one
SELECT (NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole)::boolean
FROM pg_catalog.pg_roles
WHERE rolname = current_user;

-- name: CheckRuntimeSchemaAndAuditPrivs :one
SELECT (
    has_schema_privilege(current_user, 'storage', 'USAGE')
    AND NOT has_schema_privilege(current_user, 'storage', 'CREATE')
    AND NOT has_table_privilege(current_user, 'storage.audit', 'UPDATE')
    AND NOT has_table_privilege(current_user, 'storage.audit', 'DELETE')
    AND NOT has_table_privilege(current_user, 'storage.audit', 'TRUNCATE')
    AND has_table_privilege(current_user, 'storage.audit_retention', 'SELECT')
    AND NOT has_table_privilege(current_user, 'storage.audit_retention', 'INSERT')
    AND NOT has_table_privilege(current_user, 'storage.audit_retention', 'UPDATE')
    AND NOT has_table_privilege(current_user, 'storage.audit_retention', 'DELETE')
    AND NOT has_table_privilege(current_user, 'storage.audit_retention', 'TRUNCATE')
)::boolean;

-- name: CheckRuntimeRestrictedIntakePrivs :one
SELECT (
    has_table_privilege(current_user, 'storage.restricted_intake', 'SELECT')
    AND has_table_privilege(current_user, 'storage.restricted_intake', 'UPDATE')
    AND NOT has_table_privilege(current_user, 'storage.restricted_intake', 'INSERT')
    AND NOT has_table_privilege(current_user, 'storage.restricted_intake', 'DELETE')
    AND NOT has_table_privilege(current_user, 'storage.restricted_intake', 'TRUNCATE')
)::boolean;

-- name: CheckRuntimePolicyRevisionPrivs :one
SELECT (
    has_table_privilege(current_user, 'storage.fallback_alert_revisions', 'SELECT')
    AND has_table_privilege(current_user, 'storage.fallback_alert_revisions', 'INSERT')
    AND NOT has_table_privilege(current_user, 'storage.fallback_alert_revisions', 'UPDATE,DELETE,TRUNCATE')
    AND has_table_privilege(current_user, 'storage.custody_term_policy_revisions', 'SELECT')
    AND has_table_privilege(current_user, 'storage.custody_term_policy_revisions', 'INSERT')
    AND NOT has_table_privilege(current_user, 'storage.custody_term_policy_revisions', 'UPDATE,DELETE,TRUNCATE')
    AND has_table_privilege(current_user, 'storage.transfer_policy_revisions', 'SELECT')
    AND has_table_privilege(current_user, 'storage.transfer_policy_revisions', 'INSERT')
    AND NOT has_table_privilege(current_user, 'storage.transfer_policy_revisions', 'UPDATE,DELETE,TRUNCATE')
    AND NOT has_function_privilege(current_user, 'storage.enforce_custody_term_policy()', 'EXECUTE')
    AND NOT has_function_privilege(current_user, 'storage.apply_fallback_alert_projection()', 'EXECUTE')
)::boolean;

-- name: CheckRuntimeOutboxPrivs :one
SELECT (
    has_table_privilege(current_user, 'storage.outbox_events', 'SELECT')
    AND has_table_privilege(current_user, 'storage.outbox_events', 'INSERT')
    AND has_table_privilege(current_user, 'storage.outbox_events', 'UPDATE')
    AND NOT has_table_privilege(current_user, 'storage.outbox_events', 'DELETE,TRUNCATE')
    AND has_table_privilege(current_user, 'storage.inbox_receipts', 'SELECT')
    AND has_table_privilege(current_user, 'storage.inbox_receipts', 'INSERT')
    AND NOT has_table_privilege(current_user, 'storage.inbox_receipts', 'UPDATE,DELETE,TRUNCATE')
    AND has_table_privilege(current_user, 'storage.inbox_revisions', 'SELECT')
    AND has_table_privilege(current_user, 'storage.inbox_revisions', 'INSERT')
    AND has_table_privilege(current_user, 'storage.inbox_revisions', 'UPDATE')
    AND NOT has_table_privilege(current_user, 'storage.inbox_revisions', 'DELETE,TRUNCATE')
    AND has_function_privilege(current_user, 'storage.prune_delivered_outbox(timestamptz, integer)', 'EXECUTE')
)::boolean;

-- name: HasTablePrivilege :one
SELECT has_table_privilege(current_user, $1::text, $2::text)::boolean;
