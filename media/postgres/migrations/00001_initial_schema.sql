-- +goose Up
CREATE SCHEMA IF NOT EXISTS media;

CREATE TABLE IF NOT EXISTS media.files (
    id text PRIMARY KEY,
    owner_key text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    data jsonb NOT NULL
);

-- +goose StatementBegin
DO $$
BEGIN
    ALTER TABLE media.files ADD COLUMN IF NOT EXISTS created_at timestamptz;
    UPDATE media.files SET created_at = COALESCE((data->>'created_at')::timestamptz, now()) WHERE created_at IS NULL;
    ALTER TABLE media.files ALTER COLUMN created_at SET DEFAULT now();
    ALTER TABLE media.files ALTER COLUMN created_at SET NOT NULL;
END $$;
-- +goose StatementEnd

CREATE INDEX IF NOT EXISTS media_files_owner ON media.files(owner_key);
CREATE INDEX IF NOT EXISTS media_files_owner_cursor ON media.files(owner_key, id);
CREATE INDEX IF NOT EXISTS media_files_owner_created_cursor ON media.files(owner_key, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS media.versions (
    id text PRIMARY KEY,
    file_id text NOT NULL REFERENCES media.files(id),
    upload_id text NOT NULL UNIQUE,
    number integer NOT NULL,
    state text NOT NULL,
    owner_key text NOT NULL DEFAULT '',
    cleanup_started boolean NOT NULL DEFAULT false,
    cleaned_at timestamptz,
    data jsonb NOT NULL,
    UNIQUE(file_id, number)
);

-- +goose StatementBegin
DO $$
BEGIN
    ALTER TABLE media.versions ADD COLUMN IF NOT EXISTS owner_key text;
    UPDATE media.versions v SET owner_key = f.owner_key FROM media.files f WHERE v.file_id = f.id AND (v.owner_key IS NULL OR v.owner_key = '');
    ALTER TABLE media.versions ALTER COLUMN owner_key SET NOT NULL;
    ALTER TABLE media.versions ADD COLUMN IF NOT EXISTS cleanup_started boolean NOT NULL DEFAULT false;
    ALTER TABLE media.versions ADD COLUMN IF NOT EXISTS cleaned_at timestamptz;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION media.version_owner_key() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    SELECT f.owner_key INTO STRICT NEW.owner_key FROM media.files f WHERE f.id = NEW.file_id;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE OR REPLACE TRIGGER version_owner_key BEFORE INSERT OR UPDATE OF file_id, owner_key ON media.versions
FOR EACH ROW EXECUTE FUNCTION media.version_owner_key();

CREATE INDEX IF NOT EXISTS media_owner_content_reuse ON media.versions(owner_key, (data->>'sha256'), ((data->>'size')::bigint), (data->>'content_type'), id) WHERE state IN ('awaiting_approval', 'approved', 'ready');
DROP INDEX IF EXISTS media.media_content_reuse;

UPDATE media.files f
SET data = data || jsonb_build_object('retired', true, 'disabled', true, 'deleting', false, 'revision', (data->>'revision')::bigint + 1)
WHERE NOT (data @> '{"retired":true}')
  AND EXISTS (SELECT FROM media.versions WHERE file_id = f.id)
  AND NOT EXISTS (SELECT FROM media.versions WHERE file_id = f.id AND NOT (data @> '{"cleanup_complete":true}'));

CREATE TABLE IF NOT EXISTS media.references (
    id text PRIMARY KEY,
    version_id text NOT NULL REFERENCES media.versions(id),
    data jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS media_references_version ON media.references(version_id);

CREATE TABLE IF NOT EXISTS media.jobs (
    version_id text PRIMARY KEY REFERENCES media.versions(id),
    state text NOT NULL,
    available_at timestamptz NOT NULL,
    lease_until timestamptz NOT NULL,
    data jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS media_jobs_claim ON media.jobs(state, available_at, lease_until);
CREATE INDEX IF NOT EXISTS media_profile_avatar_review_files ON media.files(created_at, id)
    WHERE data->>'purpose' = 'profile_avatar' AND NOT (data @> '{"retired":true}' OR data @> '{"disabled":true}' OR data @> '{"deleting":true}');
CREATE INDEX IF NOT EXISTS media_profile_avatar_review_versions ON media.versions(file_id, id)
    WHERE state = 'awaiting_approval' AND data->>'avatar_screening_outcome' IN ('pass', 'refer');

WITH requeued AS (
    UPDATE media.versions v
    SET state = 'verifying',
        data = v.data || jsonb_build_object(
            'state', 'verifying', 'avatar_screening_outcome', 'pending',
            'revision', (v.data->>'revision')::bigint + 1, 'error_code', '')
    FROM media.files f
    WHERE f.id = v.file_id AND f.data->>'purpose' = 'profile_avatar'
      AND v.state = 'awaiting_approval' AND NOT (v.data ? 'avatar_screening_outcome')
    RETURNING v.id
)
INSERT INTO media.jobs(version_id, state, available_at, lease_until, data)
SELECT id, 'pending', statement_timestamp(), '0001-01-01T00:00:00Z',
       jsonb_build_object('VersionID', id, 'State', 'pending', 'AvailableAt', statement_timestamp())
FROM requeued
ON CONFLICT(version_id) DO UPDATE
SET state = EXCLUDED.state, available_at = EXCLUDED.available_at, lease_until = EXCLUDED.lease_until,
    data = EXCLUDED.data || jsonb_build_object('Generation', COALESCE((media.jobs.data->>'Generation')::bigint, 0) + 1);

CREATE TABLE IF NOT EXISTS media.upload_purpose_policy_revisions (
    purpose text NOT NULL,
    revision bigint NOT NULL CHECK (revision BETWEEN 1 AND 9007199254740991),
    data jsonb NOT NULL,
    PRIMARY KEY (purpose, revision)
);
CREATE TABLE IF NOT EXISTS media.lifecycle_policy_revisions (
    revision bigint PRIMARY KEY CHECK (revision BETWEEN 1 AND 9007199254740991),
    data jsonb NOT NULL CHECK (jsonb_typeof(data) = 'object' AND (data->>'revision')::bigint IS NOT DISTINCT FROM revision)
);
CREATE TABLE IF NOT EXISTS media.operational_policy_revisions (
    revision bigint PRIMARY KEY CHECK (revision BETWEEN 1 AND 9007199254740991),
    data jsonb NOT NULL CHECK (jsonb_typeof(data) = 'object' AND (data->>'revision')::bigint IS NOT DISTINCT FROM revision)
);

CREATE TABLE IF NOT EXISTS media.replays (
    key text PRIMARY KEY,
    expires_at timestamptz NOT NULL DEFAULT (now() + interval '24 hours'),
    data jsonb NOT NULL
);

-- +goose StatementBegin
DO $$
BEGIN
    ALTER TABLE media.replays ADD COLUMN IF NOT EXISTS expires_at timestamptz NOT NULL DEFAULT (now() + interval '24 hours');
END $$;
-- +goose StatementEnd
CREATE INDEX IF NOT EXISTS media_replays_expiry ON media.replays(expires_at, key);

CREATE TABLE IF NOT EXISTS media.audit (
    id text PRIMARY KEY,
    occurred_at timestamptz,
    data jsonb NOT NULL
);

-- +goose StatementBegin
DO $$
BEGIN
    ALTER TABLE media.audit ADD COLUMN IF NOT EXISTS occurred_at timestamptz;
END $$;
-- +goose StatementEnd

CREATE INDEX IF NOT EXISTS media_cleaned_versions ON media.versions(cleaned_at, id) WHERE cleaned_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS media_cleaned_event ON media.audit((data#>>'{event,subject}')) WHERE data#>>'{event,type}' = 'media.version.cleaned';
CREATE INDEX IF NOT EXISTS media_legacy_cleanup_pending ON media.versions(id) WHERE cleaned_at IS NULL AND data @> '{"cleanup_complete":true}';
CREATE INDEX IF NOT EXISTS media_audit_legacy_time ON media.audit(id) WHERE occurred_at IS NULL AND data#>>'{event,time}' IS NOT NULL;
CREATE INDEX IF NOT EXISTS media_audit_retention ON media.audit(occurred_at, id);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION media.record_cleanup_time() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.data @> '{"cleanup_complete":true}' AND NEW.cleaned_at IS NULL THEN
        NEW.cleaned_at := statement_timestamp();
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
DROP TRIGGER IF EXISTS media_cleanup_confirmed ON media.versions;
CREATE TRIGGER media_cleanup_confirmed BEFORE INSERT OR UPDATE OF data ON media.versions FOR EACH ROW EXECUTE FUNCTION media.record_cleanup_time();

CREATE TABLE IF NOT EXISTS media.retention_holds (
    kind text NOT NULL CHECK(kind IN ('content', 'version', 'audit', 'event', 'replay')),
    object_id text NOT NULL,
    case_ref text NOT NULL,
    basis text NOT NULL,
    purpose text NOT NULL,
    end_condition text NOT NULL,
    review_at timestamptz NOT NULL,
    held_evidence jsonb,
    until_at timestamptz NOT NULL CHECK(isfinite(until_at) AND review_at <= until_at),
    PRIMARY KEY(kind, object_id, case_ref)
);

REVOKE ALL ON SCHEMA media FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA media FROM PUBLIC;
