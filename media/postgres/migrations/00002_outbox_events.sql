-- +goose Up
CREATE TABLE IF NOT EXISTS media.outbox_events (
    seq bigint GENERATED ALWAYS AS IDENTITY UNIQUE NOT NULL,
    id uuid PRIMARY KEY DEFAULT pg_catalog.uuidv7(),
    topic text NOT NULL,
    aggregate_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    payload jsonb NOT NULL,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'delivering', 'delivered', 'dead_letter')),
    attempts integer NOT NULL DEFAULT 0,
    first_failed_at timestamptz,
    next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease_owner text,
    lease_until timestamptz,
    sent_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX IF NOT EXISTS outbox_ready
    ON media.outbox_events (next_attempt_at, seq)
    WHERE status IN ('pending', 'delivering');

CREATE INDEX IF NOT EXISTS outbox_aggregate_order
    ON media.outbox_events (aggregate_id, seq)
    WHERE status IN ('pending', 'delivering', 'dead_letter');

CREATE INDEX IF NOT EXISTS media_outbox_events_delivered_idx
    ON media.outbox_events (sent_at, id)
    WHERE status = 'delivered';

CREATE INDEX IF NOT EXISTS media_outbox_events_pending_delivery_time
    ON media.outbox_events (id)
    WHERE status = 'delivered' AND sent_at IS NULL;

CREATE TABLE IF NOT EXISTS media.inbox_receipts (
    event_id uuid PRIMARY KEY,
    aggregate_key text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS media.inbox_revisions (
    aggregate_key text PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0)
);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION media.prune_delivered_outbox(before_ts timestamptz, batch_limit integer)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
    deleted_count integer;
BEGIN
    WITH doomed AS (
        SELECT id
        FROM media.outbox_events
        WHERE status = 'delivered' AND sent_at IS NOT NULL AND sent_at <= before_ts
        ORDER BY sent_at, id
        LIMIT GREATEST(batch_limit, 0)
        FOR UPDATE SKIP LOCKED
    )
    DELETE FROM media.outbox_events e
    USING doomed d
    WHERE e.id = d.id;
    GET DIAGNOSTICS deleted_count = ROW_COUNT;
    RETURN deleted_count;
END;
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION media.prune_delivered_outbox(timestamptz, integer) FROM PUBLIC;

-- +goose StatementBegin
DO $$
DECLARE
    has_seq boolean;
    has_delivered_at boolean;
BEGIN
    IF to_regclass('media.outbox') IS NOT NULL THEN
        SELECT EXISTS (
            SELECT 1 FROM pg_attribute
            WHERE attrelid = 'media.outbox'::regclass AND attname = 'seq' AND NOT attisdropped
        ) INTO has_seq;
        SELECT EXISTS (
            SELECT 1 FROM pg_attribute
            WHERE attrelid = 'media.outbox'::regclass AND attname = 'delivered_at' AND NOT attisdropped
        ) INTO has_delivered_at;

        IF has_seq AND has_delivered_at THEN
            INSERT INTO media.outbox_events (topic, aggregate_id, revision, payload, status, created_at, sent_at)
            SELECT
                COALESCE(NULLIF(o.data->>'type', ''), 'media.legacy'),
                COALESCE(NULLIF(o.data->>'subject', ''), o.id),
                GREATEST(COALESCE(NULLIF(o.data->'data'->>'revision', '')::bigint, 1), 1),
                o.data,
                CASE WHEN o.delivered THEN 'delivered' ELSE 'pending' END,
                COALESCE(NULLIF(o.data->>'time', '')::timestamptz, now()),
                CASE WHEN o.delivered THEN o.delivered_at ELSE NULL END
            FROM media.outbox o
            ORDER BY o.seq ASC, o.id ASC;
        ELSIF has_seq THEN
            INSERT INTO media.outbox_events (topic, aggregate_id, revision, payload, status, created_at, sent_at)
            SELECT
                COALESCE(NULLIF(o.data->>'type', ''), 'media.legacy'),
                COALESCE(NULLIF(o.data->>'subject', ''), o.id),
                GREATEST(COALESCE(NULLIF(o.data->'data'->>'revision', '')::bigint, 1), 1),
                o.data,
                CASE WHEN o.delivered THEN 'delivered' ELSE 'pending' END,
                COALESCE(NULLIF(o.data->>'time', '')::timestamptz, now()),
                NULL
            FROM media.outbox o
            ORDER BY o.seq ASC, o.id ASC;
        ELSE
            INSERT INTO media.outbox_events (topic, aggregate_id, revision, payload, status, created_at, sent_at)
            SELECT
                COALESCE(NULLIF(o.data->>'type', ''), 'media.legacy'),
                COALESCE(NULLIF(o.data->>'subject', ''), o.id),
                GREATEST(COALESCE(NULLIF(o.data->'data'->>'revision', '')::bigint, 1), 1),
                o.data,
                CASE WHEN o.delivered THEN 'delivered' ELSE 'pending' END,
                COALESCE(NULLIF(o.data->>'time', '')::timestamptz, now()),
                NULL
            FROM media.outbox o
            ORDER BY o.data->>'subject', COALESCE(NULLIF(o.data->'data'->>'revision', '')::bigint, 0), COALESCE(NULLIF(o.data->>'time', '')::timestamptz, now()), o.id;
        END IF;

        DROP TABLE media.outbox;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION media.validate_retention_hold() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND (OLD.kind, OLD.object_id, OLD.case_ref) <> (NEW.kind, NEW.object_id, NEW.case_ref) THEN
        RAISE EXCEPTION 'immutable hold scope';
    END IF;
    CASE NEW.kind
    WHEN 'content' THEN
        PERFORM id FROM media.versions WHERE id = NEW.object_id AND NOT cleanup_started AND cleaned_at IS NULL FOR UPDATE;
    WHEN 'version' THEN
        PERFORM id FROM media.versions WHERE id = NEW.object_id FOR UPDATE;
    WHEN 'event' THEN
        IF TG_OP = 'UPDATE' THEN
            NEW.held_evidence := OLD.held_evidence;
            RETURN NEW;
        END IF;
        SELECT payload INTO NEW.held_evidence FROM media.outbox_events WHERE payload->>'id' = NEW.object_id OR id::text = NEW.object_id FOR UPDATE;
    WHEN 'audit' THEN
        IF TG_OP = 'UPDATE' THEN
            NEW.held_evidence := OLD.held_evidence;
            RETURN NEW;
        END IF;
        SELECT data INTO NEW.held_evidence FROM media.audit WHERE id = NEW.object_id FOR UPDATE;
    WHEN 'replay' THEN
        IF TG_OP = 'UPDATE' THEN
            NEW.held_evidence := OLD.held_evidence;
            RETURN NEW;
        END IF;
        SELECT data INTO NEW.held_evidence FROM media.replays WHERE key = NEW.object_id FOR UPDATE;
    END CASE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'retention target unavailable' USING ERRCODE='22023';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
DROP TRIGGER IF EXISTS validate_retention_hold ON media.retention_holds;
CREATE TRIGGER validate_retention_hold BEFORE INSERT OR UPDATE ON media.retention_holds FOR EACH ROW EXECUTE FUNCTION media.validate_retention_hold();

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION media.prune_terminal_metadata(p_limit integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET TimeZone='Asia/Shanghai' AS $$
DECLARE item record;
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 1000 THEN
        RAISE EXCEPTION 'invalid limit';
    END IF;
    UPDATE media.versions v
    SET cleaned_at = COALESCE((SELECT min((a.data#>>'{event,time}')::timestamptz) FROM media.audit a
        WHERE a.data#>>'{event,type}' = 'media.version.cleaned' AND a.data#>>'{event,subject}' = v.id), statement_timestamp()),
        cleanup_started = true
    WHERE v.id IN (SELECT id FROM media.versions WHERE cleaned_at IS NULL AND data @> '{"cleanup_complete":true}' ORDER BY id LIMIT p_limit FOR UPDATE SKIP LOCKED);

    UPDATE media.audit SET occurred_at = (data#>>'{event,time}')::timestamptz
    WHERE id IN (SELECT id FROM media.audit WHERE occurred_at IS NULL AND data#>>'{event,time}' IS NOT NULL ORDER BY id LIMIT p_limit FOR UPDATE SKIP LOCKED);

    UPDATE media.outbox_events SET sent_at = statement_timestamp()
    WHERE id IN (SELECT id FROM media.outbox_events WHERE status = 'delivered' AND sent_at IS NULL ORDER BY id LIMIT p_limit FOR UPDATE SKIP LOCKED);

    FOR item IN SELECT id, file_id FROM media.versions v WHERE cleaned_at + interval '30 days' <= statement_timestamp()
        AND NOT EXISTS(SELECT 1 FROM media.retention_holds h WHERE h.kind IN ('content', 'version') AND h.object_id = v.id AND h.until_at > statement_timestamp())
        AND NOT EXISTS(SELECT 1 FROM media.references r WHERE r.version_id = v.id AND r.data->>'state' <> 'released')
        AND NOT EXISTS(SELECT 1 FROM media.jobs j WHERE j.version_id = v.id AND j.state <> 'done')
        ORDER BY cleaned_at, id LIMIT p_limit FOR UPDATE OF v SKIP LOCKED
    LOOP
        IF EXISTS(SELECT 1 FROM media.retention_holds h WHERE h.kind IN ('content', 'version') AND h.object_id = item.id AND h.until_at > statement_timestamp()) THEN
            CONTINUE;
        END IF;
        DELETE FROM media.jobs WHERE version_id = item.id AND state = 'done';
        DELETE FROM media.references WHERE version_id = item.id AND data->>'state' = 'released';
        DELETE FROM media.versions WHERE id = item.id;
        DELETE FROM media.files f WHERE f.id = item.file_id AND f.data @> '{"retired":true}' AND NOT EXISTS(SELECT 1 FROM media.versions v WHERE v.file_id = f.id);
    END LOOP;

    DELETE FROM media.audit WHERE id IN (
        SELECT id FROM media.audit WHERE occurred_at < statement_timestamp() - interval '11 months' AND occurred_at + interval '12 months' <= statement_timestamp()
        ORDER BY occurred_at, id LIMIT p_limit FOR UPDATE SKIP LOCKED);
    DELETE FROM media.retention_holds WHERE ctid IN (SELECT ctid FROM media.retention_holds WHERE until_at <= statement_timestamp() ORDER BY until_at LIMIT p_limit FOR UPDATE SKIP LOCKED);
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION media.prune_terminal_metadata(integer) FROM PUBLIC;

REVOKE ALL ON TABLE media.outbox_events, media.inbox_receipts, media.inbox_revisions FROM PUBLIC;
