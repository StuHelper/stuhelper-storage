-- +goose Up
CREATE TABLE IF NOT EXISTS storage.outbox_events (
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
    ON storage.outbox_events (next_attempt_at, seq)
    WHERE status IN ('pending', 'delivering');

CREATE INDEX IF NOT EXISTS outbox_aggregate_order
    ON storage.outbox_events (aggregate_id, seq)
    WHERE status IN ('pending', 'delivering', 'dead_letter');

CREATE INDEX IF NOT EXISTS outbox_delivered_sent_at
    ON storage.outbox_events (sent_at, id)
    WHERE status = 'delivered';

CREATE TABLE IF NOT EXISTS storage.inbox_receipts (
    event_id uuid PRIMARY KEY,
    aggregate_key text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS storage.inbox_revisions (
    aggregate_key text PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0)
);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION storage.prune_delivered_outbox(before_ts timestamptz, batch_limit integer)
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
        FROM storage.outbox_events
        WHERE status = 'delivered' AND sent_at IS NOT NULL AND sent_at <= before_ts
        ORDER BY sent_at, id
        LIMIT GREATEST(batch_limit, 0)
        FOR UPDATE SKIP LOCKED
    )
    DELETE FROM storage.outbox_events e
    USING doomed d
    WHERE e.id = d.id;
    GET DIAGNOSTICS deleted_count = ROW_COUNT;
    RETURN deleted_count;
END;
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION storage.prune_delivered_outbox(timestamptz, integer) FROM PUBLIC;

-- +goose StatementBegin
DO $$
DECLARE
    has_seq boolean;
    has_delivered_at boolean;
BEGIN
    IF to_regclass('storage.outbox') IS NOT NULL THEN
        SELECT EXISTS (
            SELECT 1 FROM pg_attribute
            WHERE attrelid = 'storage.outbox'::regclass AND attname = 'seq' AND NOT attisdropped
        ) INTO has_seq;
        SELECT EXISTS (
            SELECT 1 FROM pg_attribute
            WHERE attrelid = 'storage.outbox'::regclass AND attname = 'delivered_at' AND NOT attisdropped
        ) INTO has_delivered_at;

        IF has_seq AND has_delivered_at THEN
            INSERT INTO storage.outbox_events (topic, aggregate_id, revision, payload, status, created_at, sent_at)
            SELECT
                COALESCE(NULLIF(o.data->>'type', ''), 'storage.legacy'),
                COALESCE(NULLIF(o.data->>'subject', ''), o.id),
                GREATEST(COALESCE(NULLIF(o.data#>>'{data,revision}', '')::bigint, 1), 1),
                o.data,
                CASE WHEN o.delivered THEN 'delivered' ELSE 'pending' END,
                COALESCE(NULLIF(o.data->>'time', '')::timestamptz, now()),
                CASE WHEN o.delivered THEN COALESCE(o.delivered_at, transaction_timestamp()) ELSE NULL END
            FROM storage.outbox o
            ORDER BY o.seq ASC, o.id ASC;
        ELSIF has_seq THEN
            INSERT INTO storage.outbox_events (topic, aggregate_id, revision, payload, status, created_at, sent_at)
            SELECT
                COALESCE(NULLIF(o.data->>'type', ''), 'storage.legacy'),
                COALESCE(NULLIF(o.data->>'subject', ''), o.id),
                GREATEST(COALESCE(NULLIF(o.data#>>'{data,revision}', '')::bigint, 1), 1),
                o.data,
                CASE WHEN o.delivered THEN 'delivered' ELSE 'pending' END,
                COALESCE(NULLIF(o.data->>'time', '')::timestamptz, now()),
                CASE WHEN o.delivered THEN transaction_timestamp() ELSE NULL END
            FROM storage.outbox o
            ORDER BY o.seq ASC, o.id ASC;
        ELSE
            INSERT INTO storage.outbox_events (topic, aggregate_id, revision, payload, status, created_at, sent_at)
            SELECT
                COALESCE(NULLIF(o.data->>'type', ''), 'storage.legacy'),
                COALESCE(NULLIF(o.data->>'subject', ''), o.id),
                GREATEST(COALESCE(NULLIF(o.data#>>'{data,revision}', '')::bigint, 1), 1),
                o.data,
                CASE WHEN o.delivered THEN 'delivered' ELSE 'pending' END,
                COALESCE(NULLIF(o.data->>'time', '')::timestamptz, now()),
                CASE WHEN o.delivered THEN transaction_timestamp() ELSE NULL END
            FROM storage.outbox o
            ORDER BY o.data->>'subject', COALESCE(NULLIF(o.data#>>'{data,revision}', '')::bigint, 0), o.id;
        END IF;

        DROP TABLE storage.outbox;
    END IF;
END $$;
-- +goose StatementEnd

REVOKE ALL ON TABLE storage.outbox_events, storage.inbox_receipts, storage.inbox_revisions FROM PUBLIC;
