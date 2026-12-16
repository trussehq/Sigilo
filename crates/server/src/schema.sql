-- The delivery service's database. Nothing here names a user or a device,
-- and nothing links two queues or two mailboxes (spec/05 §5.10).
CREATE TABLE IF NOT EXISTS queues (
    queue_id bytea PRIMARY KEY,
    auth_key bytea NOT NULL,
    last_seq bigint NOT NULL DEFAULT 0
);
-- The keys a queue had before (spec/05 §5.6): for the queue's retention each one still reads what was published
-- before it was replaced, up to `upto_seq`, and does nothing else.
CREATE TABLE IF NOT EXISTS old_queue_keys (
    queue_id bytea NOT NULL REFERENCES queues ON DELETE CASCADE,
    auth_key bytea NOT NULL,
    upto_seq bigint NOT NULL,
    valid_until bigint NOT NULL,
    PRIMARY KEY (queue_id, auth_key)
);
CREATE TABLE IF NOT EXISTS group_infos (
    queue_id bytea PRIMARY KEY REFERENCES queues ON DELETE CASCADE,
    envelope bytea NOT NULL
);
CREATE TABLE IF NOT EXISTS queue_items (
    queue_id bytea NOT NULL REFERENCES queues ON DELETE CASCADE,
    seq bigint NOT NULL,
    received_at bigint NOT NULL,
    expires_at bigint NOT NULL,
    envelope bytea NOT NULL,
    PRIMARY KEY (queue_id, seq)
);
CREATE TABLE IF NOT EXISTS mailboxes (
    mailbox_id bytea PRIMARY KEY,
    auth_key bytea NOT NULL,
    last_seq bigint NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS mailbox_items (
    mailbox_id bytea NOT NULL REFERENCES mailboxes ON DELETE CASCADE,
    seq bigint NOT NULL,
    received_at bigint NOT NULL,
    expires_at bigint NOT NULL,
    envelope bytea NOT NULL,
    PRIMARY KEY (mailbox_id, seq)
);
-- Tokens already spent, per issuer key (spec/07 §7.4). A key's rows go when the key retires.
CREATE TABLE IF NOT EXISTS spent_tokens (
    token_key_id bytea NOT NULL,
    nonce bytea NOT NULL,
    PRIMARY KEY (token_key_id, nonce)
);
-- Attachments asked for (spec/05 §5.8): the content lives in the object storage, not here.
CREATE TABLE IF NOT EXISTS attachments (
    attachment_id bytea PRIMARY KEY,
    size bigint NOT NULL,
    expires_at bigint NOT NULL
);
-- What each queue and mailbox has used of its allowance (spec/05 §5.9): the current window and how many
-- envelopes it has taken, and the bytes stored. A knock has a window of its own.
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                   WHERE table_name = 'queues' AND column_name = 'stored_bytes') THEN
        ALTER TABLE queues ADD COLUMN win bigint NOT NULL DEFAULT 0, ADD COLUMN win_count int NOT NULL DEFAULT 0,
            ADD COLUMN knock_win bigint NOT NULL DEFAULT 0, ADD COLUMN knock_win_count int NOT NULL DEFAULT 0,
            ADD COLUMN stored_bytes bigint NOT NULL DEFAULT 0;
        UPDATE queues q SET stored_bytes =
            COALESCE((SELECT sum(octet_length(envelope)) FROM queue_items WHERE queue_id = q.queue_id), 0);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                   WHERE table_name = 'mailboxes' AND column_name = 'stored_bytes') THEN
        ALTER TABLE mailboxes ADD COLUMN win bigint NOT NULL DEFAULT 0, ADD COLUMN win_count int NOT NULL DEFAULT 0,
            ADD COLUMN stored_bytes bigint NOT NULL DEFAULT 0;
        UPDATE mailboxes m SET stored_bytes =
            COALESCE((SELECT sum(octet_length(envelope)) FROM mailbox_items WHERE mailbox_id = m.mailbox_id), 0);
    END IF;
END $$;
-- Backup boxes (spec/09 §9.5). An entry keeps its order and which writer key wrote it, and no time; a box keeps the
-- day of its last write, for the idle expiry.
CREATE TABLE IF NOT EXISTS boxes (
    box_id bytea PRIMARY KEY,
    read_key bytea NOT NULL,
    last_seq bigint NOT NULL DEFAULT 0,
    stored_bytes bigint NOT NULL DEFAULT 0,
    last_write bigint NOT NULL
);
CREATE TABLE IF NOT EXISTS box_writers (
    box_id bytea NOT NULL REFERENCES boxes ON DELETE CASCADE,
    writer_key bytea NOT NULL,
    PRIMARY KEY (box_id, writer_key)
);
CREATE TABLE IF NOT EXISTS box_entries (
    box_id bytea NOT NULL REFERENCES boxes ON DELETE CASCADE,
    seq bigint NOT NULL,
    entry_id bytea NOT NULL,
    size bigint NOT NULL,
    writer_key bytea NOT NULL,
    PRIMARY KEY (box_id, seq),
    UNIQUE (box_id, entry_id)
);
-- Objects whose attachment or entry is gone, until their last deletion (spec/05 §5.8): the name the service made up
-- and the day from which to delete it. Nothing else.
CREATE TABLE IF NOT EXISTS dead_objects (
    object text PRIMARY KEY,
    delete_after bigint NOT NULL
);
-- The columns added after a table was first made, each only when it is missing. `ADD COLUMN IF NOT EXISTS` takes
-- the table's heaviest lock even when there is nothing to add, and a server starting up that way can deadlock with
-- one that is already serving.
--   purged_seq: the highest sequence number the retention sweep has deleted (spec/05 §5.4)
--   prev_auth_key, prev_valid_until: the key before the last rotation, valid for a while (spec/05 §5.6)
--   prev_count, knock_prev_count: the window before the current one, for the sliding count (spec/05 §5.9)
--   transient: an item meant to be gone soon, an ephemeral envelope or a knock, doesn't make a reader's cursor
--     expire when it goes (spec/05 §5.4); eph_*: ephemeral envelopes have a window of their own
DO $$ DECLARE c record; BEGIN
    FOR c IN SELECT * FROM (VALUES
        ('queues', 'prev_auth_key', 'bytea'),
        ('queues', 'prev_valid_until', 'bigint NOT NULL DEFAULT 0'),
        ('queues', 'purged_seq', 'bigint NOT NULL DEFAULT 0'),
        ('mailboxes', 'purged_seq', 'bigint NOT NULL DEFAULT 0'),
        ('queues', 'prev_count', 'int NOT NULL DEFAULT 0'),
        ('queues', 'knock_prev_count', 'int NOT NULL DEFAULT 0'),
        ('mailboxes', 'prev_count', 'int NOT NULL DEFAULT 0'),
        ('queue_items', 'transient', 'boolean NOT NULL DEFAULT false'),
        ('mailbox_items', 'transient', 'boolean NOT NULL DEFAULT false'),
        ('queues', 'eph_win', 'bigint NOT NULL DEFAULT 0'),
        ('queues', 'eph_win_count', 'int NOT NULL DEFAULT 0'),
        ('queues', 'eph_prev_count', 'int NOT NULL DEFAULT 0')
    ) AS t (tbl, col, def) LOOP
        IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                       WHERE table_name = c.tbl AND column_name = c.col) THEN
            EXECUTE format('ALTER TABLE %I ADD COLUMN IF NOT EXISTS %I %s', c.tbl, c.col, c.def);
        END IF;
    END LOOP;
END $$;
