-- The delivery service's database. Nothing here names a user or a device,
-- and nothing links two queues or two mailboxes (spec/05 §5.10).
CREATE TABLE IF NOT EXISTS queues (
    queue_id bytea PRIMARY KEY,
    auth_key bytea NOT NULL,
    last_seq bigint NOT NULL DEFAULT 0
);
-- the key before the last rotation, valid for a while (spec/05 §5.6)
ALTER TABLE queues ADD COLUMN IF NOT EXISTS prev_auth_key bytea;
ALTER TABLE queues ADD COLUMN IF NOT EXISTS prev_valid_until bigint NOT NULL DEFAULT 0;
-- the highest sequence number the retention sweep has deleted (spec/05 §5.4)
ALTER TABLE queues ADD COLUMN IF NOT EXISTS purged_seq bigint NOT NULL DEFAULT 0;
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
ALTER TABLE mailboxes ADD COLUMN IF NOT EXISTS purged_seq bigint NOT NULL DEFAULT 0;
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
-- The window before the current one, for the sliding count.
ALTER TABLE queues ADD COLUMN IF NOT EXISTS prev_count int NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS knock_prev_count int NOT NULL DEFAULT 0;
ALTER TABLE mailboxes ADD COLUMN IF NOT EXISTS prev_count int NOT NULL DEFAULT 0;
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
-- An item meant to be gone soon, an ephemeral envelope or a knock, doesn't make a reader's cursor expire when it
-- goes (spec/05 §5.4); and ephemeral envelopes have a window of their own.
ALTER TABLE queue_items ADD COLUMN IF NOT EXISTS transient boolean NOT NULL DEFAULT false;
ALTER TABLE mailbox_items ADD COLUMN IF NOT EXISTS transient boolean NOT NULL DEFAULT false;
ALTER TABLE queues ADD COLUMN IF NOT EXISTS eph_win bigint NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS eph_win_count int NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS eph_prev_count int NOT NULL DEFAULT 0;
