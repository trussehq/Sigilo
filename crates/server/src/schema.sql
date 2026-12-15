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
