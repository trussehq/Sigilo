-- The directory's database (spec/06). It is not the delivery service's: they share nothing.
CREATE TABLE IF NOT EXISTS users (
    user_id bytea PRIMARY KEY,
    subject text NOT NULL UNIQUE,
    identity_key bytea,
    identity_changed_at bigint
);
CREATE TABLE IF NOT EXISTS devices (
    user_id bytea NOT NULL REFERENCES users ON DELETE CASCADE,
    device_id bytea NOT NULL,
    credential bytea NOT NULL,
    signature_key bytea NOT NULL,
    issued_at bigint NOT NULL,
    host_device text,
    PRIMARY KEY (user_id, device_id)
);
CREATE TABLE IF NOT EXISTS revocations (
    user_id bytea NOT NULL REFERENCES users ON DELETE CASCADE,
    device_id bytea NOT NULL,
    revocation bytea NOT NULL,
    signature bytea NOT NULL,
    PRIMARY KEY (user_id, device_id)
);
CREATE TABLE IF NOT EXISTS key_packages (
    id bigserial PRIMARY KEY,
    user_id bytea NOT NULL,
    device_id bytea NOT NULL,
    key_package bytea NOT NULL,
    last_resort boolean NOT NULL,
    not_before bigint NOT NULL,
    not_after bigint NOT NULL,
    FOREIGN KEY (user_id, device_id) REFERENCES devices ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS key_packages_device ON key_packages (user_id, device_id, last_resort);
-- the only record of claims: a counter per requester and hour, for the rate limit (spec/06 §6.6)
CREATE TABLE IF NOT EXISTS claim_counters (
    requester bytea NOT NULL,
    hour bigint NOT NULL,
    n integer NOT NULL,
    PRIMARY KEY (requester, hour)
);
CREATE TABLE IF NOT EXISTS host_removals (
    n bigserial PRIMARY KEY,
    user_id bytea NOT NULL,
    device_id bytea NOT NULL,
    removed_at bigint NOT NULL,
    removal bytea NOT NULL,
    signature bytea NOT NULL
);
