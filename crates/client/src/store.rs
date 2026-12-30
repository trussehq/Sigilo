//! The device's database: SQLite encrypted with SQLCipher, with a key the host
//! application provides (architecture §10). OpenMLS keeps its state in it, and
//! so does everything else a device needs to survive a restart.

use std::path::Path;

use openmls_libcrux_crypto::CryptoProvider;
use openmls_sqlite_storage::{Codec, SqliteStorageProvider};
use openmls_traits::OpenMlsProvider;
use rusqlite::Connection;
use zeroize::Zeroizing;

use crate::Error;

#[derive(Default)]
pub struct Json;

impl Codec for Json {
    type Error = serde_json::Error;

    fn to_vec<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value)
    }

    fn from_slice<T: serde::de::DeserializeOwned>(slice: &[u8]) -> Result<T, Self::Error> {
        serde_json::from_slice(slice)
    }
}

/// OpenMLS's view of the database: borrowed for one operation, so the connection
/// stays with the device and transactions can wrap several writes.
pub struct Provider<'a> {
    pub crypto: &'a CryptoProvider,
    storage: SqliteStorageProvider<Json, &'a Connection>,
}

impl<'a> Provider<'a> {
    pub fn new(crypto: &'a CryptoProvider, db: &'a Connection) -> Self {
        Self { crypto, storage: SqliteStorageProvider::new(db) }
    }
}

impl<'a> OpenMlsProvider for Provider<'a> {
    type CryptoProvider = CryptoProvider;
    type RandProvider = CryptoProvider;
    type StorageProvider = SqliteStorageProvider<Json, &'a Connection>;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        self.crypto
    }
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS device (
    only_row INTEGER PRIMARY KEY CHECK (only_row = 1),
    user_id BLOB NOT NULL, signature_public_key BLOB NOT NULL, credential BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS pins (user_id BLOB PRIMARY KEY, identity_key BLOB NOT NULL);
-- the user's self group (spec/01 §1.5)
CREATE TABLE IF NOT EXISTS self_group (only_row INTEGER PRIMARY KEY CHECK (only_row = 1), group_id BLOB NOT NULL);
-- a device that showed its QR code and waits for its credential (spec/01 §1.4); its signature key is in OpenMLS's tables
CREATE TABLE IF NOT EXISTS enrollment (
    only_row INTEGER PRIMARY KEY CHECK (only_row = 1),
    user_id BLOB NOT NULL, device_id BLOB NOT NULL, signature_public_key BLOB NOT NULL
);
-- the identity key, on a trusted device only (spec/01 §1.5)
CREATE TABLE IF NOT EXISTS identity_key (only_row INTEGER PRIMARY KEY CHECK (only_row = 1), key BLOB NOT NULL);
-- what the self group said to this device and it hasn't answered yet (spec/01 §1.5): any operation that reads the
-- group puts it here, in the same transaction that moves the cursor, so that none is lost to an operation that
-- didn't look at it
CREATE TABLE IF NOT EXISTS self_inbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT, device_id BLOB NOT NULL, content BLOB NOT NULL
);
-- the keys this device asked for the identity key with, until the answer comes
CREATE TABLE IF NOT EXISTS identity_requests (public_key BLOB PRIMARY KEY, secret BLOB NOT NULL);
-- the keys this device asked for the new backup access with, until the answer comes (spec/09 §9.6)
CREATE TABLE IF NOT EXISTS box_key_requests (public_key BLOB PRIMARY KEY, secret BLOB NOT NULL);
-- the writer keys this device made to ask for a place in the new box, until the answer comes (spec/09 §9.6)
CREATE TABLE IF NOT EXISTS box_writer_requests (public_key BLOB PRIMARY KEY, secret BLOB NOT NULL);
-- the writer keys this personal device registered in a box for a terminal's request, so that it keeps at most three
-- per device (spec/09 §9.6)
CREATE TABLE IF NOT EXISTS box_writers_given (
    box_id BLOB NOT NULL, device_id BLOB NOT NULL, writer_key BLOB NOT NULL,
    PRIMARY KEY (box_id, writer_key)
);
-- anonymous tokens fetched and not yet spent (spec/07)
CREATE TABLE IF NOT EXISTS tokens (token BLOB PRIMARY KEY, fetched_at INTEGER NOT NULL);
-- the backup box this device writes to (spec/09): its writer key, and the seeds only a personal device keeps
CREATE TABLE IF NOT EXISTS box (
    only_row INTEGER PRIMARY KEY CHECK (only_row = 1),
    box_id BLOB NOT NULL, box_public_key BLOB NOT NULL, writer_key BLOB NOT NULL,
    hpke_seed BLOB, read_seed BLOB,
    -- grows with each entry this device writes
    counter INTEGER NOT NULL DEFAULT 0
);
-- the entry this device wrote for each thing, and a digest of what it said, so that only changes are written again
CREATE TABLE IF NOT EXISTS box_written (
    entry_type INTEGER NOT NULL, slot BLOB NOT NULL, entry_id BLOB NOT NULL, digest BLOB NOT NULL,
    PRIMARY KEY (entry_type, slot)
);
-- other devices' signed words that they leave, until their leaf is gone (spec/04 §4.9). The key is the leaf's
-- encryption key: a device that comes back has a new one.
CREATE TABLE IF NOT EXISTS leave_notices (
    group_id BLOB NOT NULL, encryption_key BLOB NOT NULL, signature BLOB NOT NULL,
    PRIMARY KEY (group_id, encryption_key)
);
-- join requests waiting for the user's answer (spec/04 §4.8)
CREATE TABLE IF NOT EXISTS join_requests (
    group_id BLOB NOT NULL, user_id BLOB NOT NULL, device_id BLOB NOT NULL,
    key_package BLOB NOT NULL, revocations BLOB NOT NULL,
    PRIMARY KEY (group_id, user_id, device_id)
);
-- groups a restore couldn't come back to, until this device is in them: when the last knock went and how many did
-- (spec/04 §4.8)
CREATE TABLE IF NOT EXISTS join_knocks (
    queue_id BLOB PRIMARY KEY, knock_key BLOB NOT NULL,
    sent_at INTEGER NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0
);
-- join requests the user said no to: never kept again (spec/04 §4.8)
CREATE TABLE IF NOT EXISTS join_declined (
    group_id BLOB NOT NULL, device_id BLOB NOT NULL, PRIMARY KEY (group_id, device_id)
);
-- users whose last leaf in a group this device removed only because a device was revoked
CREATE TABLE IF NOT EXISTS emptied_by_revocation (
    group_id BLOB NOT NULL, user_id BLOB NOT NULL, PRIMARY KEY (group_id, user_id)
);
-- every device this device has seen as a leaf of a group
CREATE TABLE IF NOT EXISTS group_devices (
    group_id BLOB NOT NULL, device_id BLOB NOT NULL, PRIMARY KEY (group_id, device_id)
);
-- devices a verified revocation named
CREATE TABLE IF NOT EXISTS revoked_devices (
    user_id BLOB NOT NULL, device_id BLOB NOT NULL, PRIMARY KEY (user_id, device_id)
);
CREATE TABLE IF NOT EXISTS mailboxes (
    mailbox_id BLOB PRIMARY KEY, seed BLOB NOT NULL, cursor INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS groups (
    group_id BLOB PRIMARY KEY,
    queue_id BLOB NOT NULL, knock_key BLOB NOT NULL, rotation_secret BLOB NOT NULL,
    cursor INTEGER NOT NULL DEFAULT 0,
    -- the rotation secret of an epoch whose queue key isn't registered yet (spec/04 §4.4)
    next_rotation_secret BLOB,
    -- 0 once this device is out of the group
    active INTEGER NOT NULL DEFAULT 1,
    -- the GroupInfo slot needs this epoch's GroupInfo (we committed and haven't uploaded it)
    group_info_stale INTEGER NOT NULL DEFAULT 1,
    -- when this device looks at the slot after somebody else's external commit, and puts a GroupInfo there only if it
    -- is still old (spec/04 §4.6); NULL: it doesn't
    group_info_check_at INTEGER,
    -- the queue's sequence number of the commit that began this device's epoch; NULL: not known (spec/04 §4.6)
    epoch_seq INTEGER,
    -- 1 after an external commit of ours, until something another device sent opens in our epoch: until then this
    -- device doesn't know it won (spec/04 §4.6)
    unconfirmed INTEGER NOT NULL DEFAULT 0,
    -- an external commit of ours that already moved this device on, not yet published (spec/04 §4.6)
    pending_external BLOB,
    -- a commit of ours, staged and not yet seen back in the queue
    pending_commit BLOB,
    -- the Welcome of a commit that won, and the mailbox it goes to
    pending_welcome BLOB, pending_mailbox BLOB
);
CREATE TABLE IF NOT EXISTS outer_secrets (
    group_id BLOB NOT NULL, epoch INTEGER NOT NULL, secret BLOB NOT NULL,
    PRIMARY KEY (group_id, epoch)
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id BLOB NOT NULL, seq INTEGER, sender BLOB NOT NULL, content BLOB NOT NULL
);
";

fn store_error(e: impl std::fmt::Display) -> Error {
    Error::Store(e.to_string())
}

/// Opens the database with `key`, creating it if it doesn't exist.
pub fn open(path: &Path, key: &[u8; 32]) -> Result<Connection, Error> {
    let mut db = Connection::open(path).map_err(store_error)?;
    let hex: Zeroizing<String> = Zeroizing::new(key.iter().map(|b| format!("{b:02x}")).collect());
    let pragma = Zeroizing::new(format!("x'{}'", hex.as_str()));
    db.pragma_update(None, "key", pragma.as_str()).map_err(store_error)?;
    // A build of SQLite without SQLCipher would keep the file in the clear.
    db.query_row("PRAGMA cipher_version", [], |r| r.get::<_, String>(0))
        .map_err(|_| Error::Refused("this SQLite is not SQLCipher"))?;
    db.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))
        .map_err(|_| Error::Refused("wrong key, or not a Sigilo database"))?;
    // Deleted rows, outer secrets of old epochs among them, are overwritten.
    db.pragma_update(None, "secure_delete", "ON").map_err(store_error)?;
    SqliteStorageProvider::<Json, &mut Connection>::new(&mut db).run_migrations().map_err(store_error)?;
    db.execute_batch(SCHEMA).map_err(store_error)?;
    // `CREATE TABLE IF NOT EXISTS` leaves a table of an older version as it was: the columns added since go here.
    add_column(&db, "join_knocks", "sent_at", "INTEGER NOT NULL DEFAULT 0")?;
    add_column(&db, "join_knocks", "attempts", "INTEGER NOT NULL DEFAULT 0")?;
    add_column(&db, "groups", "group_info_check_at", "INTEGER")?;
    add_column(&db, "groups", "epoch_seq", "INTEGER")?;
    add_column(&db, "groups", "unconfirmed", "INTEGER NOT NULL DEFAULT 0")?;
    Ok(db)
}

/// Adds `column` to `table` if it isn't there. Only for names and definitions written in this file.
fn add_column(db: &Connection, table: &str, column: &str, definition: &str) -> Result<(), Error> {
    let there: i64 = db
        .query_row("SELECT count(*) FROM pragma_table_info(?) WHERE name = ?", [table, column], |r| r.get(0))
        .map_err(store_error)?;
    if there == 0 {
        db.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {definition}")).map_err(store_error)?;
    }
    Ok(())
}
