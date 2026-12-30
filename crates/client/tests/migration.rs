//! A database made by an older version opens with the newer one, and keeps what it had.

use sigilo_client::Device;

#[test]
fn a_database_from_before_the_knocks_were_counted_opens_and_its_groups_are_still_to_ask() {
    let dir = tempfile::tempdir().unwrap();
    let (path, key) = (dir.path().join("device.db"), [7u8; 32]);
    drop(Device::create(&path, &key, &ed25519_dalek::SigningKey::from_bytes(&rand::random()), [1; 16]).unwrap());

    // The table as the first version that had it made it: a group to knock on, and nothing about knocks.
    let db = rusqlite::Connection::open(&path).unwrap();
    db.pragma_update(None, "key", format!("x'{}'", key.map(|b| format!("{b:02x}")).concat())).unwrap();
    db.execute_batch(
        "DROP TABLE join_knocks;
         CREATE TABLE join_knocks (queue_id BLOB PRIMARY KEY, knock_key BLOB NOT NULL);
         INSERT INTO join_knocks VALUES (x'0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a', x'0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b');",
    )
    .unwrap();
    drop(db);

    let device = Device::open(&path, &key).unwrap();
    let pending = device.pending_join_requests().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].queue_id, [10; 16]);
    // Opened again, nothing is added twice.
    drop(device);
    assert_eq!(Device::open(&path, &key).unwrap().pending_join_requests().unwrap().len(), 1);
}

#[test]
fn a_database_from_before_a_member_looked_at_the_group_info_slot_opens_with_the_column() {
    let dir = tempfile::tempdir().unwrap();
    let (path, key) = (dir.path().join("device.db"), [7u8; 32]);
    drop(Device::create(&path, &key, &ed25519_dalek::SigningKey::from_bytes(&rand::random()), [1; 16]).unwrap());
    let open = || {
        let db = rusqlite::Connection::open(&path).unwrap();
        db.pragma_update(None, "key", format!("x'{}'", key.map(|b| format!("{b:02x}")).concat())).unwrap();
        db
    };

    open().execute_batch("ALTER TABLE groups DROP COLUMN group_info_check_at").unwrap();
    drop(Device::open(&path, &key).unwrap());
    open().execute_batch("SELECT group_info_check_at FROM groups").unwrap();
}

#[test]
fn a_database_from_before_a_device_knew_whether_its_external_commit_won_opens_with_the_columns() {
    let dir = tempfile::tempdir().unwrap();
    let (path, key) = (dir.path().join("device.db"), [7u8; 32]);
    drop(Device::create(&path, &key, &ed25519_dalek::SigningKey::from_bytes(&rand::random()), [1; 16]).unwrap());
    let open = || {
        let db = rusqlite::Connection::open(&path).unwrap();
        db.pragma_update(None, "key", format!("x'{}'", key.map(|b| format!("{b:02x}")).concat())).unwrap();
        db
    };

    open()
        .execute_batch("ALTER TABLE groups DROP COLUMN epoch_seq; ALTER TABLE groups DROP COLUMN unconfirmed")
        .unwrap();
    drop(Device::open(&path, &key).unwrap());
    open().execute_batch("SELECT epoch_seq, unconfirmed FROM groups").unwrap();
}
