//! The backup box (spec/09 §9.5): entries are objects in the operator's object storage, and the delivery
//! service keeps who may write, in what order, and how much room is used. It never sees an entry's content,
//! and keeps no time with an entry: only the order, and the day of the box's last write.

use super::*;

/// The most listings in one answer.
const LIST_MAX: u16 = 500;

/// Who signed a request on a box.
enum Signer {
    Read,
    Writer(Vec<u8>),
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The name of an entry in the object storage. It hides the box ID and the entry ID from whoever reads the
/// storage's own logs.
fn object(box_id: &[u8; 16], entry_id: &[u8; 16]) -> String {
    format!("boxes/{}", hex(&sigilo_proto::token::sha256(&[&box_id[..], &entry_id[..]].concat())))
}

fn today() -> i64 {
    (now() - now() % 86_400) as i64
}

/// Checks who signed the request: the box's read key, or one of its writer keys. A box that doesn't exist and a
/// wrong signature answer the same (spec/05 §5.3), and a request that passes is counted against the box's rate.
async fn signer(shared: &Shared, nonce: &[u8; 32], frame: &ClientFrame, box_id: &[u8; 16]) -> Result<Signer, Status> {
    let keys: Option<(Vec<u8>, Vec<Vec<u8>>)> = sqlx::query_as(
        "SELECT read_key, ARRAY(SELECT writer_key FROM box_writers WHERE box_id = $1) FROM boxes WHERE box_id = $1",
    )
    .bind(&box_id[..])
    .fetch_optional(&shared.pool)
    .await
    .map_err(database)?;
    let (read, writers) = keys.ok_or(Status::BadSignature)?;
    let tbs = SignedRequestTbs {
        nonce: *nonce,
        request_id: frame.request_id,
        request_type: frame.request_type,
        body: frame.body.clone(),
    }
    .tls_serialize_detached()
    .map_err(|_| Status::Malformed)?;
    let signed = |key: &[u8]| verify_with_label(key, "request", &tbs, frame.signature.as_slice());
    let who = if signed(&read) {
        Signer::Read
    } else {
        Signer::Writer(writers.into_iter().find(|w| signed(w)).ok_or(Status::BadSignature)?)
    };
    if !shared.reads.boxes.take(box_id, now(), 60, shared.limits.box_requests_per_minute) {
        return Err(Status::RateLimited);
    }
    Ok(who)
}

async fn read_signer(shared: &Shared, nonce: &[u8; 32], frame: &ClientFrame, box_id: &[u8; 16]) -> Result<(), Status> {
    match signer(shared, nonce, frame, box_id).await? {
        Signer::Read => Ok(()),
        // A writer key can only write.
        Signer::Writer(_) => Err(Status::BadSignature),
    }
}

fn is_a_key(key: &[u8]) -> bool {
    <[u8; 32]>::try_from(key).is_ok_and(|k| VerifyingKey::from_bytes(&k).is_ok())
}

fn store(shared: &Shared) -> Result<&dyn ObjectStore, Status> {
    shared.objects.as_deref().ok_or(Status::NotFound)
}

pub(super) async fn create(shared: &Shared, frame: &ClientFrame) -> Result<Vec<u8>, Status> {
    let r: CreateBox = parse(frame)?;
    let price = price(shared.tokens.as_deref(), r.token.as_slice())?;
    if !is_a_key(r.read_public_key.as_slice()) {
        return Err(Status::Malformed);
    }
    let mut tx = shared.pool.begin().await.map_err(database)?;
    spend(&mut tx, price).await?;
    let made =
        sqlx::query("INSERT INTO boxes (box_id, read_key, last_write) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
            .bind(&r.box_id[..])
            .bind(r.read_public_key.as_slice())
            .bind(today())
            .execute(&mut *tx)
            .await
            .map_err(database)?;
    if made.rows_affected() != 1 {
        return Err(Status::IdTaken);
    }
    tx.commit().await.map_err(database)?;
    Ok(Vec::new())
}

/// `AddBoxWriter` and `RemoveBoxWriter`. Removing a writer deletes nothing it wrote.
pub(super) async fn writer(
    shared: &Shared,
    nonce: &[u8; 32],
    frame: &ClientFrame,
    add: bool,
) -> Result<Vec<u8>, Status> {
    let r: BoxWriter = parse(frame)?;
    read_signer(shared, nonce, frame, &r.box_id).await?;
    if !is_a_key(r.writer.as_slice()) {
        return Err(Status::Malformed);
    }
    if add {
        let added = sqlx::query(
            "INSERT INTO box_writers SELECT $1, $2 WHERE (SELECT count(*) FROM box_writers WHERE box_id = $1) < $3 \
             ON CONFLICT DO NOTHING",
        )
        .bind(&r.box_id[..])
        .bind(r.writer.as_slice())
        .bind(i64::from(shared.limits.box_writers))
        .execute(&shared.pool)
        .await
        .map_err(database)?;
        if added.rows_affected() == 0 {
            // Either it was there already, or the box has as many writers as it may.
            let there: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM box_writers WHERE box_id = $1 AND writer_key = $2)")
                    .bind(&r.box_id[..])
                    .bind(r.writer.as_slice())
                    .fetch_one(&shared.pool)
                    .await
                    .map_err(database)?;
            if !there {
                return Err(Status::QuotaExceeded);
            }
        }
    } else {
        sqlx::query("DELETE FROM box_writers WHERE box_id = $1 AND writer_key = $2")
            .bind(&r.box_id[..])
            .bind(r.writer.as_slice())
            .execute(&shared.pool)
            .await
            .map_err(database)?;
    }
    Ok(Vec::new())
}

pub(super) async fn put(shared: &Shared, nonce: &[u8; 32], frame: &ClientFrame) -> Result<Vec<u8>, Status> {
    let r: PutBoxEntry = parse(frame)?;
    let Signer::Writer(writer) = signer(shared, nonce, frame, &r.box_id).await? else {
        // The read key reads; a device that writes registers a writer key.
        return Err(Status::BadSignature);
    };
    let store = store(shared)?;
    if r.size == 0 || r.size > shared.limits.box_entry_max {
        return Err(Status::Malformed);
    }
    let mut tx = shared.pool.begin().await.map_err(database)?;
    // The room is taken and the order assigned in one statement, so the quota can't be raced.
    let seq: Option<i64> = sqlx::query_scalar(
        "WITH n AS (UPDATE boxes SET last_seq = last_seq + 1, stored_bytes = stored_bytes + $2, last_write = $3 \
                    WHERE box_id = $1 AND stored_bytes + $2 <= $4 RETURNING last_seq) \
         INSERT INTO box_entries SELECT $1, last_seq, $5, $2, $6 FROM n RETURNING seq",
    )
    .bind(&r.box_id[..])
    .bind(r.size as i64)
    .bind(today())
    .bind(i64::try_from(shared.limits.box_bytes).unwrap_or(i64::MAX))
    .bind(&r.entry_id[..])
    .bind(&writer)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| match e.as_database_error().and_then(|d| d.code()).as_deref() {
        Some("23505") => Status::IdTaken,
        _ => database(e),
    })?;
    seq.ok_or(Status::QuotaExceeded)?;
    let name = object(&r.box_id, &r.entry_id);
    if is_dead(&mut tx, &name).await? {
        return Err(Status::IdTaken);
    }
    let links = store.urls(&name, r.size, 0).map_err(|StoreError| Status::Internal)?;
    tx.commit().await.map_err(database)?;
    BoxUrl { url: VLBytes::new(links.upload.into_bytes()) }.tls_serialize_detached().map_err(|_| Status::Internal)
}

pub(super) async fn delete_entry(shared: &Shared, nonce: &[u8; 32], frame: &ClientFrame) -> Result<Vec<u8>, Status> {
    let r: BoxEntryRef = parse(frame)?;
    // A writer deletes what it wrote; the read key deletes anything.
    let only_writer = match signer(shared, nonce, frame, &r.box_id).await? {
        Signer::Read => None,
        Signer::Writer(key) => Some(key),
    };
    let name = object(&r.box_id, &r.entry_id);
    let gone = sqlx::query(
        "WITH gone AS (DELETE FROM box_entries WHERE box_id = $1 AND entry_id = $2 \
                       AND ($3::bytea IS NULL OR writer_key = $3) RETURNING size), \
              dead AS (INSERT INTO dead_objects SELECT $4, $5 FROM gone \
                       ON CONFLICT (object) DO UPDATE SET delete_after = EXCLUDED.delete_after) \
         UPDATE boxes SET stored_bytes = GREATEST(stored_bytes - (SELECT size FROM gone), 0) \
         WHERE box_id = $1 AND EXISTS (SELECT 1 FROM gone)",
    )
    .bind(&r.box_id[..])
    .bind(&r.entry_id[..])
    .bind(only_writer)
    .bind(&name)
    .bind(last_deletion_day())
    .execute(&shared.pool)
    .await
    .map_err(database)?;
    if gone.rows_affected() == 0 {
        return Err(Status::NotFound);
    }
    if let Some(store) = &shared.objects {
        delete_now(store.as_ref(), &[name]).await;
    }
    Ok(Vec::new())
}

pub(super) async fn list(shared: &Shared, nonce: &[u8; 32], frame: &ClientFrame) -> Result<Vec<u8>, Status> {
    let r: ListBox = parse(frame)?;
    read_signer(shared, nonce, frame, &r.box_id).await?;
    let rows: Vec<(i64, Vec<u8>, i64)> = sqlx::query_as(
        "SELECT seq, entry_id, size FROM box_entries WHERE box_id = $1 AND seq > $2 ORDER BY seq LIMIT $3",
    )
    .bind(&r.box_id[..])
    .bind(i64::try_from(r.after_seq).map_err(|_| Status::Malformed)?)
    .bind(i64::from(r.max.min(LIST_MAX)))
    .fetch_all(&shared.pool)
    .await
    .map_err(database)?;
    let entries = rows
        .into_iter()
        .map(|(seq, entry_id, size)| {
            Ok(BoxListing {
                seq: seq as u64,
                entry_id: entry_id.try_into().map_err(|_| Status::Internal)?,
                size: size as u64,
            })
        })
        .collect::<Result<_, Status>>()?;
    BoxListings { entries }.tls_serialize_detached().map_err(|_| Status::Internal)
}

pub(super) async fn get(shared: &Shared, nonce: &[u8; 32], frame: &ClientFrame) -> Result<Vec<u8>, Status> {
    let r: BoxEntryRef = parse(frame)?;
    read_signer(shared, nonce, frame, &r.box_id).await?;
    let store = store(shared)?;
    let size: i64 = sqlx::query_scalar("SELECT size FROM box_entries WHERE box_id = $1 AND entry_id = $2")
        .bind(&r.box_id[..])
        .bind(&r.entry_id[..])
        .fetch_optional(&shared.pool)
        .await
        .map_err(database)?
        .ok_or(Status::NotFound)?;
    let links = store.urls(&object(&r.box_id, &r.entry_id), size as u64, 0).map_err(|StoreError| Status::Internal)?;
    BoxUrl { url: VLBytes::new(links.download.into_bytes()) }.tls_serialize_detached().map_err(|_| Status::Internal)
}

pub(super) async fn delete(shared: &Shared, nonce: &[u8; 32], frame: &ClientFrame) -> Result<Vec<u8>, Status> {
    let r: DeleteBox = parse(frame)?;
    read_signer(shared, nonce, frame, &r.box_id).await?;
    remove(&shared.pool, shared.objects.as_deref(), &r.box_id).await?;
    Ok(Vec::new())
}

/// Deletes a box and what it holds. Its objects are listed as dead in the same transaction, so that one the
/// storage fails to delete now is deleted later.
pub(super) async fn remove(pool: &PgPool, store: Option<&dyn ObjectStore>, box_id: &[u8; 16]) -> Result<(), Status> {
    let mut tx = pool.begin().await.map_err(database)?;
    // Locked first, so that no entry can be added between listing them and deleting the box.
    sqlx::query("SELECT 1 FROM boxes WHERE box_id = $1 FOR UPDATE")
        .bind(&box_id[..])
        .execute(&mut *tx)
        .await
        .map_err(database)?;
    let entries: Vec<Vec<u8>> = sqlx::query_scalar("SELECT entry_id FROM box_entries WHERE box_id = $1")
        .bind(&box_id[..])
        .fetch_all(&mut *tx)
        .await
        .map_err(database)?;
    let objects = entries
        .into_iter()
        .map(|id| <[u8; 16]>::try_from(id).map(|id| object(box_id, &id)).map_err(|_| Status::Internal))
        .collect::<Result<Vec<_>, _>>()?;
    sqlx::query(
        "INSERT INTO dead_objects SELECT unnest($1::text[]), $2 \
         ON CONFLICT (object) DO UPDATE SET delete_after = EXCLUDED.delete_after",
    )
    .bind(&objects)
    .bind(last_deletion_day())
    .execute(&mut *tx)
    .await
    .map_err(database)?;
    sqlx::query("DELETE FROM boxes WHERE box_id = $1").bind(&box_id[..]).execute(&mut *tx).await.map_err(database)?;
    tx.commit().await.map_err(database)?;
    if let Some(store) = store {
        delete_now(store, &objects).await;
    }
    Ok(())
}

/// Deletes the boxes nobody has written to for `expiry` seconds (spec/09 §9.5), so a user who stops using every
/// device doesn't leave a backup behind forever.
pub(super) async fn expire(pool: &PgPool, store: Option<&dyn ObjectStore>, expiry: u64) {
    let idle: Result<Vec<Vec<u8>>, _> = sqlx::query_scalar("SELECT box_id FROM boxes WHERE last_write < $1")
        .bind((now().saturating_sub(expiry)) as i64)
        .fetch_all(pool)
        .await;
    for box_id in idle.unwrap_or_default() {
        let Ok(box_id) = <[u8; 16]>::try_from(box_id) else { continue };
        if remove(pool, store, &box_id).await.is_err() {
            eprintln!("an idle box couldn't be deleted");
        }
    }
}
