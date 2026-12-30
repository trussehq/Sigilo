//! The backup box, on the device's side (spec/09): writing entries, reading the box with the recovery key, and
//! coming back to a new device from it.

use std::collections::HashMap;

use sigilo_proto::{
    backup::{self, BoxDeviceBody, BoxEntry, BoxEntryTbs, BoxEntryType, BoxGroupBody, BoxReadAccess, BoxWriteAccess},
    frames::{BoxEntryRef, BoxListings, BoxUrl, BoxWriter, CreateBox, DeleteBox, ListBox, PutBoxEntry},
    token::sha256,
};

use super::*;

/// A box's id and, on a personal device, the two seeds the read access is made of.
type Seeds = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);
/// A group's id, queue, knock key and rotation secret, as the database keeps them.
type GroupSecrets = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);
/// An entry to write: its type and slot, its body, and what a change in it is judged by.
type Change = (BoxEntryType, [u8; 16], Vec<u8>, Vec<u8>);

/// The most listings asked for at once.
const PAGE: u16 = 500;

fn backup_error(e: backup::Error) -> Error {
    Error::Refused(match e {
        backup::Error::Malformed => "a box entry is malformed",
        backup::Error::WrongKey => "that key doesn't open this box",
    })
}

fn http(e: impl std::fmt::Display) -> Error {
    Error::Transport(e.to_string())
}

/// A new recovery key: 32 random bytes the app shows once, as words, and never stores (spec/09 §9.1). Writing
/// them as words, and reading them back, is the app's.
pub fn new_recovery_key() -> [u8; 32] {
    rand::random()
}

/// The box a recovery key stands for.
pub fn recovery_access(recovery_key: &[u8; 32]) -> Result<BoxReadAccess, Error> {
    Ok(BoxReadAccess::from_recovery_key(&CryptoProvider::new().map_err(Error::mls)?, recovery_key))
}

fn url(answer: &[u8]) -> Result<String, Error> {
    let url = BoxUrl::tls_deserialize_exact(answer).map_err(Error::transport)?.url;
    String::from_utf8(url.as_slice().to_vec()).map_err(Error::transport)
}

/// What a device that is in the box wrote and a reader found: signed by that device, under the user's identity
/// key, and opened.
#[derive(Debug, Clone)]
pub struct BoxItem {
    pub entry_id: [u8; 16],
    /// The order the delivery service took the entry in.
    pub seq: u64,
    /// The writer's credential: which user, which device.
    pub credential: mls::DeviceCredential,
    pub entry_type: BoxEntryType,
    pub slot: [u8; 16],
    pub counter: u64,
    pub body: Vec<u8>,
    /// The entry as its writer signed it, for copying it into another box ([`Device::change_recovery_key`]).
    pub entry: BoxEntry,
}

/// How long a read of a box waits before it asks again after the delivery service said "rate limited", and how
/// many times it does: a bit more than the minute the limit counts, the same for all of a box's readers and
/// writers together (spec/05 §5.9). A box of some hundreds of entries needs one request for each.
///
/// shortcut: no progress for the app and no batching, so a box of thousands of entries takes minutes; upgrade with a batch read in the protocol.
const RATE_PAUSE: std::time::Duration = std::time::Duration::from_secs(2);
const RATE_TRIES: u32 = 35;

/// Does `request`, and does it again after `pause` as long as the answer is "rate limited", up to [`RATE_TRIES`].
async fn paced<T>(pause: std::time::Duration, mut request: impl AsyncFnMut() -> Result<T, Error>) -> Result<T, Error> {
    for _ in 1..RATE_TRIES {
        match request().await {
            Err(Error::Server(Status::RateLimited)) => tokio::time::sleep(pause).await,
            answer => return answer,
        }
    }
    request().await
}

/// Every entry of the box that opens and whose signature and credential are right, newest first among those of
/// one device and one thing.
async fn list_items(connection: &mut Connection, access: &BoxReadAccess) -> Result<Vec<BoxItem>, Error> {
    let crypto = CryptoProvider::new().map_err(Error::mls)?;
    let (_, private) = access.box_keys(&crypto, CIPHERSUITE.hpke_config()).map_err(backup_error)?;
    let (read, client) = (access.read_key(), reqwest::Client::new());
    let (mut items, mut after_seq) = (Vec::new(), 0);
    loop {
        let list = ListBox { box_id: access.box_id, after_seq, max: PAGE };
        let answer =
            paced(RATE_PAUSE, async || connection.request(RequestType::ListBox, &list, Some(&read)).await).await?;
        let listings = BoxListings::tls_deserialize_exact(answer).map_err(Error::transport)?.entries;
        let Some(last) = listings.last() else { return Ok(items) };
        after_seq = last.seq;
        for listing in listings {
            let get = BoxEntryRef { box_id: access.box_id, entry_id: listing.entry_id };
            let answer =
                match paced(RATE_PAUSE, async || connection.request(RequestType::GetBoxEntry, &get, Some(&read)).await)
                    .await
                {
                    Ok(answer) => answer,
                    Err(Error::Server(Status::NotFound)) => continue,
                    Err(e) => return Err(e),
                };
            // An entry whose upload never finished isn't there (the storage says 404): the writer deletes it, or it
            // stays unread. Any other failure is an error and not a missing entry: a read that skipped an entry
            // would copy the box without it and then delete the old one.
            let response = client.get(url(&answer)?).send().await.map_err(http)?;
            if response.status() == reqwest::StatusCode::NOT_FOUND {
                continue;
            }
            let blob = response.error_for_status().map_err(http)?.bytes().await.map_err(http)?;
            let Ok(entry) = backup::open_entry(
                &crypto,
                CIPHERSUITE.hpke_config(),
                &access.box_id,
                &private,
                &listing.entry_id,
                &blob,
            ) else {
                continue;
            };
            let Some(credential) = entry.verify() else { continue };
            items.push(BoxItem {
                entry_id: listing.entry_id,
                seq: listing.seq,
                credential,
                entry_type: entry.tbs.entry_type,
                slot: entry.tbs.slot,
                counter: entry.tbs.counter,
                body: entry.tbs.body.as_slice().to_vec(),
                entry,
            });
        }
    }
}

/// What the box holds: for each device and thing, the entry with the highest counter (spec/09 §9.2). It doesn't
/// say the entries are the user's: a device with a writer key can write anything, and a restore checks (see
/// [`Device::restore`]).
pub async fn read_box(connection: &mut Connection, access: &BoxReadAccess) -> Result<Vec<BoxItem>, Error> {
    let mut newest: HashMap<([u8; 16], u8, [u8; 16]), BoxItem> = HashMap::new();
    for item in list_items(connection, access).await? {
        let key = (item.credential.device_id, item.entry_type as u8, item.slot);
        if newest.get(&key).is_none_or(|other| other.counter < item.counter) {
            newest.insert(key, item);
        }
    }
    let mut items: Vec<_> = newest.into_values().collect();
    items.sort_by_key(|i| i.seq);
    Ok(items)
}

/// Deletes the box and everything in it. Whoever has the read key can.
pub async fn delete_box(connection: &mut Connection, access: &BoxReadAccess) -> Result<(), Error> {
    let request = DeleteBox { box_id: access.box_id };
    connection.request(RequestType::DeleteBox, &request, Some(&access.read_key())).await.map(drop)
}

/// Registers a writer key, a device's own or one of a shared terminal it approved. Whoever has the read key can.
pub async fn add_box_writer(
    connection: &mut Connection,
    access: &BoxReadAccess,
    writer: &[u8; 32],
) -> Result<(), Error> {
    let request = BoxWriter { box_id: access.box_id, writer: VLBytes::new(writer.to_vec()) };
    connection.request(RequestType::AddBoxWriter, &request, Some(&access.read_key())).await.map(drop)
}

/// Takes a writer key out, as when a device is revoked (spec/09 §9.5). What it wrote stays: see
/// [`delete_box_entries_of`].
pub async fn remove_box_writer(
    connection: &mut Connection,
    access: &BoxReadAccess,
    writer: &[u8; 32],
) -> Result<(), Error> {
    let request = BoxWriter { box_id: access.box_id, writer: VLBytes::new(writer.to_vec()) };
    connection.request(RequestType::RemoveBoxWriter, &request, Some(&access.read_key())).await.map(drop)
}

/// Deletes every entry the device wrote that the reader can open, as when a device is revoked (spec/09 §9.5).
/// Returns how many. Which writer key was the device's is for the caller to know: the box doesn't say.
pub async fn delete_box_entries_of(
    connection: &mut Connection,
    access: &BoxReadAccess,
    device_id: [u8; 16],
) -> Result<usize, Error> {
    let mut deleted = 0;
    for item in list_items(connection, access).await?.into_iter().filter(|i| i.credential.device_id == device_id) {
        let request = BoxEntryRef { box_id: access.box_id, entry_id: item.entry_id };
        match connection.request(RequestType::DeleteBoxEntry, &request, Some(&access.read_key())).await {
            Ok(_) => deleted += 1,
            Err(Error::Server(Status::NotFound)) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(deleted)
}

const BOX_REQUEST_LABEL: &[u8] = b"Sigilo v0 box key request";
const BOX_KEY_LABEL: &[u8] = b"Sigilo v0 box key";
const BOX_WRITER_LABEL: &[u8] = b"Sigilo v0 box writer";
/// The writer keys a personal device keeps registered in a box for one other device: the three a terminal keeps of its
/// own requests, so that nothing it can still use is taken out, and no more than it can use.
const WRITER_KEYS_PER_DEVICE: i64 = 3;

/// What [`Device::change_recovery_key`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangedKey {
    /// How many entries of other devices went into the new box.
    pub copied: usize,
    /// Whether the old box is gone. If not, whoever has the old key can still read what it held (not what is written
    /// from now on); it expires if nobody writes to it (spec/09 §9.5).
    pub old_box_deleted: bool,
}

/// A device that came back from a box.
pub struct BoxRestored {
    pub device: Device,
    /// The user's identity key, from the box. A personal device keeps it ([`Device::keep_identity_key`]); a shared
    /// terminal doesn't.
    pub identity: SigningKey,
    /// The groups it is back in.
    pub groups: Vec<GroupId>,
    /// The groups it couldn't come back to: none of the secrets in the box opens their queue, or they have no
    /// GroupInfo. Someone of the group has to add this device again: [`Device::request_to_join`].
    pub skipped: Vec<SkippedGroup>,
}

/// A group a restore couldn't come back to, with what it takes to ask its members (spec/04 §4.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedGroup {
    pub queue_id: [u8; 16],
    pub knock_key: [u8; 32],
}

impl Device {
    fn box_row(&self) -> Result<Option<(BoxWriteAccess, SigningKey)>, Error> {
        let row: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = self
            .db
            .query_row("SELECT box_id, box_public_key, writer_key FROM box", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        row.map(|(id, public, writer)| {
            Ok((
                BoxWriteAccess { box_id: array(id)?, box_public_key: VLBytes::new(public) },
                SigningKey::from_bytes(&array(writer)?),
            ))
        })
        .transpose()
    }

    /// This device's signature key, which a `device` entry carries. The library keeps the private part where only a
    /// serialization reaches it.
    ///
    /// shortcut: the copy in the serialization isn't zeroed when it's dropped. It's the same key the database holds.
    fn signature_seed(&self) -> Result<[u8; 32], Error> {
        let json = serde_json::to_value(&self.signer).map_err(Error::mls)?;
        let bytes: Vec<u8> = json
            .get("private")
            .and_then(|p| p.as_array())
            .map(|p| p.iter().filter_map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok())).collect())
            .unwrap_or_default();
        array(bytes)
    }

    /// What this device needs to write to its user's box, if it has it.
    pub fn box_write_access(&self) -> Result<Option<BoxWriteAccess>, Error> {
        Ok(self.box_row()?.map(|(access, _)| access))
    }

    /// The box's read access, on a personal device only.
    pub fn box_read_access(&self) -> Result<Option<BoxReadAccess>, Error> {
        let row: Option<Seeds> = self
            .db
            .query_row("SELECT box_id, hpke_seed, read_seed FROM box", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        match row {
            Some((id, Some(hpke), Some(read))) => {
                Ok(Some(BoxReadAccess { box_id: array(id)?, hpke_seed: array(hpke)?, read_seed: array(read)? }))
            }
            _ => Ok(None),
        }
    }

    /// The public part of this device's writer key: what the holder of the read key registers
    /// ([`add_box_writer`]) for this device to write.
    pub fn box_writer_key(&self) -> Result<Option<[u8; 32]>, Error> {
        Ok(self.box_row()?.map(|(_, writer)| writer.verifying_key().to_bytes()))
    }

    /// Keeps `access` and makes this device's writer key, which has to be registered before it can write. A
    /// different box than before starts over.
    pub fn keep_box_write_access(&self, access: &BoxWriteAccess) -> Result<[u8; 32], Error> {
        if let Some((kept, writer)) = self.box_row()? {
            if kept == *access {
                return Ok(writer.verifying_key().to_bytes());
            }
        }
        let writer = SigningKey::from_bytes(&rand::random());
        self.switch_box(access, &writer)?;
        Ok(writer.verifying_key().to_bytes())
    }

    /// Goes to the box `access` with `writer` as this device's key there. The counter goes on: what this device
    /// wrote in another box, copied, must not outrank what it writes.
    fn switch_box(&self, access: &BoxWriteAccess, writer: &SigningKey) -> Result<(), Error> {
        let counter: i64 = self.db.query_row("SELECT COALESCE(MAX(counter), 0) FROM box", [], |r| r.get(0))?;
        let tx = self.db.unchecked_transaction()?;
        tx.execute("DELETE FROM box", [])?;
        tx.execute("DELETE FROM box_written", [])?;
        tx.execute(
            "INSERT INTO box (only_row, box_id, box_public_key, writer_key, counter) VALUES (1, ?, ?, ?, ?)",
            params![access.box_id, access.box_public_key.as_slice(), writer.to_bytes().as_slice(), counter],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Keeps the read access too, as a personal device does so that it can register the writer keys of the
    /// terminals it approves. A shared terminal never does.
    pub fn keep_box_read_access(&self, access: &BoxReadAccess) -> Result<(), Error> {
        let write = access.write_access(&self.crypto, CIPHERSUITE.hpke_config()).map_err(backup_error)?;
        self.keep_box_write_access(&write)?;
        self.db.execute(
            "UPDATE box SET hpke_seed = ?, read_seed = ?",
            params![access.hpke_seed.as_slice(), access.read_seed.as_slice()],
        )?;
        Ok(())
    }

    /// Wipes the read access from this device, as a terminal does once its writer key is registered.
    pub fn forget_box_read_access(&self) -> Result<(), Error> {
        self.db.execute("UPDATE box SET hpke_seed = NULL, read_seed = NULL", [])?;
        Ok(())
    }

    /// Makes the box a recovery key stands for, and puts this device in it as a writer and a reader. The key comes
    /// from [`new_recovery_key`]; the app shows it once.
    pub async fn create_box(&mut self, connection: &mut Connection, access: &BoxReadAccess) -> Result<(), Error> {
        self.make_box(connection, access).await?;
        self.join_box(connection, access, true).await
    }

    /// Asks the delivery service for the box a recovery key stands for; it costs a token.
    async fn make_box(&mut self, connection: &mut Connection, access: &BoxReadAccess) -> Result<(), Error> {
        let token = self.next_token()?;
        let request = CreateBox {
            token: VLBytes::new(token.clone().unwrap_or_default()),
            box_id: access.box_id,
            read_public_key: VLBytes::new(access.read_key().verifying_key().to_bytes().to_vec()),
        };
        let created = connection.request(RequestType::CreateBox, &request, None).await;
        self.settle(token, created).map(|_| ())
    }

    /// Changes the recovery key (spec/09 §9.6): makes the box `new` stands for, copies into it every entry of the
    /// box this device reads (as their writers signed them: only the sealing changes), registers this device's
    /// writer key there, moves to the new box and deletes the old one. Whoever had the old key can no longer read
    /// anything that is written from now on, nor write.
    ///
    /// The user's other devices keep writing to the old box, which is gone, until they are given the new key
    /// ([`Device::keep_box_read_access`] and [`Device::join_box`]). shortcut: the spec has the new access reach
    /// them through the self group, and that message isn't defined yet: the app has the user type the key.
    pub async fn change_recovery_key(
        &mut self,
        connection: &mut Connection,
        new: &BoxReadAccess,
    ) -> Result<ChangedKey, Error> {
        let old = self.box_read_access()?.ok_or(Error::Refused("this device can't read the box"))?;
        if old.box_id == new.box_id {
            return Err(Error::Refused("that is the recovery key in use"));
        }
        let items = read_box(connection, &old).await?;
        self.make_box(connection, new).await?;
        // This device's key in the new box. It is kept only once everything is there: until then a failure leaves the
        // device on the old box, and trying again makes another new box.
        let writer = SigningKey::from_bytes(&rand::random());
        // What this device wrote itself isn't copied: it writes it again below, and nothing is left twice.
        let mine = self.device_id();
        let others: Vec<&BoxItem> = items.iter().filter(|i| i.credential.device_id != mine).collect();
        let copied = async {
            add_box_writer(connection, new, &writer.verifying_key().to_bytes()).await?;
            let write = new.write_access(&self.crypto, CIPHERSUITE.hpke_config()).map_err(backup_error)?;
            for item in &others {
                put_entry(&self.crypto, connection, &write, &writer, &item.entry).await?;
            }
            Ok::<_, Error>(write)
        }
        .await;
        let write = match copied {
            Ok(write) => write,
            Err(e) => {
                // The box this device made is no use to anybody, and nobody has its key: it isn't left to expire.
                let _ = delete_box(connection, new).await;
                return Err(e);
            }
        };
        let tx = self.db.unchecked_transaction()?;
        // The counter goes on from where it was, so that what this device writes next outranks what it copied.
        tx.execute(
            "UPDATE box SET box_id = ?, box_public_key = ?, writer_key = ?, hpke_seed = ?, read_seed = ?",
            params![
                new.box_id,
                write.box_public_key.as_slice(),
                writer.to_bytes().as_slice(),
                new.hpke_seed.as_slice(),
                new.read_seed.as_slice(),
            ],
        )?;
        tx.execute("DELETE FROM box_written", [])?;
        tx.commit()?;
        // If this fails the box lacks this device's entries until the next `back_up`, which the app does anyway.
        let _ = self.back_up(connection).await;
        let old_box_deleted = delete_box(connection, &old).await.is_ok();
        Ok(ChangedKey { copied: others.len(), old_box_deleted })
    }

    /// Puts this device in the box a recovery key stands for, as a writer. A shared terminal does it with
    /// `personal = false`, and so ends up with the write access only.
    pub async fn join_box(
        &mut self,
        connection: &mut Connection,
        access: &BoxReadAccess,
        personal: bool,
    ) -> Result<(), Error> {
        self.keep_box_read_access(access)?;
        let writer = self.box_writer_key()?.ok_or(Error::Refused("this device has no box"))?;
        add_box_writer(connection, access, &writer).await?;
        if !personal {
            self.forget_box_read_access()?;
        }
        Ok(())
    }

    /// The identity key pinned for this user.
    pub(crate) fn pinned_identity(&self) -> Result<ed25519_dalek::VerifyingKey, Error> {
        let pinned: Vec<u8> =
            self.db.query_row("SELECT identity_key FROM pins WHERE user_id = ?", [self.user_id], |r| r.get(0))?;
        ed25519_dalek::VerifyingKey::from_bytes(&array(pinned)?).map_err(|_| Error::Refused("bad identity key"))
    }

    /// What a [`BoxKeyRequest`] or a [`BoxKeyFor`] says, for signing: the user and the device it is for come first.
    pub(crate) fn box_key_text(&self, label: &[u8], device_id: &[u8; 16], parts: &[&[u8]]) -> Vec<u8> {
        let mut text = [label, &self.user_id, device_id].concat();
        for part in parts {
            text.extend_from_slice(&(part.len() as u32).to_be_bytes());
            text.extend_from_slice(part);
        }
        text
    }

    /// This personal device can't write to the backup (the recovery key was changed): asks the user's other
    /// personal devices, through the self group, for the new access. Only a device that holds the identity key can
    /// ask, and the answer comes sealed to a key made now (spec/09 §9.6).
    pub async fn request_box_key(&mut self, connection: &mut Connection) -> Result<(), Error> {
        use ed25519_dalek::Signer as _;
        let own = self.self_group()?.ok_or(Error::Refused("this device has no self group"))?;
        let identity = self.identity_key()?.ok_or(Error::Refused("this device doesn't hold the identity key"))?;
        // The others read it in the epoch the group is in now.
        self.sync(connection, &own).await?;
        let pair = self
            .crypto
            .derive_hpke_keypair(CIPHERSUITE.hpke_config(), &rand::random::<[u8; 32]>())
            .map_err(Error::mls)?;
        self.db.execute("INSERT INTO box_key_requests VALUES (?, ?)", params![pair.public, &*pair.private])?;
        // Old requests that never got an answer don't pile up.
        self.db.execute(
            "DELETE FROM box_key_requests WHERE rowid NOT IN (SELECT rowid FROM box_key_requests ORDER BY rowid DESC LIMIT 3)",
            [],
        )?;
        let device_id = self.device_id();
        let text = self.box_key_text(BOX_REQUEST_LABEL, &device_id, &[&pair.public]);
        let request = BoxKeyRequest {
            device_id,
            public_key: VLBytes::new(pair.public),
            signature: VLBytes::new(identity.sign(&text).to_bytes().to_vec()),
        };
        self.send(connection, &own, &SelfMessage::encode(SELF_BOX_REQUEST, &request)).await.map(drop)
    }

    /// Answers a [`BoxKeyRequest`] of another device of the user with the access this device reads the backup
    /// with, if it has it. Returns whether it answered. A request that the identity key didn't sign, or from a
    /// device that isn't in the self group, is dropped.
    pub(crate) async fn answer_box_request(
        &mut self,
        connection: &mut Connection,
        own: &[u8],
        request: &BoxKeyRequest,
    ) -> Result<bool, Error> {
        use ed25519_dalek::{Signer as _, Verifier as _};
        let (Some(access), Some(identity)) = (self.box_read_access()?, self.identity_key()?) else { return Ok(false) };
        let text = self.box_key_text(BOX_REQUEST_LABEL, &request.device_id, &[request.public_key.as_slice()]);
        let signature = ed25519_dalek::Signature::from_slice(request.signature.as_slice());
        let signed = signature.is_ok_and(|s| self.pinned_identity().is_ok_and(|k| k.verify(&text, &s).is_ok()));
        if !signed
            || request.device_id == self.device_id()
            || !self.view(own)?.members.iter().any(|(_, c)| c.device_id == request.device_id)
        {
            return Ok(false);
        }
        let info = [BOX_KEY_LABEL, &self.user_id, &request.device_id].concat();
        let plain = [access.box_id.as_slice(), &access.hpke_seed, &access.read_seed].concat();
        let sealed = self
            .crypto
            .hpke_seal(CIPHERSUITE.hpke_config(), request.public_key.as_slice(), &info, own, &plain)
            .map_err(Error::mls)?;
        let text = self.box_key_text(
            BOX_KEY_LABEL,
            &request.device_id,
            &[sealed.kem_output.as_slice(), sealed.ciphertext.as_slice()],
        );
        let body = BoxKeyFor {
            device_id: request.device_id,
            kem_output: sealed.kem_output,
            ciphertext: sealed.ciphertext,
            signature: VLBytes::new(identity.sign(&text).to_bytes().to_vec()),
        };
        self.send(connection, own, &SelfMessage::encode(SELF_BOX_KEY, &body)).await?;
        Ok(true)
    }

    /// Opens the access that another device of the user sent this one, and goes to that box as a personal device.
    /// Dropped (and the request stays) if the identity key didn't sign it, or the box doesn't answer to the key: a
    /// device that is out of date answers with the old one too. Returns whether it moved.
    pub(crate) async fn take_box_key(
        &mut self,
        connection: &mut Connection,
        own: &[u8],
        sealed: &BoxKeyFor,
    ) -> Result<bool, Error> {
        use ed25519_dalek::Verifier as _;
        let text = self.box_key_text(
            BOX_KEY_LABEL,
            &sealed.device_id,
            &[sealed.kem_output.as_slice(), sealed.ciphertext.as_slice()],
        );
        let signature = ed25519_dalek::Signature::from_slice(sealed.signature.as_slice());
        if !signature.is_ok_and(|s| self.pinned_identity().is_ok_and(|k| k.verify(&text, &s).is_ok())) {
            return Ok(false);
        }
        let info = [BOX_KEY_LABEL, &self.user_id, &sealed.device_id].concat();
        let ciphertext =
            HpkeCiphertext { kem_output: sealed.kem_output.clone(), ciphertext: sealed.ciphertext.clone() };
        let mut statement = self.db.prepare("SELECT secret FROM box_key_requests ORDER BY rowid DESC")?;
        let secrets: Vec<Vec<u8>> = statement.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
        drop(statement);
        for secret in secrets {
            let Ok(plain) = self.crypto.hpke_open(CIPHERSUITE.hpke_config(), &ciphertext, &secret, &info, own) else {
                continue;
            };
            let Ok(plain) = <[u8; 80]>::try_from(plain) else { return Ok(false) };
            let access = BoxReadAccess {
                box_id: array(plain[..16].to_vec())?,
                hpke_seed: array(plain[16..48].to_vec())?,
                read_seed: array(plain[48..].to_vec())?,
            };
            if self.box_read_access()?.is_some_and(|a| a.box_id == access.box_id) {
                return Ok(false);
            }
            match read_box(connection, &access).await {
                Err(Error::Server(Status::BadSignature)) => return Ok(false),
                other => drop(other?),
            }
            self.join_box(connection, &access, true).await?;
            self.db.execute("DELETE FROM box_key_requests", [])?;
            return Ok(true);
        }
        Ok(false)
    }

    /// A device that only writes to the backup (a shared terminal) and got `BadSignature` because the recovery key
    /// changed asks a personal device, through the self group, to register a writer key it makes now in the new
    /// box (spec/09 §9.6). The answer is [`Answered::box_writer_received`].
    pub async fn request_box_writer(&mut self, connection: &mut Connection) -> Result<(), Error> {
        let own = self.self_group()?.ok_or(Error::Refused("this device has no self group"))?;
        // The others read it in the epoch the group is in now.
        self.sync(connection, &own).await?;
        let writer = SigningKey::from_bytes(&rand::random());
        let public = writer.verifying_key().to_bytes();
        self.db
            .execute("INSERT INTO box_writer_requests VALUES (?, ?)", params![public, writer.to_bytes().as_slice()])?;
        // Old requests that never got an answer don't pile up.
        self.db.execute(
            "DELETE FROM box_writer_requests WHERE rowid NOT IN (SELECT rowid FROM box_writer_requests ORDER BY rowid DESC LIMIT 3)",
            [],
        )?;
        let request = BoxWriterRequest { device_id: self.device_id(), writer_key: VLBytes::new(public.to_vec()) };
        self.send(connection, &own, &SelfMessage::encode(SELF_BOX_WRITER_REQUEST, &request)).await.map(drop)
    }

    /// Registers the writer key of a [`BoxWriterRequest`] in the box this device reads, and says so to the device
    /// that asked. Returns whether it did. `sender` is the device the group says sent it: a device asks for itself,
    /// and a request that names another is dropped. So is one from a device that isn't in the self group, one this
    /// device can't register for (it reads a box that is gone, or that has its limit of writers) and one that
    /// isn't a key. At most [`WRITER_KEYS_PER_DEVICE`] keys stay registered for a device: older ones are taken out.
    ///
    /// shortcut: a device that still reads a box that wasn't deleted ([`ChangedKey::old_box_deleted`] was false)
    /// registers the terminal there and answers with it, and the terminal can't tell it from the current one; the
    /// old box can't be deleted later yet, so upgrade when it can.
    pub(crate) async fn answer_box_writer(
        &mut self,
        connection: &mut Connection,
        own: &[u8],
        sender: [u8; 16],
        request: &BoxWriterRequest,
    ) -> Result<bool, Error> {
        use ed25519_dalek::Signer as _;
        let (Some(access), Some(identity)) = (self.box_read_access()?, self.identity_key()?) else { return Ok(false) };
        let Ok(writer) = <[u8; 32]>::try_from(request.writer_key.as_slice()) else { return Ok(false) };
        if request.device_id != sender
            || request.device_id == self.device_id()
            || !self.view(own)?.members.iter().any(|(_, c)| c.device_id == request.device_id)
        {
            return Ok(false);
        }
        match add_box_writer(connection, &access, &writer).await {
            Ok(()) => {}
            // The box is gone, has all the writers it may, or this isn't a key: nothing to answer, and the rest of
            // the self group is read all the same.
            Err(Error::Server(Status::BadSignature | Status::QuotaExceeded | Status::Malformed)) => {
                return Ok(false);
            }
            Err(e) => return Err(e),
        }
        let write = access.write_access(&self.crypto, CIPHERSUITE.hpke_config()).map_err(backup_error)?;
        let text = self.box_key_text(
            BOX_WRITER_LABEL,
            &request.device_id,
            &[&write.box_id, write.box_public_key.as_slice(), &writer],
        );
        let body = BoxWriteFor {
            device_id: request.device_id,
            box_id: write.box_id,
            box_public_key: write.box_public_key,
            writer_key: request.writer_key.clone(),
            signature: VLBytes::new(identity.sign(&text).to_bytes().to_vec()),
        };
        self.send(connection, own, &SelfMessage::encode(SELF_BOX_WRITER, &body)).await?;
        // shortcut: only the keys this device registered are known to it, so a personal device that was off keeps
        // no row for what another one registered; upgrade when the box can list its writers.
        self.db.execute(
            "INSERT OR IGNORE INTO box_writers_given VALUES (?, ?, ?)",
            params![access.box_id, request.device_id, writer],
        )?;
        let old: Vec<Vec<u8>> = {
            let mut statement = self.db.prepare(
                "SELECT writer_key FROM box_writers_given WHERE box_id = ? AND device_id = ? \
                 ORDER BY rowid DESC LIMIT -1 OFFSET ?",
            )?;
            let rows =
                statement.query_map(params![access.box_id, request.device_id, WRITER_KEYS_PER_DEVICE], |r| r.get(0))?;
            rows.collect::<Result<_, _>>()?
        };
        for key in old {
            // A key that can't be taken out now is tried again with the next request of that device.
            remove_box_writer(connection, &access, &array(key.clone())?).await?;
            self.db.execute(
                "DELETE FROM box_writers_given WHERE box_id = ? AND writer_key = ?",
                params![access.box_id, key],
            )?;
        }
        Ok(true)
    }

    /// Goes to the new box with the writer key a personal device registered there, if the identity key signed the
    /// answer and it names a key this device asked with. Returns whether it moved.
    pub(crate) fn take_box_writer(&self, answer: &BoxWriteFor) -> Result<bool, Error> {
        use ed25519_dalek::Verifier as _;
        let text = self.box_key_text(
            BOX_WRITER_LABEL,
            &answer.device_id,
            &[&answer.box_id, answer.box_public_key.as_slice(), answer.writer_key.as_slice()],
        );
        let signature = ed25519_dalek::Signature::from_slice(answer.signature.as_slice());
        if !signature.is_ok_and(|s| self.pinned_identity().is_ok_and(|k| k.verify(&text, &s).is_ok())) {
            return Ok(false);
        }
        let secret: Option<Vec<u8>> = self
            .db
            .query_row(
                "SELECT secret FROM box_writer_requests WHERE public_key = ?",
                [answer.writer_key.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        let Some(secret) = secret else { return Ok(false) };
        let writer = SigningKey::from_bytes(&array(secret)?);
        let access = BoxWriteAccess { box_id: answer.box_id, box_public_key: answer.box_public_key.clone() };
        self.switch_box(&access, &writer)?;
        self.db.execute("DELETE FROM box_writer_requests", [])?;
        Ok(true)
    }

    /// Writes to the box what changed since the last time: the identity key if this device keeps it, this
    /// device's own keys, and a group's secrets when its queue or rotation secret changed. Deletes the entries it
    /// replaces and those of groups this device left. Returns how many entries it wrote.
    ///
    /// shortcut: history, files and settings entries (spec/09 §9.3) aren't written yet.
    pub async fn back_up(&mut self, connection: &mut Connection) -> Result<usize, Error> {
        let (access, writer) = self.box_row()?.ok_or(Error::Refused("this device has no box"))?;
        let credential = device_credential(&self.credential.credential).expect("made by this SDK");
        let device_key = SigningKey::from_bytes(&self.signature_seed()?);
        let mut changes: Vec<Change> = Vec::new();
        if let Some(identity) = self.identity_key()? {
            let body = identity.to_bytes().to_vec();
            changes.push((BoxEntryType::Identity, [0; 16], body.clone(), body));
        }
        let body = BoxDeviceBody {
            device_id: credential.device_id,
            credential: VLBytes::new(credential.tls_serialize_detached().map_err(Error::mls)?),
            signature_private_key: VLBytes::new(device_key.to_bytes().to_vec()),
        };
        let body = body.tls_serialize_detached().map_err(Error::mls)?;
        changes.push((BoxEntryType::Device, [0; 16], body.clone(), body));
        let mut statement =
            self.db.prepare("SELECT group_id, queue_id, knock_key, rotation_secret FROM groups WHERE active = 1")?;
        let groups: Vec<GroupSecrets> =
            statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<Result<_, _>>()?;
        drop(statement);
        let provider = self.provider();
        let mut kept = Vec::new();
        for (group, queue_id, knock_key, rotation_secret) in groups {
            let queue_id: [u8; 16] = array(queue_id)?;
            let body = BoxGroupBody {
                queue_id,
                knock_key: array(knock_key)?,
                rotation_epoch: self.load(&provider, &group)?.epoch().as_u64(),
                rotation_secret: VLBytes::new(rotation_secret.clone()),
            };
            // The epoch alone doesn't make a new entry: only what a restore needs does.
            let said = [queue_id.as_slice(), &body.knock_key, &rotation_secret].concat();
            kept.push(queue_id);
            changes.push((BoxEntryType::Group, queue_id, body.tls_serialize_detached().map_err(Error::mls)?, said));
        }

        let mut written = 0;
        for (entry_type, slot, body, said) in changes {
            let digest = sha256(&[&[entry_type as u8][..], &slot, &said].concat());
            let old: Option<(Vec<u8>, Vec<u8>)> = self
                .db
                .query_row(
                    "SELECT entry_id, digest FROM box_written WHERE entry_type = ? AND slot = ?",
                    params![entry_type as u8, slot],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if old.as_ref().is_some_and(|(_, d)| *d == digest) {
                continue;
            }
            self.db.execute("UPDATE box SET counter = counter + 1", [])?;
            let counter: i64 = self.db.query_row("SELECT counter FROM box", [], |r| r.get(0))?;
            let tbs = BoxEntryTbs {
                entry_type,
                slot,
                device_id: credential.device_id,
                counter: counter as u64,
                body: VLBytes::new(body),
            };
            let entry = BoxEntry::sign(tbs, &credential, &device_key).map_err(backup_error)?;
            let entry_id = put_entry(&self.crypto, connection, &access, &writer, &entry).await?;
            self.db.execute(
                "INSERT OR REPLACE INTO box_written VALUES (?, ?, ?, ?)",
                params![entry_type as u8, slot, entry_id, digest],
            )?;
            written += 1;
            if let Some((old, _)) = old {
                // shortcut: an old entry that can't be deleted now stays until the box's owner deletes it; a reader
                // ignores it, because the new one has a higher counter.
                let _ = delete_entry(connection, &access, &writer, array(old)?).await;
            }
        }

        // A group this device left takes its entry with it.
        let mut statement = self.db.prepare("SELECT slot, entry_id FROM box_written WHERE entry_type = ?")?;
        let all: Vec<(Vec<u8>, Vec<u8>)> = statement
            .query_map([BoxEntryType::Group as u8], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?;
        drop(statement);
        for (slot, entry_id) in all {
            if !kept.contains(&array::<16>(slot.clone())?) {
                let _ = delete_entry(connection, &access, &writer, array(entry_id)?).await;
                self.db.execute(
                    "DELETE FROM box_written WHERE entry_type = ? AND slot = ?",
                    params![BoxEntryType::Group as u8, slot],
                )?;
            }
        }
        Ok(written)
    }

    /// A new device from the box a recovery key stands for (spec/09 §9.6). Takes the user's identity key, and
    /// then, if `take_over` names a device of the box, becomes that device again (the same keys, so that its old
    /// leaf in each group is replaced); otherwise it is a new device of the user. It comes back to every group the
    /// box has the secrets of, and registers its own writer key; whether it is a personal device or a terminal is
    /// for the app to say afterwards ([`Device::keep_identity_key`], [`Device::keep_box_read_access`]).
    ///
    /// Only what the oldest identity entry vouches for counts: a device that can write to the box could write an
    /// identity entry of its own, but it can't write an older one.
    ///
    /// shortcut: if it fails halfway, the writer key it registered stays in the box (nothing says which one was its
    /// own once the database is gone) and, in each group it had joined, so does the leaf of a device the directory
    /// never saw; the next try is another new device, and it works. Upgrade when devices nobody sees are removed.
    pub async fn restore(
        path: &Path,
        key: &[u8; 32],
        connection: &mut Connection,
        access: &BoxReadAccess,
        take_over: Option<[u8; 16]>,
    ) -> Result<BoxRestored, Error> {
        let items = read_box(connection, access).await?;
        let (identity, user_id) = items
            .iter()
            .filter(|i| i.entry_type == BoxEntryType::Identity)
            .find_map(|i| {
                let identity = SigningKey::from_bytes(&i.body.clone().try_into().ok()?);
                (identity.verifying_key().to_bytes() == i.credential.identity_key.as_slice())
                    .then_some((identity, i.credential.user_id))
            })
            .ok_or(Error::Refused("the box has no identity key"))?;
        let ours = |i: &&BoxItem| {
            i.credential.user_id == user_id
                && i.credential.identity_key.as_slice() == identity.verifying_key().as_bytes()
        };

        let mut device = match take_over {
            None => Self::create(path, key, &identity, user_id)?,
            Some(device_id) => {
                let body = items
                    .iter()
                    .filter(ours)
                    .filter(|i| i.entry_type == BoxEntryType::Device && i.credential.device_id == device_id)
                    .find_map(|i| BoxDeviceBody::tls_deserialize_exact(&i.body).ok())
                    .ok_or(Error::Refused("the box has no such device"))?;
                Self::take_over(path, key, &body)?
            }
        };
        device.join_box(connection, access, false).await?;

        let mut queues: Vec<[u8; 16]> = Vec::new();
        let mut candidates: HashMap<[u8; 16], Vec<BoxGroupBody>> = HashMap::new();
        for body in items
            .iter()
            .filter(ours)
            .filter(|i| i.entry_type == BoxEntryType::Group)
            .filter_map(|i| BoxGroupBody::tls_deserialize_exact(&i.body).ok())
        {
            if !queues.contains(&body.queue_id) {
                queues.push(body.queue_id);
            }
            candidates.entry(body.queue_id).or_default().push(body);
        }
        let (mut groups, mut skipped) = (Vec::new(), Vec::new());
        for queue_id in queues {
            // The newest secret first: the one that opens the queue is the current one (spec/09 §9.6).
            let mut bodies = candidates.remove(&queue_id).unwrap_or_default();
            let knock_key = bodies.first().map(|b| b.knock_key).unwrap_or_default();
            bodies.sort_by_key(|b| std::cmp::Reverse(b.rotation_epoch));
            let mut joined = None;
            for body in bodies {
                let row = GroupRow {
                    queue: mls::Queue { queue_id, knock_key: body.knock_key },
                    rotation_secret: body.rotation_secret.as_slice().to_vec(),
                    next_rotation_secret: None,
                    cursor: 0,
                    pending_commit: None,
                    pending_external: None,
                    group_info_stale: true,
                    active: true,
                    epoch_seq: None,
                    unconfirmed: false,
                };
                match device.external_join(connection, &row).await {
                    Ok(group) => {
                        joined = Some(group);
                        break;
                    }
                    // A GroupInfo that doesn't read is no reason to stop: any member of the group can publish one.
                    Err(
                        Error::Server(Status::BadSignature | Status::NotFound)
                        | Error::KeyOutdated
                        | Error::Refused(_)
                        | Error::Mls(_),
                    ) => {}
                    Err(e) => return Err(e),
                }
            }
            match joined {
                // The external commit goes into the queue now, and the GroupInfo slot gets its new epoch.
                Some(group) => {
                    device.sync(connection, &group).await?;
                    groups.push(group);
                }
                None => skipped.push(SkippedGroup { queue_id, knock_key }),
            }
        }
        // Kept, so that asking can wait for a mailbox and a token, and survive a restart.
        for group in &skipped {
            device.db.execute(
                "INSERT OR REPLACE INTO join_knocks (queue_id, knock_key) VALUES (?, ?)",
                params![group.queue_id, group.knock_key],
            )?;
        }
        Ok(BoxRestored { device, identity, groups, skipped })
    }

    /// A device made again from the keys its box kept.
    fn take_over(path: &Path, key: &[u8; 32], body: &BoxDeviceBody) -> Result<Self, Error> {
        let db = store::open(path, key)?;
        if db.query_row("SELECT count(*) FROM device", [], |r| r.get::<_, i64>(0))? != 0 {
            return Err(Error::Refused("this database already has a device"));
        }
        let private = SigningKey::from_bytes(&array(body.signature_private_key.as_slice().to_vec())?);
        let public = private.verifying_key().to_bytes();
        let credential =
            mls::DeviceCredential::tls_deserialize_exact(body.credential.as_slice()).map_err(Error::mls)?;
        if credential.device_id != body.device_id || !credential.verify(&public) {
            return Err(Error::Refused("the box's device entry doesn't match its credential"));
        }
        let crypto = CryptoProvider::new().map_err(Error::mls)?;
        let signer =
            SignatureKeyPair::from_raw(CIPHERSUITE.signature_algorithm(), private.to_bytes().to_vec(), public.to_vec());
        let tx = db.unchecked_transaction()?;
        signer.store(Provider::new(&crypto, &db).storage()).map_err(Error::mls)?;
        tx.execute(
            "INSERT INTO device VALUES (1, ?, ?, ?)",
            params![credential.user_id, public.as_slice(), body.credential.as_slice()],
        )?;
        tx.execute("INSERT INTO pins VALUES (?, ?)", params![credential.user_id, credential.identity_key.as_slice()])?;
        tx.commit()?;
        drop(db);
        Self::open(path, key)
    }
}

/// Seals an entry to a box and puts it there as the writer. Returns the entry's ID. An upload that fails takes the
/// entry back, so that it doesn't count.
///
/// shortcut: if the answer to `PutBoxEntry` is lost, or the connection dies before the entry is taken back, the
/// delivery service keeps an entry whose object isn't there and nobody deletes it: readers skip it ([`list_items`])
/// and it takes a little of the box's room, until the box is deleted or its key changes.
async fn put_entry(
    crypto: &CryptoProvider,
    connection: &mut Connection,
    access: &BoxWriteAccess,
    writer: &SigningKey,
    entry: &BoxEntry,
) -> Result<[u8; 16], Error> {
    let entry_id: [u8; 16] = rand::random();
    let blob = backup::seal_entry(crypto, CIPHERSUITE.hpke_config(), access, &entry_id, entry).map_err(backup_error)?;
    let put = PutBoxEntry { box_id: access.box_id, entry_id, size: blob.len() as u64 };
    let answer = connection.request(RequestType::PutBoxEntry, &put, Some(writer)).await?;
    let target = url(&answer)?;
    let uploaded = reqwest::Client::new().put(target).body(blob).send().await.and_then(|r| r.error_for_status());
    if let Err(e) = uploaded {
        // The delivery service has the entry and the storage doesn't.
        let _ = delete_entry(connection, access, writer, entry_id).await;
        return Err(http(e));
    }
    Ok(entry_id)
}

/// Deletes an entry as the writer that wrote it.
async fn delete_entry(
    connection: &mut Connection,
    access: &BoxWriteAccess,
    writer: &SigningKey,
    entry_id: [u8; 16],
) -> Result<(), Error> {
    let request = BoxEntryRef { box_id: access.box_id, entry_id };
    connection.request(RequestType::DeleteBoxEntry, &request, Some(writer)).await.map(drop)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn a_rate_limited_request_is_asked_again_and_any_other_error_is_not() {
        let mut calls = 0;
        let answer = paced(Duration::from_millis(1), async || {
            calls += 1;
            if calls < 3 {
                Err(Error::Server(Status::RateLimited))
            } else {
                Ok(calls)
            }
        })
        .await;
        assert_eq!(answer.unwrap(), 3);

        let mut calls = 0;
        let answer = paced(Duration::from_millis(1), async || {
            calls += 1;
            Err::<(), _>(Error::Server(Status::NotFound))
        })
        .await;
        assert!(matches!(answer, Err(Error::Server(Status::NotFound))));
        assert_eq!(calls, 1);

        let mut calls = 0;
        let answer = paced(Duration::from_millis(1), async || {
            calls += 1;
            Err::<(), _>(Error::Server(Status::RateLimited))
        })
        .await;
        assert!(matches!(answer, Err(Error::Server(Status::RateLimited))), "it gives up at some point");
        assert_eq!(calls, RATE_TRIES);
    }
}
