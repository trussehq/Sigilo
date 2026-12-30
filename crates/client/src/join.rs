//! Join requests (spec/04 §4.8): a device that can't get back into a group by itself knocks on the group's queue,
//! and a member whose user says so adds it.

use super::*;

/// A knock stays seven days in the group's queue (spec/05 §5.4): knocking again before it is gone leaves one there
/// for a member that comes online later, or that may add users later.
pub(crate) const KNOCK_EVERY: u64 = 5 * DAY;
/// Knocks on one group before this device gives up and the user has to be added by hand: about a month.
const KNOCK_TRIES: i64 = 6;

/// A device that asked to be added to a group, waiting for its members' user to answer. The client shows its user
/// who is asking and which devices the request replaces, and doesn't add anything until the user says so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinRequestInfo {
    pub group: GroupId,
    pub user_id: [u8; 16],
    pub device_id: [u8; 16],
    /// The devices of that user it asks to take out, each with a revocation the user signed.
    pub replaces: Vec<[u8; 16]>,
}

/// A request as the database keeps it: group, user, device and revocations.
type Row = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

/// The `JoinRequest` struct of spec/04 §4.8: a KeyPackage, and then the revocations.
fn parse(content: &[u8]) -> Option<(Vec<u8>, Vec<Revocation>)> {
    let mut rest = content;
    KeyPackageIn::tls_deserialize(&mut rest).ok()?;
    let key_package = content[..content.len() - rest.len()].to_vec();
    let revocations = Vec::<Revocation>::tls_deserialize(&mut rest).ok()?;
    rest.is_empty().then_some((key_package, revocations))
}

impl Device {
    /// Asks a group to add this device, when it can't get back by itself (spec/04 §4.8): the group's `queue_id` and
    /// `knock_key` are those of the box ([`BoxRestored::skipped`]), `mailbox` is this device's own, where the Welcome
    /// will come, and `revocations` are the user's devices it replaces, signed with the identity key
    /// ([`Revocation::sign`]). It costs a token. The answer comes through the group: [`Device::join`].
    pub async fn request_to_join(
        &mut self,
        connection: &mut Connection,
        mailbox: [u8; 16],
        queue_id: [u8; 16],
        knock_key: &[u8; 32],
        revocations: &[Revocation],
    ) -> Result<(), Error> {
        // Tokens that aren't old enough: the delivery service would refuse the knock, and the KeyPackage it carries
        // would stay in the database, one for each try. (With no tokens at all, it may be a delivery service that
        // asks for none.)
        if self.tokens()? > 0 && self.next_token()?.is_none() {
            return Err(Error::NoToken);
        }
        let content =
            [self.key_package(mailbox)?, revocations.to_vec().tls_serialize_detached().map_err(Error::mls)?].concat();
        let sealed = envelope::seal(&self.crypto, Kind::JoinRequest, knock_key, &queue_id, rand::random(), &content)
            .map_err(Error::mls)?;
        self.knock(connection, queue_id, &sealed).await?;
        // A group this device keeps no row for (an app asking by itself) has nothing to update.
        // shortcut: a clock set back delays the next knock and never adds one; fine until the plugin has its clock-skew message.
        self.db.execute(
            "UPDATE join_knocks SET sent_at = ?, attempts = attempts + 1 WHERE queue_id = ?",
            params![now() as i64, queue_id],
        )?;
        Ok(())
    }

    /// The groups a restore couldn't come back to, to knock on now: this device isn't in them, the last knock has
    /// had its time and there haven't been too many. [`Device::request_to_join`] marks each as asked.
    pub fn pending_join_requests(&self) -> Result<Vec<SkippedGroup>, Error> {
        // Joined by any path (a Welcome after the user said yes, a re-add, a member who added it by hand).
        self.db.execute("DELETE FROM join_knocks WHERE queue_id IN (SELECT queue_id FROM groups)", [])?;
        let mut statement = self.db.prepare(
            "SELECT queue_id, knock_key FROM join_knocks WHERE attempts < ?1 AND sent_at + ?2 <= ?3 ORDER BY rowid",
        )?;
        let rows: Vec<(Vec<u8>, Vec<u8>)> = statement
            .query_map(params![KNOCK_TRIES, self.knock_every as i64, now() as i64], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?;
        rows.into_iter()
            .map(|(queue_id, knock_key)| Ok(SkippedGroup { queue_id: array(queue_id)?, knock_key: array(knock_key)? }))
            .collect()
    }

    /// The groups nobody let this device into: it knocked as many times as it will and the last knock has had its
    /// time, and the user has to be added by hand. Returns their queue IDs. A group stays on the list until this
    /// device is in it, so that an application that wasn't listening the first time is told on the next one; the
    /// application tells its user once for each.
    pub fn abandoned_join_requests(&self) -> Result<Vec<[u8; 16]>, Error> {
        self.db.execute("DELETE FROM join_knocks WHERE queue_id IN (SELECT queue_id FROM groups)", [])?;
        let mut statement =
            self.db.prepare("SELECT queue_id FROM join_knocks WHERE attempts >= ?1 AND sent_at + ?2 <= ?3")?;
        let queues: Vec<Vec<u8>> = statement
            .query_map(params![KNOCK_TRIES, self.knock_every as i64, now() as i64], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        queues.into_iter().map(array).collect()
    }

    /// The requests waiting for an answer.
    pub fn join_requests(&self) -> Result<Vec<JoinRequestInfo>, Error> {
        let mut statement =
            self.db.prepare("SELECT group_id, user_id, device_id, revocations FROM join_requests ORDER BY rowid")?;
        let rows: Vec<Row> =
            statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<Result<_, _>>()?;
        rows.into_iter()
            .map(|(group, user, device, revocations)| {
                let revocations = Vec::<Revocation>::tls_deserialize_exact(revocations).map_err(Error::mls)?;
                Ok(JoinRequestInfo {
                    group,
                    user_id: array(user)?,
                    device_id: array(device)?,
                    replaces: revocations.iter().map(|r| r.device_id).collect(),
                })
            })
            .collect()
    }

    /// The user said no: the request is dropped, and so is any later one from that device (it can't tell a no from
    /// silence, so it would ask again and again).
    pub fn decline_join_request(&self, group: &[u8], device_id: [u8; 16]) -> Result<(), Error> {
        self.drop_join_request(group, device_id)?;
        self.db.execute("INSERT OR IGNORE INTO join_declined VALUES (?, ?)", params![group, device_id])?;
        Ok(())
    }

    /// Forgets a request without holding it against the device: one that failed its checks, or was answered, isn't
    /// the user's no. Anybody who holds the knock key can make a request that fails, so it can't be allowed to
    /// shut a device out for good.
    fn drop_join_request(&self, group: &[u8], device_id: [u8; 16]) -> Result<(), Error> {
        self.db.execute("DELETE FROM join_requests WHERE group_id = ? AND device_id = ?", params![group, device_id])?;
        Ok(())
    }

    /// The user said yes. It checks again, takes out the devices the request replaces in a commit of their own
    /// (spec/04 §4.5, rule 4), and adds the device in another. Nothing is added to a group without this call.
    /// If another member got there first, the device is in already and the request is dropped.
    pub async fn accept_join_request(
        &mut self,
        directory: &Directory,
        connection: &mut Connection,
        group: &[u8],
        device_id: [u8; 16],
    ) -> Result<(), Error> {
        let pending: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = self
            .db
            .query_row(
                "SELECT user_id, key_package, revocations FROM join_requests WHERE group_id = ? AND device_id = ?",
                params![group, device_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let (user_id, key_package, revocations) = pending.ok_or(Error::Refused("no such join request"))?;
        let user_id: [u8; 16] = array(user_id)?;
        let revocations = Vec::<Revocation>::tls_deserialize_exact(revocations).map_err(Error::mls)?;
        self.sync(connection, group).await?;
        let (_, known) = self.verified_contact(directory, user_id).await?;
        let view = self.view(group)?;
        if view.members.iter().any(|(_, c)| c.device_id == device_id) {
            return self.drop_join_request(group, device_id);
        }
        if known.iter().any(|r| r.device_id == device_id)
            || !self.vet_join(group, &view.members, &key_package).is_some_and(|c| c.user_id == user_id)
        {
            self.drop_join_request(group, device_id)?;
            return Err(Error::Refused("that request doesn't hold any more"));
        }
        let mut proofs = Vec::new();
        for revocation in revocations.iter().filter(|r| r.user_id == user_id) {
            let Some((leaf, credential)) = view.members.iter().find(|(_, c)| c.device_id == revocation.device_id)
            else {
                continue;
            };
            let proof = RemovalProof::revocation(leaf.u32(), revocation);
            if !proof.verify(credential, &[]) {
                self.drop_join_request(group, device_id)?;
                return Err(Error::Refused("a revocation in the request doesn't verify"));
            }
            proofs.push((*leaf, proof));
        }
        self.remove_with_proofs(connection, group, proofs).await?;
        self.add_many(connection, group, &[key_package]).await?;
        self.db
            .execute("DELETE FROM emptied_by_revocation WHERE group_id = ? AND user_id = ?", params![group, user_id])?;
        self.drop_join_request(group, device_id)
    }

    /// The three checks of spec/04 §4.8 on the KeyPackage of a request, with what this device knows. Returns the
    /// credential it carries if they hold.
    fn vet_join(
        &self,
        group: &[u8],
        members: &[(LeafNodeIndex, mls::DeviceCredential)],
        key_package: &[u8],
    ) -> Option<mls::DeviceCredential> {
        let key_package = KeyPackageIn::tls_deserialize_exact(key_package)
            .ok()?
            .validate(&self.crypto, ProtocolVersion::Mls10)
            .ok()?;
        let leaf = key_package.leaf_node();
        if !mls::xwing_keys_ok(key_package.hpke_init_key(), leaf.encryption_key()) {
            return None;
        }
        // 1. The identity key this device already pinned for that user, never one it sees for the first time.
        let credential = valid_leaf(leaf.credential(), leaf.signature_key().as_slice())?;
        let pinned: Option<Vec<u8>> = self
            .db
            .query_row("SELECT identity_key FROM pins WHERE user_id = ?", [credential.user_id], |r| r.get(0))
            .optional()
            .ok()?;
        if pinned?.as_slice() != credential.identity_key.as_slice() {
            return None;
        }
        // 2. The user has a leaf in the group, or this device took the last one out only for a revoked device.
        let emptied: i64 = self
            .db
            .query_row(
                "SELECT count(*) FROM emptied_by_revocation WHERE group_id = ? AND user_id = ?",
                params![group, credential.user_id],
                |r| r.get(0),
            )
            .ok()?;
        if members.iter().all(|(_, c)| c.user_id != credential.user_id) && emptied == 0 {
            return None;
        }
        // 3. The device isn't revoked and, as far as this device knows, was never in the group.
        let known = |sql: &str, key: &[u8]| -> Option<bool> {
            let count: i64 = self.db.query_row(sql, params![key, credential.device_id], |r| r.get(0)).ok()?;
            Some(count != 0)
        };
        let gone = known("SELECT count(*) FROM group_devices WHERE group_id = ? AND device_id = ?", group)?
            || known("SELECT count(*) FROM join_declined WHERE group_id = ? AND device_id = ?", group)?
            || known("SELECT count(*) FROM revoked_devices WHERE user_id = ? AND device_id = ?", &credential.user_id)?
            || members.iter().any(|(_, c)| c.device_id == credential.device_id);
        (!gone).then_some(credential)
    }

    /// Keeps a join request that passes the checks and that this device's user may answer under the group's policy:
    /// everybody else's is ignored (spec/04 §4.8). Returns the device that asks, if the request was kept.
    pub(crate) fn stash_join_request(
        &self,
        group: &[u8],
        mls: &MlsGroup,
        content: &[u8],
    ) -> Result<Option<mls::DeviceCredential>, Error> {
        let Some((key_package, revocations)) = parse(content) else { return Ok(None) };
        let members = devices(mls);
        let may_add = mls
            .extensions()
            .unknown(mls::EXT_POLICY)
            .and_then(|e| mls::Policy::tls_deserialize_exact(&e.0).ok())
            .is_some_and(|p| {
                p.add_members == mls::PolicyActor::Everyone
                    || p.admins.as_slice().as_chunks::<16>().0.contains(&self.user_id)
            });
        let Some(credential) = self.vet_join(group, &members, &key_package).filter(|_| may_add) else {
            return Ok(None);
        };
        if revocations.iter().any(|r| r.user_id != credential.user_id) {
            return Ok(None);
        }
        self.db.execute(
            "INSERT OR REPLACE INTO join_requests (group_id, user_id, device_id, key_package, revocations) \
             VALUES (?, ?, ?, ?, ?)",
            params![
                group,
                credential.user_id,
                credential.device_id,
                key_package,
                revocations.tls_serialize_detached().map_err(Error::mls)?
            ],
        )?;
        Ok(Some(credential))
    }
}
