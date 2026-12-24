//! End-to-end-encrypted receive path.
//!
//! Mirrors Python `DMPClient.receive_messages` (lines 879-1023 of
//! `dmp/client/client.py`) plus `_fetch_and_decrypt` (lines 1503-1628),
//! trimmed to the M3 phase-2B surface: walk the union of our own zone and
//! the zones of every pinned contact and group member, poll the 10 mailbox
//! slots under each one, verify each manifest, fetch + reassemble + decrypt under the
//! SAME zone the manifest came from, and dedupe via the replay cache.
//! Claim routing is in `claim.rs`.
//!
//! Deviations vs. Python:
//!
//! - **TOFU fallback**: when the local contact store has zero pinned
//!   contacts we accept any signature-valid manifest. This matches
//!   Python's "no pinned signing keys" branch and keeps fresh-onboarding
//!   usable. Once the user pins a contact or joins a group, private
//!   messages from anybody else wait in the intro queue.
//! - **Chunk-zone integrity**: chunk RRsets for an accepted manifest
//!   are looked up under the SAME zone the manifest came from
//!   (`fetch_and_decrypt(zone)` takes the source zone verbatim). A
//!   manifest signed by Alice but published under a zone Alice doesn't
//!   control would otherwise be allowed to redirect chunk fetches
//!   anywhere — manifest-zone integrity is the load-bearing security
//!   property.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use dnsmesh_core::chunking::MessageChunker;
use dnsmesh_core::crypto::{DmpCrypto, EncryptedMessage};
use dnsmesh_core::envelope::{self, GroupField};
use dnsmesh_core::erasure;
use dnsmesh_core::manifest::{SlotManifest, NO_PREKEY};
use dnsmesh_core::message::DMPMessage;
use dnsmesh_core::prekeys::prekey_rrset_name;
use dnsmesh_net::{DnsRecordReader, NetError};
use dnsmesh_storage::{NewIntro, StoredGroup};
use futures_util::stream::{self, StreamExt};

use crate::addressing::{chunk_domain, msg_key, slot_domain, SLOT_COUNT};
use crate::claim::{keep_opened, Failures};
use crate::client::DmpClient;
use crate::contacts::Contact;
use crate::error::ClientError;
use crate::groups::{Arrived, GroupMessage, Outcome};

/// Wire prefix for a chunk TXT record. Matches `send::chunk_txt_record`
/// (and Python `DMPDNSRecord(record_type="chunk").to_txt_record()` minus
/// the metadata dict) byte-for-byte.
const CHUNK_TXT_PREFIX: &str = "v=dmp1;t=chunk;d=";

/// A delivered, decrypted inbox entry returned by [`DmpClient::receive_messages`].
///
/// Mirrors Python's `InboxMessage` dataclass (lines 188-196 of
/// `dmp/client/client.py`). The `sender_signing_pk` is the verified
/// Ed25519 public key from the slot manifest — callers can match it
/// against their pinned contact list to attribute the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxMessage {
    /// 32-byte Ed25519 verifying key of the sender, lifted verbatim
    /// from the verified [`SlotManifest`].
    pub sender_signing_pk: [u8; 32],
    /// Decrypted plaintext (after stripping any DMPv2 envelope).
    pub plaintext: Vec<u8>,
    /// Sender-supplied `ts` from the inner `DMPHeader` (Unix seconds).
    pub timestamp: u64,
    /// 16-byte message ID.
    pub msg_id: [u8; 16],
    /// Trusted sender label in canonical `user@host` form, populated
    /// only when the inbound DMPv2 envelope carried a `from` claim AND
    /// that claim's resolved [`dnsmesh_core::identity::IdentityRecord`]
    /// pinned the same `ed25519_spk` as the verified manifest. `None`
    /// when no envelope was present, the claim failed canonicalization,
    /// DNS lookup failed, or the resolved record's SPK did not match.
    pub sender_label: Option<String>,
    /// Set if this was written to a group. It is then not a private message,
    /// and the sender's address is in here.
    pub group: Option<GroupMessage>,
}

/// A message [`DmpClient::fetch_and_decrypt`] opened.
pub(crate) struct Decoded {
    pub(crate) message: InboxMessage,
    pub(crate) group: GroupField,
}

/// How far we trust whoever sent a message.
#[derive(Clone, Copy)]
pub(crate) struct Standing {
    /// Their private messages wait for the user's decision.
    pub(crate) quarantine: bool,
    /// The user blocked them.
    pub(crate) blocked: bool,
}

/// Strip the `v=dmp1;t=chunk;d=<b64>` envelope and decode the wrapped
/// chunk bytes. Returns `None` if the prefix is missing or the trailing
/// payload is not valid base64.
fn parse_chunk_txt(record: &str) -> Option<Vec<u8>> {
    let payload = record.strip_prefix(CHUNK_TXT_PREFIX)?;
    B64.decode(payload).ok()
}

/// How many slot names to look up at once. One zone's mailbox: enough to make
/// a walk take about as long as its slowest lookup, without bursting every
/// pinned contact's zone at the resolvers together.
const SLOT_QUERY_CONCURRENCY: usize = 10;

/// TXT answer for one slot name, `None` when the slot is empty.
pub(crate) type SlotAnswer = Option<Vec<String>>;

/// Look up every name concurrently and return the answers in the order the
/// names were given, so callers process records exactly as a one-at-a-time
/// walk would. Whether a failed lookup matters is up to the caller.
pub(crate) async fn query_slots(
    reader: &Arc<dyn DnsRecordReader>,
    names: Vec<String>,
) -> Vec<Result<SlotAnswer, NetError>> {
    stream::iter(names)
        .map(|name| {
            let reader = Arc::clone(reader);
            async move { reader.query_txt_record(&name).await }
        })
        .buffered(SLOT_QUERY_CONCURRENCY)
        .collect()
        .await
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Private messages opened in one check and not handed to the caller yet.
///
/// They are not marked as seen until [`DmpClient::hand_over`], which does
/// not wait on anything. A check that is stopped before then, because the
/// app closed or the task was dropped, leaves them unseen and the next check
/// opens them again.
#[derive(Default)]
pub(crate) struct Handoff {
    opened: Vec<(InboxMessage, SlotManifest)>,
}

impl Handoff {
    /// True if this check already opened the message, so it is not opened
    /// twice before it is marked as seen.
    pub(crate) fn holds(&self, sender_spk: &[u8; 32], msg_id: &[u8; 16]) -> bool {
        self.opened
            .iter()
            .any(|(_, m)| m.sender_spk == *sender_spk && m.msg_id == *msg_id)
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.opened.is_empty()
    }
}

/// What a check found, with any message it could not check.
///
/// A message that could not be checked (a store error, a lookup that
/// failed) is left unseen and comes again on the next check. `error` is the
/// first such failure, for the caller to show, e.g.
/// `some messages could not be checked: <error>`.
#[derive(Debug, Default)]
pub struct Received {
    /// The messages opened, marked as seen just before they were returned:
    /// the caller must keep them.
    pub messages: Vec<InboxMessage>,
    /// How many messages could not be checked.
    pub unchecked: usize,
    /// The first reason a message could not be checked.
    pub error: Option<ClientError>,
    /// Why manifests that were found were not delivered.
    pub dropped: Dropped,
}

/// Why manifests found in the mailbox did not become messages.
///
/// Most of these are ordinary and constant: a replay-cache hit on every
/// poll is the normal state of a mailbox whose mail has been read. They
/// are counted because the failure they hide is indistinguishable from an
/// empty mailbox without them.
///
/// Measured 2026-12-21: nine messages sat in a mailbox, every one with
/// its chunks present, its manifest verifying and its recipient matching,
/// and the client reported "no new messages". Each was dropped at
/// [`Self::unopenable`], and finding that took a packet capture and a
/// patched build, because not one of these paths said anything at all.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Dropped {
    /// Did not parse, or its signature did not verify.
    pub unverified: usize,
    /// Signed and well-formed, but addressed to somebody else.
    pub not_for_us: usize,
    /// Past the expiry its sender set.
    pub expired: usize,
    /// From a sender on the denylist, and not reachable through a group.
    pub blocked: usize,
    /// Signed by a key its own subject has since revoked.
    pub revoked: usize,
    /// Already delivered: the replay cache or this same sweep has it.
    pub already_seen: usize,
    /// Chunks could not be fetched, or the message could not be decrypted.
    /// The usual cause is a prekey whose private half is no longer held,
    /// which no retry will ever fix.
    pub unopenable: usize,
    /// Opened, but not filed: it is to be looked at again next time.
    pub unsettled: usize,
}

impl Dropped {
    /// Every manifest passed over on this check.
    pub fn total(&self) -> usize {
        self.unverified
            + self.not_for_us
            + self.expired
            + self.blocked
            + self.revoked
            + self.already_seen
            + self.unopenable
            + self.unsettled
    }

    /// Whether anything was passed over at all.
    pub fn any(&self) -> bool {
        self.total() > 0
    }

    // Each reason counts itself, says so, and returns the caller's `Ok(())`,
    // so a drop site in the receive loop stays one line. Keeping the count
    // and the log line in the same place is the point: they were added
    // together because a count nobody can read is the silence this type
    // exists to end.

    fn note_unverified(&mut self, zone: &str) {
        self.unverified += 1;
        tracing::debug!(zone, "dropped: manifest did not verify");
    }

    fn note_not_for_us(&mut self, zone: &str, recipient: &[u8; 32]) {
        self.not_for_us += 1;
        let recipient = hex::encode(recipient);
        tracing::debug!(
            zone,
            recipient,
            "dropped: manifest names a different recipient"
        );
    }

    fn note_expired(&mut self, zone: &str) {
        self.expired += 1;
        tracing::debug!(zone, "dropped: past its expiry");
    }

    fn note_blocked(&mut self, zone: &str, sender: &[u8; 32]) {
        self.blocked += 1;
        let sender = hex::encode(sender);
        tracing::debug!(zone, sender, "dropped: sender is on the denylist");
    }

    fn note_revoked(&mut self, zone: &str, sender: &[u8; 32]) {
        self.revoked += 1;
        let sender = hex::encode(sender);
        tracing::debug!(
            zone,
            sender,
            "dropped: signing key was revoked by its own subject"
        );
    }

    fn note_already_seen(&mut self, zone: &str, msg: &[u8; 16]) {
        self.already_seen += 1;
        // trace, not debug: on a mailbox whose mail has been read this
        // fires for every message on every poll.
        let msg = hex::encode(msg);
        tracing::trace!(zone, msg, "dropped: already delivered");
    }

    fn note_unopenable(&mut self, zone: &str, m: &SlotManifest) {
        self.unopenable += 1;
        // info, and with the prekey id, because this is the only reason
        // here that no retry will ever clear: a prekey advertised after
        // its private half was dropped can never be opened.
        tracing::info!(
            zone,
            msg = %hex::encode(m.msg_id),
            sender = %hex::encode(m.sender_spk),
            prekey = m.prekey_id,
            "dropped: chunks could not be fetched, or the message could not be decrypted",
        );
    }

    fn note_unsettled(&mut self, zone: &str, quarantine: bool) {
        self.unsettled += 1;
        tracing::debug!(
            zone,
            quarantine,
            "dropped: not filed, will be looked at again"
        );
    }
}

/// What every record in one sweep is judged against.
///
/// Built once per [`DmpClient::receive_messages_reporting`] call: the
/// pinned set, the groups and the clock must not move between two
/// records of the same sweep.
struct Sweep<'a> {
    listed: &'a [Contact],
    pinned: &'a HashSet<[u8; 32]>,
    groups: &'a [StoredGroup],
    group_peers: &'a HashSet<[u8; 32]>,
    tofu_mode: bool,
    now: u64,
}

impl DmpClient {
    /// Pull every reassembled, signature-verified message addressed to
    /// this client out of its 10 mailbox slots.
    ///
    /// Returns the list of newly-delivered messages. Replay-cache hits,
    /// signature failures and expired manifests are skipped, and counted
    /// in [`Received::dropped`] rather than silently: an empty inbox and
    /// a mailbox full of messages nobody can open are otherwise the same
    /// answer. If
    /// no contacts are pinned and we are in no group, every signature-valid
    /// manifest is accepted (TOFU mode). Otherwise private messages from
    /// un-pinned senders go to the intro queue.
    ///
    /// Group messages have [`InboxMessage::group`] set. Those that cannot be
    /// shown yet are stored and returned by a later call.
    ///
    /// A message is not returned again. Whoever calls this has to save it.
    /// It is marked as seen only when the check ends, so a check that is
    /// stopped part way (the future dropped) loses nothing: the next one
    /// returns what it had opened.
    ///
    /// On a successful decrypt the replay cache learns the
    /// `(sender_spk, msg_id)` pair and the prekey it used (if any) is
    /// retired: unpublished now (skipped on a computer that is not the one in
    /// use, which writes nothing), refused after ten minutes, and deleted from
    /// the local store by the next receive after that. That is the
    /// forward-secrecy property: once it is deleted, a compromise of the
    /// long-term key cannot recover this message.
    pub async fn receive_messages(&self) -> Result<Vec<InboxMessage>, ClientError> {
        keep_opened(self.receive_messages_reporting().await?)
    }

    /// [`Self::receive_messages`], also saying which messages could not be
    /// checked, so the caller can show it. The messages returned are marked
    /// as seen whether or not there is an error.
    /// Everything one manifest has to pass to become a message.
    ///
    /// Lifted out of the sweep so each is readable on its own: the sweep
    /// walks mailboxes, this decides about a record. Returns the prekey
    /// id to stop advertising when the record became a message, and
    /// `None` when it was passed over for one of [`Dropped`]'s reasons.
    async fn check_one_manifest(
        &self,
        record: &str,
        zone: &str,
        sweep: &Sweep<'_>,
        opened: &mut Handoff,
        dropped: &mut Dropped,
    ) -> Result<Option<u32>, ClientError> {
        let (listed, pinned, groups, group_peers, tofu_mode, now) = (
            sweep.listed,
            sweep.pinned,
            sweep.groups,
            sweep.group_peers,
            sweep.tofu_mode,
            sweep.now,
        );
        let Some((manifest, _sig)) = SlotManifest::parse_and_verify(record) else {
            return Ok({
                dropped.note_unverified(zone);
                None
            });
        };
        // Cross-check the manifest is actually for us. A signed
        // manifest under our slot label that names a different
        // recipient is malformed (or hostile); drop it.
        if manifest.recipient_id != self.user_id {
            return Ok({
                dropped.note_not_for_us(zone, &manifest.recipient_id);
                None
            });
        }
        if manifest.is_expired(Some(now)) {
            return Ok({
                dropped.note_expired(zone);
                None
            });
        }
        let in_pinned_set = pinned.contains(&manifest.sender_spk);
        // Rotation-chain check: when a manifest is signed
        // by a key not directly pinned, ask the published
        // rotation chain whether some pinned contact has
        // rotated TO this key. If so, treat the manifest
        // as if it were pinned (deliver to inbox, not
        // quarantine). Off by default; opt-in via
        // DmpClientConfig::rotation_chain_enabled.
        let rotation_accepted = if !in_pinned_set && !tofu_mode && self.rotation_chain_enabled {
            crate::rotation_chain::rotation_manifest_accepted(
                &self.reader,
                listed,
                &manifest.sender_spk,
            )
            .await?
        } else {
            false
        };
        let quarantine = !tofu_mode && !in_pinned_set && !rotation_accepted;
        // Drop hard if the sender is on the denylist. Skip
        // the decrypt entirely so we don't burn the prekey
        // for a sender we've already chosen to ignore.
        // Group mail is the exception: see `group_peers`.
        let blocked = !in_pinned_set
            && !rotation_accepted
            && self.intro_queue.is_blocked(&manifest.sender_spk)?;
        if quarantine && blocked && !group_peers.contains(&manifest.sender_spk) {
            return Ok({
                dropped.note_blocked(zone, &manifest.sender_spk);
                None
            });
        }
        // Rotation-revocation cross-check: a manifest
        // signed by a pinned key that the same subject has
        // since revoked must drop. Without this a
        // compromised-key holder keeps delivering to every
        // pinned recipient until they re-pin out of band.
        if in_pinned_set
            && self.rotation_chain_enabled
            && crate::rotation_chain::rotation_manifest_revoked(
                &self.reader,
                listed,
                &manifest.sender_spk,
            )
            .await?
        {
            return Ok({
                dropped.note_revoked(zone, &manifest.sender_spk);
                None
            });
        }
        // has_seen + record around the decrypt work means a
        // transient DNS miss during chunk fetch doesn't
        // permanently blacklist a valid manifest — the next
        // receive_messages() retries it. (Python's M10 path uses
        // a richer claim_for_decode/release/finalize sweep to
        // dedupe across concurrent workers; M3 single-process
        // semantics don't need that.) Replay-cache key is
        // (sender_spk, msg_id) — independent of source zone,
        // so a manifest seen via the own-zone walk is still
        // dedup'd if a pinned-contact walk re-finds it. We
        // dedup intro-queue traffic too: a quarantined
        // message that the user later accepts shouldn't
        // re-quarantine on the next poll.
        if opened.holds(&manifest.sender_spk, &manifest.msg_id)
            || self
                .replay_cache
                .has_seen(&manifest.sender_spk, &manifest.msg_id)?
        {
            return Ok({
                dropped.note_already_seen(zone, &manifest.msg_id);
                None
            });
        }
        let Some(decoded) = self.fetch_and_decrypt(&manifest, zone).await else {
            return Ok({
                dropped.note_unopenable(zone, &manifest);
                None
            });
        };
        let standing = Standing {
            quarantine,
            blocked,
        };
        if !self.settle(&manifest, decoded, standing, groups, opened)? {
            return Ok({
                dropped.note_unsettled(zone, quarantine);
                None
            });
        }
        Ok(Some(manifest.prekey_id))
    }

    pub async fn receive_messages_reporting(&self) -> Result<Received, ClientError> {
        self.prekeys.cleanup_expired()?;
        // Pinned-contact set drives the TOFU vs. strict-pin decision.
        // Re-built every call so a contact pinned between two
        // receive_messages() invocations takes effect immediately.
        let listed = self.list_contacts().await?;
        let pinned: HashSet<[u8; 32]> = listed.iter().map(|c| c.ed25519_spk).collect();
        let groups = self.group_store.list()?;
        let group_peers = self.group_peers(&groups);
        // Once in a group, people we do not know can reach us, so their
        // private messages go to the queue even without any contact.
        let tofu_mode = pinned.is_empty() && !Self::in_a_group(&groups);

        let (zones, answers) = self.read_mailboxes(&listed, &groups).await?;

        let mut opened = Handoff::default();
        let mut unpublished: HashSet<u32> = HashSet::new();
        let mut failures = Failures::default();
        let mut dropped = Dropped::default();
        let now = unix_now();

        let sweep = Sweep {
            listed: &listed,
            pinned: &pinned,
            groups: &groups,
            group_peers: &group_peers,
            tofu_mode,
            now,
        };

        for (zone, slots) in zones.iter().zip(answers.chunks(SLOT_COUNT as usize)) {
            for records in slots.iter().flatten() {
                for record in records {
                    // One message failing leaves it unseen and does not stop the rest.
                    let checked = self
                        .check_one_manifest(record, zone, &sweep, &mut opened, &mut dropped)
                        .await;
                    match checked {
                        // Last, because it waits on the network, and an
                        // introduction is already queued and marked seen.
                        Ok(Some(prekey_id)) => {
                            if unpublished.insert(prekey_id) {
                                self.unpublish_prekey(prekey_id).await;
                            }
                            failures.note(Ok(()));
                        }
                        Ok(None) => failures.note(Ok(())),
                        Err(e) => failures.note(Err(e)),
                    }
                }
            }
        }

        // Nothing below may wait on the network: what is marked or taken is
        // gone unless it reaches the caller.
        let mut results = self.hand_over(opened, &mut failures);
        match self.take_group_messages() {
            Ok(messages) => results.extend(messages),
            // They stay stored. What is in `results` does not.
            Err(e) => tracing::warn!(error = %e, "group messages could not be read"),
        }

        // One line per check when anything was passed over, so the
        // ordinary case (a mailbox whose mail has been read) stays one
        // line and the pathological one is visible without a rebuild.
        // `unopenable` is the number that matters: it is the only reason
        // here that no retry will ever clear.
        if dropped.any() {
            tracing::info!(
                unverified = dropped.unverified,
                not_for_us = dropped.not_for_us,
                expired = dropped.expired,
                blocked = dropped.blocked,
                revoked = dropped.revoked,
                already_seen = dropped.already_seen,
                unopenable = dropped.unopenable,
                unsettled = dropped.unsettled,
                "{} manifest(s) found and not delivered",
                dropped.total(),
            );
        }
        let mut received = failures.with(results);
        received.dropped = dropped;
        Ok(received)
    }

    /// Look at our mailbox on every server that may hold mail for us. The
    /// answers come `SLOT_COUNT` per zone, in the order of the zones.
    async fn read_mailboxes(
        &self,
        listed: &[Contact],
        groups: &[StoredGroup],
    ) -> Result<(Vec<String>, Vec<SlotAnswer>), ClientError> {
        // Build the zone walk: own zone first (preserves the legacy
        // behavior for same-mesh deployments) then each pinned
        // contact's and group member's zone, deduped, so the common case
        // stays a single walk.
        //
        // Mirrors Python `_zones_to_poll`. The SENDER publishes
        // manifests under the SENDER's zone (Python `_slot_domain`
        // defaults `zone=` to `self.domain`), so a recipient walking
        // only their own zone would never see traffic from foreign-
        // zone senders.
        let mut zones: Vec<String> = Vec::new();
        let mut seen_zone: HashSet<String> = HashSet::new();
        zones.push(self.domain.clone());
        seen_zone.insert(self.domain.clone());
        for contact in listed {
            if seen_zone.insert(contact.domain.clone()) {
                zones.push(contact.domain.clone());
            }
        }
        let chosen_by_us = zones.len() * SLOT_COUNT as usize;
        for zone in self.group_zones(groups, unix_now()) {
            if seen_zone.insert(zone.clone()) {
                zones.push(zone);
            }
        }

        // Only the lookups run concurrently. Records are still handled one by
        // one below, because delivery writes the replay cache and consumes
        // prekeys.
        let names = zones
            .iter()
            .flat_map(|zone| (0..SLOT_COUNT).map(|slot| slot_domain(&self.user_id, slot, zone)))
            .collect();
        let mut answers: Vec<SlotAnswer> = Vec::new();
        for answer in query_slots(&self.reader, names).await {
            answers.push(match answer {
                // Whoever runs a group picks these zones. A name that cannot
                // even be looked up must not stop everybody else's mail.
                Err(e) if answers.len() >= chosen_by_us => {
                    tracing::debug!(error = %e, "could not check a group member's server");
                    None
                }
                answer => answer?,
            });
        }
        Ok((zones, answers))
    }

    /// Give an opened message its place, and mark it as seen. A private
    /// message for the inbox goes into `inbox` and is marked as seen later,
    /// by [`Self::hand_over`].
    ///
    /// `false` if it has to be looked at again on the next check. It then
    /// stays unseen and its prekey stays in use. `groups` is how they were
    /// when the check began. Texts for a group are stored, and come out of
    /// the next [`Self::receive_messages`] that ends.
    pub(crate) fn settle(
        &self,
        manifest: &SlotManifest,
        decoded: Decoded,
        standing: Standing,
        groups: &[StoredGroup],
        inbox: &mut Handoff,
    ) -> Result<bool, ClientError> {
        let Decoded { message, group } = decoded;
        // Before the message is marked as seen, so that being cut off in
        // between means doing this again and not losing it.
        if let GroupField::Tag(tag) = &group {
            let opened = self.open_group_message(&Arrived {
                sender_spk: manifest.sender_spk,
                sender_label: message.sender_label.as_deref(),
                blocked: standing.blocked,
                tag,
                before: groups.iter().find(|g| g.group_id == tag.group_id),
                copy_id: message.msg_id,
                sent_at: message.timestamp,
                body: &message.plaintext,
            });
            let done = opened.and_then(|outcome| {
                if outcome == Outcome::Done {
                    self.mark_seen(manifest)?;
                }
                Ok(outcome == Outcome::Done)
            });
            // The other messages of this check are already marked as seen, so
            // they must reach the caller. This one is looked at again.
            return Ok(done.unwrap_or_else(|e| {
                tracing::warn!(error = %e, "a group message could not be handled");
                false
            }));
        }
        if group != GroupField::None || standing.blocked {
            self.mark_seen(manifest)?;
            return Ok(true);
        }
        if standing.quarantine {
            // Pinned-contacts mode + un-pinned sender: the message
            // decrypted fine (which means the manifest signature verified
            // and the AEAD authenticated), but the user hasn't told us
            // they want to talk to this sender yet. Persist the plaintext
            // so they can review with `dnsmesh intro list/accept/trust/
            // block` without us needing the original manifest still to be
            // in DNS — chunks expire. The queue refuses blocked senders.
            //
            // `sender_label` comes from the verified DMPv2 envelope (or
            // `None` if absent/untrusted) — intro UI can render the
            // canonical address instead of forcing the user to recognize
            // a raw 32-byte SPK.
            //
            // Queued before it is marked as seen: if queueing fails it is
            // opened again next time. Queueing it twice is a no-op.
            let _ = self.intro_queue.enqueue(NewIntro {
                sender_spk: &manifest.sender_spk,
                sender_username: message.sender_label.as_deref(),
                msg_id: &manifest.msg_id,
                payload: &message.plaintext,
                expires_at: manifest.exp,
            })?;
            self.mark_seen(manifest)?;
        } else {
            inbox.opened.push((message, manifest.clone()));
        }
        Ok(true)
    }

    /// Mark the messages of a check as seen and return them. This does not
    /// wait on anything, so once it starts the caller gets the messages. One
    /// that cannot be marked is left out and noted in `failures`: it stays
    /// unseen and comes again on the next check.
    pub(crate) fn hand_over(&self, handoff: Handoff, failures: &mut Failures) -> Vec<InboxMessage> {
        let mut messages = Vec::with_capacity(handoff.opened.len());
        for (message, manifest) in handoff.opened {
            match self.mark_seen(&manifest) {
                Ok(()) => messages.push(message),
                Err(e) => failures.note(Err(e)),
            }
        }
        messages
    }

    fn mark_seen(&self, manifest: &SlotManifest) -> Result<(), ClientError> {
        self.replay_cache
            .record(&manifest.sender_spk, &manifest.msg_id, Some(manifest.exp))?;
        self.retire_prekey(manifest.prekey_id);
        Ok(())
    }

    /// Start the short grace period of a prekey that opened a message.
    /// A failure is logged and does not block delivery.
    pub(crate) fn retire_prekey(&self, prekey_id: u32) {
        if prekey_id == NO_PREKEY {
            return;
        }
        if let Err(e) = self.prekeys.retire(prekey_id) {
            tracing::warn!(prekey_id, error = %e, "used prekey could not be retired");
        }
    }

    /// Delete the published record of a used prekey so senders stop picking
    /// it. Failures are logged and do not block delivery. A record that
    /// could not be deleted stays published until its server drops it.
    pub(crate) async fn unpublish_prekey(&self, prekey_id: u32) {
        if prekey_id == NO_PREKEY {
            return;
        }
        // `refresh_prekeys` stores the published bytes. Nodes delete by
        // value, so this leaves the rest of the pool alone.
        let wire = match self.prekeys.get_wire(prekey_id) {
            Ok(Some(wire)) => wire,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(prekey_id, error = %e, "published prekey lookup failed");
                return;
            }
        };
        let name = prekey_rrset_name(&self.username, &self.domain);
        match self.writer.delete_txt_record(&name, Some(&wire)).await {
            Ok(true) => {}
            Ok(false) => tracing::warn!(prekey_id, name, "used prekey was not unpublished"),
            // Expected on a computer that is not the one in use: the
            // computer in use manages the published pool.
            Err(dnsmesh_net::NetError::NotInUseHere { .. }) => {
                tracing::debug!(prekey_id, name, "not in use here; prekey left published");
            }
            Err(e) => {
                tracing::warn!(prekey_id, name, error = %e, "used prekey was not unpublished");
            }
        }
    }

    /// Fetch every chunk RRset for `manifest`, reassemble via erasure
    /// decode, parse the outer [`DMPMessage`], cross-check the inner
    /// header against the manifest, rebuild the AAD, and decrypt.
    ///
    /// `zone` is the zone the manifest was fetched from — chunk RRsets
    /// MUST be looked up under the same zone (`source_zone` in
    /// Python's `_fetch_and_decrypt`). Re-deriving it from
    /// `self.domain` would let a manifest signed for our user but
    /// published in a foreign zone redirect chunk fetches back into
    /// our own zone, which the sender doesn't control.
    ///
    /// Returns `None` on any failure: missing chunks, decode failure,
    /// header mismatch, expired inner header, prekey lookup miss, or
    /// AEAD authentication failure. Mirrors Python `_fetch_and_decrypt`.
    pub(crate) async fn fetch_and_decrypt(
        &self,
        manifest: &SlotManifest,
        zone: &str,
    ) -> Option<Decoded> {
        let key = msg_key(
            &manifest.msg_id,
            &manifest.recipient_id,
            &manifest.sender_spk,
        );
        // A message whose prekey is gone can never be opened, and it stays
        // listed until it expires. Stop here, or every poll would download
        // its chunks again.
        if manifest.prekey_id != NO_PREKEY {
            self.prekeys.get_private_key(manifest.prekey_id).ok()??;
        }
        let chunker = MessageChunker::new(true);

        // Walk every chunk position up to total_chunks, collecting
        // valid shares keyed by share_id. Stop early once we have k
        // shares — erasure::decode only needs k of n.
        let data_chunks = manifest.data_chunks as usize;
        let mut shares: HashMap<usize, Vec<u8>> = HashMap::with_capacity(data_chunks);
        for chunk_num in 0..manifest.total_chunks {
            if shares.len() >= data_chunks {
                break;
            }
            let name = chunk_domain(&key, chunk_num, zone);
            let Ok(Some(records)) = self.reader.query_txt_record(&name).await else {
                continue;
            };
            for txt in &records {
                let Some(wire_chunk) = parse_chunk_txt(txt) else {
                    continue;
                };
                let Some(block) = chunker.unwrap_block(&wire_chunk) else {
                    continue;
                };
                shares.insert(chunk_num as usize, block);
                break;
            }
        }
        if shares.len() < data_chunks {
            return None;
        }

        let share_refs: Vec<(usize, &[u8])> =
            shares.iter().map(|(k, v)| (*k, v.as_slice())).collect();
        let assembled = erasure::decode(&share_refs, data_chunks, manifest.total_chunks as usize)?;
        let outer = DMPMessage::from_bytes(&assembled).ok()?;
        let encrypted = EncryptedMessage::from_bytes(&outer.payload).ok()?;

        // Inner-header cross-checks against the signed manifest. The
        // AEAD proves the ciphertext and AAD are bound to a sender who
        // had ECDH access to the recipient key, and the manifest
        // signature proves a specific sender published the slot — but
        // without these checks a legitimate sender could put a
        // different msg_id / recipient_id inside the ciphertext than in
        // the manifest and we'd surface the lie.
        if outer.header.message_id != manifest.msg_id {
            return None;
        }
        if outer.header.recipient_id != manifest.recipient_id {
            return None;
        }
        if outer.header.is_expired(unix_now()) {
            return None;
        }

        // Rebuild the same AAD the sender bound at encrypt time. Must
        // mirror `send::build_aad` byte-for-byte: the outer header with
        // total_chunks AND chunk_number both forced to 0, then
        // prekey_id as 4 big-endian bytes. Forcing both to 0 keeps the
        // AAD stable across the post-encryption erasure step (which
        // overwrites total_chunks on the wire) without coupling the
        // crypto to the chunking decision.
        let mut aad_header = outer.header.clone();
        aad_header.total_chunks = 0;
        aad_header.chunk_number = 0;
        let mut aad = aad_header.to_bytes();
        aad.extend_from_slice(&manifest.prekey_id.to_be_bytes());

        // Prekey-based ECDH path for forward secrecy. When prekey_id
        // is NO_PREKEY (0) we fall back to the long-term identity
        // secret; otherwise we look up the matching one-time X25519
        // private key and decrypt with it.
        let raw_plaintext = if manifest.prekey_id == NO_PREKEY {
            self.crypto.decrypt_message(&encrypted, Some(&aad)).ok()?
        } else {
            let prekey_sk = self.prekeys.get_private_key(manifest.prekey_id).ok()??;
            // We don't depend on x25519_dalek directly (no new top-
            // level dep), so we can't build a `StaticSecret` from the
            // prekey bytes here. Instead we rebuild a transient
            // DmpCrypto around the scalar — the Ed25519 derivation it
            // also performs is unused but it's the cheapest way to
            // reach decrypt_message without widening the crate graph.
            // The transient identity drops at end of scope; its
            // private seed zeroizes through `Zeroize`.
            let prekey_crypto = DmpCrypto::from_private_bytes(&prekey_sk[..]).ok()?;
            prekey_crypto.decrypt_message(&encrypted, Some(&aad)).ok()?
        };

        // Peel any DMPv2 envelope. A v1 plaintext (no prefix) is
        // returned unchanged with `claimed_from = None`; v2 envelopes
        // strip the wrapper and surface the canonical `from` claim for
        // SPK-binding verification.
        // Group messages name their sender by key, so most skip the lookup.
        let opened = envelope::open(&raw_plaintext);
        let wants_label = match &opened.group {
            GroupField::None => true,
            GroupField::Invalid => false,
            GroupField::Tag(tag) => self.needs_sender_label(tag),
        };
        let sender_label = match opened.from.filter(|_| wants_label) {
            Some(addr) => {
                self.resolve_envelope_label(&addr, &manifest.sender_spk)
                    .await
            }
            None => None,
        };

        Some(Decoded {
            group: opened.group,
            message: InboxMessage {
                sender_signing_pk: manifest.sender_spk,
                plaintext: opened.body,
                timestamp: outer.header.timestamp,
                msg_id: outer.header.message_id,
                sender_label,
                group: None,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Local copy of the send-side encoder. The send path keeps its own
    /// private `chunk_txt_record` helper; this test pins the receive
    /// parser against the exact same `v=dmp1;t=chunk;d=<b64>` shape so a
    /// future drift in either side's wire format trips at least one
    /// test before round-trip fails in integration.
    fn encode_like_send(wire_chunk: &[u8]) -> String {
        format!("{CHUNK_TXT_PREFIX}{}", B64.encode(wire_chunk))
    }

    #[test]
    fn parse_chunk_txt_round_trips_with_send_format() {
        for wire in [
            Vec::<u8>::new(),
            vec![0x00],
            vec![0xAB, 0xCD],
            (0u8..=255).collect::<Vec<u8>>(),
        ] {
            let txt = encode_like_send(&wire);
            let parsed = parse_chunk_txt(&txt).expect("send format must parse");
            assert_eq!(parsed, wire, "round-trip must preserve every byte");
        }
    }

    #[test]
    fn parse_chunk_txt_rejects_missing_prefix() {
        assert!(parse_chunk_txt("d=YQ==").is_none());
        assert!(parse_chunk_txt("v=dmp1;t=manifest;d=YQ==").is_none());
    }

    #[test]
    fn parse_chunk_txt_rejects_bad_base64() {
        let bogus = format!("{CHUNK_TXT_PREFIX}!!!not-base64!!!");
        assert!(parse_chunk_txt(&bogus).is_none());
    }
}
