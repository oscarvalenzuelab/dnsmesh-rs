//! Group chats: making a group, changing who is in it, joining and leaving.
//!
//! One person runs a group and is the only one who can change its member
//! list. Everybody else gets that list as an encrypted message.
//!
//! Only [`DmpClient::sync_groups`] and [`DmpClient::send_group_message`] talk
//! to the network. Every other call, and every group message that arrives,
//! changes the local database and marks who has to hear about it.
//! `sync_groups` then sends what is marked, so a call that was cut short is
//! finished by the next one.
//!
//! Text that arrives is stored first. Each check for mail ends by handing out
//! what belongs to a group we are in. The rest waits for an answer to the
//! invite or for a newer member list, for a day at most.

use std::collections::HashSet;

use dnsmesh_core::crypto::derive_user_id;
use dnsmesh_core::envelope::{self, canonicalize_address};
use dnsmesh_core::group::{
    clean_group_name, group_id, GroupKind, GroupTag, ListedMember, MemberList, MAX_GROUP_MEMBERS,
    MAX_GROUP_NAME_CHARS, MAX_GROUP_VERSION,
};
use dnsmesh_core::identity::parse_address;
use dnsmesh_storage::{GroupState, StoredGroup, StoredMember, StoredMessage};
use futures_util::stream::{self, StreamExt, TryStreamExt};
use rand_core::{OsRng, RngCore};

use crate::addressing::MAX_MESSAGE_TTL_SECONDS;
use crate::claim::check_message_ttl;
use crate::client::DmpClient;
use crate::contacts::Contact;
use crate::error::ClientError;
use crate::receive::{unix_now, InboxMessage};

const DAY: u64 = 24 * 60 * 60;

/// Wait after a failed send before trying that person again.
const RETRY_SECONDS: u64 = 5 * 60;

/// How long somebody who does not answer keeps getting the list.
const REPEAT_FOR_SECONDS: u64 = 7 * DAY;

/// Shortest time between two requests for a newer list, and between two
/// reminders that we left.
const REMIND_SECONDS: u64 = 60 * 60;

/// How long a group we only know the end of is remembered. Nothing sent
/// before that end is still on a server after a day.
const REMEMBER_END_SECONDS: u64 = 2 * DAY;

/// Most open invites, with the ended groups we
/// remember. More are dropped. The sender gets no answer and repeats the
/// invite for a week, so it can still arrive when there is room.
const MAX_OPEN_INVITES: usize = 50;

/// Most groups one contact can put us in without asking. From then on they
/// come as invites. Every group adds servers that each check has to visit.
const MAX_JOINED_UNASKED: usize = 10;

/// How long a message waits for us to join, or for the list that names its
/// sender. Older ones are dropped at the end of the next check for mail.
const HOLD_SECONDS: u64 = DAY;

/// How long we remember a message, so that sending it again to us shows
/// nothing new.
const REMEMBER_MESSAGE_SECONDS: u64 = 30 * DAY;

/// Most messages that wait for one group, and for all groups together that we
/// never heard of. From then on only those of contacts are kept.
const MAX_HELD_MESSAGES: usize = 1000;

/// How many people to send to at once.
const SEND_CONCURRENCY: usize = 4;

/// A group as the user sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub id: [u8; 16],
    pub name: String,
    pub state: GroupState,
    /// We run this group.
    pub owned: bool,
    /// Address of the person who runs it.
    pub owner: String,
    pub version: u64,
    pub members: Vec<GroupMember>,
}

/// One person in a [`Group`], including ourselves.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct GroupMember {
    pub address: String,
    pub ed25519_spk: [u8; 32],
    pub is_owner: bool,
    pub is_me: bool,
    /// Whether they answered the invite. Only the owner knows, and only
    /// while the group is open.
    pub joined: Option<bool>,
    /// When we first saw them in the group, Unix seconds.
    pub added_at: u64,
    /// They left, and the owner has not sent a new list yet.
    pub has_left: bool,
    /// We have this address as a contact with other keys. Nothing is sent to
    /// them in this group until the two agree.
    pub key_conflict: bool,
    /// We blocked them.
    pub blocked: bool,
}

/// Something [`DmpClient::sync_groups`] could not send. It is tried again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupFailure {
    pub group_id: [u8; 16],
    pub address: String,
    pub reason: String,
}

/// Which group an [`InboxMessage`] belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMessage {
    pub group_id: [u8; 16],
    /// The same for everyone who got this message. `msg_id` of the
    /// [`InboxMessage`] is different in every copy.
    pub message_id: [u8; 16],
    /// Address of the person who wrote it, from the member list.
    pub sender: String,
    /// We have that address as a contact with other keys, so this may be
    /// somebody else. See [`GroupMember::key_conflict`].
    pub key_conflict: bool,
}

/// How to send a group message. See [`DmpClient::send_group_message`].
#[derive(Debug, Clone)]
pub struct GroupSendOptions<'a> {
    /// How long each copy waits, with the limits of
    /// [`crate::SendOptions::ttl_seconds`]. One day unless changed.
    pub ttl_seconds: u64,
    /// Send a message again to those who did not get it.
    pub retry: Option<GroupRetry<'a>>,
}

impl Default for GroupSendOptions<'_> {
    fn default() -> Self {
        Self {
            ttl_seconds: MAX_MESSAGE_TTL_SECONDS,
            retry: None,
        }
    }
}

/// The second try of a message. Whoever got it in the last 30 days sees
/// nothing new.
///
/// This also works for a first try with an id of your own. Save that id
/// before sending, and a send that was cut off can be tried again.
#[derive(Debug, Clone)]
pub struct GroupRetry<'a> {
    /// From the [`GroupSend`] of the first try.
    pub message_id: [u8; 16],
    /// Addresses to send to.
    pub to: &'a [String],
}

/// What became of a group message we sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupSend {
    pub message_id: [u8; 16],
    /// One for each person it was for, in list order. Somebody who is no
    /// longer in the group is left out.
    pub copies: Vec<GroupCopy>,
}

/// One person's copy of a group message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupCopy {
    pub address: String,
    /// Why it was not sent.
    pub error: Option<String>,
}

/// What to do with a message we have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Show,
    Wait,
    Drop,
}

/// What became of a group message that arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Dealt with, or not for us.
    Done,
    /// Cannot be judged yet. Look at it again on the next check.
    Later,
}

/// A group message that arrived, already decrypted.
pub(crate) struct Arrived<'a> {
    pub(crate) sender_spk: [u8; 32],
    /// The sender's address, if it was verified.
    pub(crate) sender_label: Option<&'a str>,
    pub(crate) blocked: bool,
    pub(crate) tag: &'a GroupTag,
    /// The group as it was when this check for mail began.
    pub(crate) before: Option<&'a StoredGroup>,
    /// Id and time of this copy.
    pub(crate) copy_id: [u8; 16],
    pub(crate) sent_at: u64,
    pub(crate) body: &'a [u8],
}

/// One message `sync_groups` has to send.
struct Errand {
    group_id: [u8; 16],
    /// Version and state this is about. If either changes while we send, the
    /// person still has to hear the newer thing.
    version: u64,
    state: GroupState,
    to: Contact,
    address: String,
    kind: GroupKind,
    body: Vec<u8>,
    claim: bool,
}

fn refused(text: impl Into<String>) -> ClientError {
    ClientError::Group(text.into())
}

fn no_such_group() -> ClientError {
    refused("that group does not exist")
}

fn fresh_id() -> [u8; 16] {
    let mut id = [0u8; 16];
    OsRng.fill_bytes(&mut id);
    id
}

fn contact_for(member: &StoredMember) -> Option<Contact> {
    let (username, domain) = parse_address(&member.address)?;
    Some(Contact {
        username,
        domain,
        x25519_pk: member.x25519_pk,
        ed25519_spk: member.ed25519_spk,
    })
}

/// What to do with a text from `spk`, who had `version` of the list.
fn judge(group: Option<&StoredGroup>, spk: &[u8; 32], version: u64) -> Verdict {
    let Some(group) = group else {
        // It may have overtaken the invite.
        return Verdict::Wait;
    };
    let listed = find(group, spk).is_some_and(|m| may_write(m, version));
    match group.state {
        GroupState::Joined if listed => Verdict::Show,
        GroupState::Invited if listed => Verdict::Wait,
        // They know a list we do not have, with them or us on it again.
        _ if version > group.version => Verdict::Wait,
        _ => Verdict::Drop,
    }
}

/// As far as we know. Somebody can have left before the owner's list says so.
fn is_in(member: &StoredMember) -> bool {
    !member.removed && !member.has_left
}

/// Whether a text is from this stay in the group. The sender had `version` of
/// the list, and so did not know yet of being added in a later one.
fn may_write(member: &StoredMember, version: u64) -> bool {
    is_in(member) && version >= member.since
}

/// The list as everyone else should see it.
fn list_of(group: &StoredGroup) -> MemberList {
    MemberList {
        nonce: group.nonce,
        name: group.name.clone(),
        members: group
            .members
            .iter()
            .filter(|m| !m.removed)
            .map(|m| ListedMember {
                address: m.address.clone(),
                x25519_pk: m.x25519_pk,
                ed25519_spk: m.ed25519_spk,
                since: m.since,
            })
            .collect(),
    }
}

fn find<'a>(group: &'a StoredGroup, spk: &[u8; 32]) -> Option<&'a StoredMember> {
    group.members.iter().find(|m| m.ed25519_spk == *spk)
}

fn find_mut<'a>(group: &'a mut StoredGroup, spk: &[u8; 32]) -> Option<&'a mut StoredMember> {
    group.members.iter_mut().find(|m| m.ed25519_spk == *spk)
}

/// Rows for a list that arrived. What we know about a person is kept while
/// their stay in the group is the same one.
fn rows_from(list: MemberList, known: &[StoredMember], now: u64) -> Vec<StoredMember> {
    list.members
        .into_iter()
        .map(|m| {
            let before = known
                .iter()
                .find(|k| k.ed25519_spk == m.ed25519_spk && k.since == m.since);
            StoredMember {
                has_left: before.is_some_and(|k| k.has_left),
                added_at: before.map_or(now, |k| k.added_at),
                address: m.address,
                x25519_pk: m.x25519_pk,
                ed25519_spk: m.ed25519_spk,
                since: m.since,
                removed: false,
                acked_version: 0,
                notice_due: false,
                last_try_at: 0,
            }
        })
        .collect()
}

/// Take the next version of a list we run, and mark everyone who has to hear
/// it. People removed earlier already have their last word on the way.
fn announce(group: &mut StoredGroup, me: &[u8; 32], now: u64) {
    group.version += 1;
    group.changed_at = now;
    for member in &mut group.members {
        if member.ed25519_spk != *me && !member.removed {
            member.notice_due = true;
            member.last_try_at = 0;
        }
    }
}

fn waited(since: u64, seconds: u64, now: u64) -> bool {
    // 0 stands for "never". The clock may have been set back.
    since == 0 || now.abs_diff(since) >= seconds
}

impl DmpClient {
    fn my_spk(&self) -> [u8; 32] {
        self.crypto.signing_public_key_bytes()
    }

    fn my_group_address(&self) -> Result<String, ClientError> {
        canonicalize_address(&format!("{}@{}", self.username, self.domain))
            .ok_or_else(|| refused("this identity's address cannot be used in a group"))
    }

    /// Refuse an address that is too long for some group message, now
    /// instead of on every send.
    fn check_my_address(&self) -> Result<(), ClientError> {
        self.wrap_for_group(&[0; 16], MAX_GROUP_VERSION, GroupKind::Leave, [0; 16], &[])
            .map(|_| ())
    }

    /// Every group, oldest first, except invites that were turned down.
    pub fn groups(&self) -> Result<Vec<Group>, ClientError> {
        self.group_store
            .list()?
            .into_iter()
            .filter(|g| g.state != GroupState::Ignored && !g.members.is_empty())
            .map(|g| self.view(g))
            .collect()
    }

    fn group(&self, id: &[u8; 16]) -> Result<Group, ClientError> {
        let group = self.group_store.get(id)?.ok_or_else(no_such_group)?;
        self.view(group)
    }

    fn view(&self, group: StoredGroup) -> Result<Group, ClientError> {
        let me = self.my_spk();
        let owned = group.owner_spk == me;
        let open = group.state != GroupState::Closed;
        let run_by = find(&group, &group.owner_spk).map_or_else(String::new, |m| m.address.clone());
        let mut members = Vec::with_capacity(group.members.len());
        for m in group.members {
            if m.removed {
                continue;
            }
            let is_me = m.ed25519_spk == me;
            members.push(GroupMember {
                is_owner: m.ed25519_spk == group.owner_spk,
                is_me,
                joined: (owned && open && !is_me).then_some(m.acked_version >= m.since),
                added_at: m.added_at,
                has_left: m.has_left,
                key_conflict: !is_me && self.has_other_keys(&m)?,
                blocked: !is_me && self.is_blocked_sender(&m.ed25519_spk)?,
                address: m.address,
                ed25519_spk: m.ed25519_spk,
            });
        }
        Ok(Group {
            id: group.group_id,
            name: group.name,
            state: group.state,
            owned,
            owner: run_by,
            version: group.version,
            members,
        })
    }

    /// The contact pinned under exactly this address.
    fn contact_at(&self, address: &str) -> Result<Option<Contact>, ClientError> {
        match self.resolve_contact(address) {
            Ok(contact) => Ok(Some(contact)),
            Err(ClientError::ContactNotFound { .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn has_other_keys(&self, member: &StoredMember) -> Result<bool, ClientError> {
        Ok(self.contact_at(&member.address)?.is_some_and(|c| {
            c.ed25519_spk != member.ed25519_spk || c.x25519_pk != member.x25519_pk
        }))
    }

    /// Blocked, and not a contact. Pinning someone outranks an older block.
    fn is_blocked_sender(&self, spk: &[u8; 32]) -> Result<bool, ClientError> {
        Ok(self.intro_queue.is_blocked(spk)?
            && !self
                .contacts
                .list_contacts()?
                .iter()
                .any(|c| c.ed25519_spk == *spk))
    }

    /// New rows for `contacts`, who join in list version `since`.
    fn rows_for_contacts(
        &self,
        contacts: &[&str],
        since: u64,
        now: u64,
    ) -> Result<Vec<StoredMember>, ClientError> {
        contacts
            .iter()
            .map(|name| {
                let contact = self.resolve_contact(name)?;
                let address = format!("{}@{}", contact.username, contact.domain);
                let address = canonicalize_address(&address)
                    .ok_or_else(|| refused(format!("{address} cannot be used in a group")))?;
                Ok(StoredMember {
                    address,
                    x25519_pk: contact.x25519_pk,
                    ed25519_spk: contact.ed25519_spk,
                    since,
                    has_left: false,
                    removed: false,
                    acked_version: 0,
                    added_at: now,
                    notice_due: true,
                    last_try_at: 0,
                })
            })
            .collect()
    }

    /// Make a group with `contacts`, given as for [`Self::send_message`].
    /// They hear about it on the next [`Self::sync_groups`].
    pub fn create_group(&self, name: &str, contacts: &[&str]) -> Result<Group, ClientError> {
        if contacts.is_empty() {
            return Err(refused("a group needs at least one other person"));
        }
        let now = unix_now();
        let me = self.my_spk();
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let mut members = vec![StoredMember {
            address: self.my_group_address()?,
            x25519_pk: self.crypto.public_key_bytes(),
            ed25519_spk: me,
            since: 1,
            has_left: false,
            removed: false,
            acked_version: 1,
            added_at: now,
            notice_due: false,
            last_try_at: 0,
        }];
        members.extend(self.rows_for_contacts(contacts, 1, now)?);
        let group = StoredGroup {
            group_id: group_id(&me, &nonce),
            nonce,
            name: checked_name(name)?,
            owner_spk: me,
            version: 1,
            state: GroupState::Joined,
            changed_at: now,
            ack_due: false,
            ask_due: false,
            last_ask_at: 0,
            members,
        };
        check_members(&group)?;
        self.check_my_address()?;
        if !self.group_store.insert(&group)? {
            return Err(refused("the group could not be made, try again"));
        }
        self.view(group)
    }

    /// Change a group we run. Either the whole change is made or none of it.
    fn change_owned(
        &self,
        id: &[u8; 16],
        change: impl FnOnce(&mut StoredGroup, u64) -> Result<(), ClientError>,
    ) -> Result<(), ClientError> {
        let me = self.my_spk();
        let now = unix_now();
        self.group_store
            .update(id, |group| {
                if group.owner_spk != me {
                    return Err(refused("only the person who made the group can do that"));
                }
                if group.state != GroupState::Joined {
                    return Err(refused("that group is closed"));
                }
                let mut next = group.clone();
                announce(&mut next, &me, now);
                change(&mut next, now)?;
                check_members(&next)?;
                *group = next;
                Ok(())
            })?
            .ok_or_else(no_such_group)?
    }

    /// Add `contacts` to a group we run.
    pub fn add_group_members(
        &self,
        id: &[u8; 16],
        contacts: &[&str],
    ) -> Result<Group, ClientError> {
        let added = self.rows_for_contacts(contacts, 0, unix_now())?;
        self.change_owned(id, |group, _| {
            for mut member in added {
                member.since = group.version;
                // Somebody who was taken off and comes back starts afresh.
                group
                    .members
                    .retain(|m| !(m.removed && m.ed25519_spk == member.ed25519_spk));
                group.members.push(member);
            }
            Ok(())
        })?;
        self.group(id)
    }

    /// Take somebody off a group we run. They are told it is over for them,
    /// and do not get the new list.
    pub fn remove_group_member(&self, id: &[u8; 16], address: &str) -> Result<Group, ClientError> {
        let me = self.my_spk();
        let wanted = canonicalize_address(address);
        self.change_owned(id, |group, now| {
            let version = group.version;
            let member = group
                .members
                .iter_mut()
                .find(|m| !m.removed && Some(&m.address) == wanted.as_ref())
                .ok_or_else(|| refused(format!("{address} is not in the group")))?;
            if member.ed25519_spk == me {
                return Err(refused("you made this group, so close it instead"));
            }
            member.removed = true;
            member.since = version;
            member.added_at = now;
            Ok(())
        })?;
        self.group(id)
    }

    /// Rename a group we run.
    pub fn rename_group(&self, id: &[u8; 16], name: &str) -> Result<Group, ClientError> {
        let name = checked_name(name)?;
        self.change_owned(id, |group, _| {
            group.name = name;
            Ok(())
        })?;
        self.group(id)
    }

    /// End a group we run, for everyone.
    pub fn close_group(&self, id: &[u8; 16]) -> Result<(), ClientError> {
        self.change_owned(id, |group, _| {
            group.state = GroupState::Closed;
            let version = group.version;
            for member in group.members.iter_mut().filter(|m| !m.removed) {
                member.since = version;
            }
            Ok(())
        })
    }

    /// Accept an invite.
    pub fn join_group(&self, id: &[u8; 16]) -> Result<Group, ClientError> {
        self.check_my_address()?;
        self.group_store
            .update(id, |group| match group.state {
                GroupState::Joined => Ok(()),
                GroupState::Invited => {
                    group.state = GroupState::Joined;
                    group.ack_due = true;
                    Ok(())
                }
                _ => Err(refused("that invite is no longer open")),
            })?
            .ok_or_else(no_such_group)??;
        self.group(id)
    }

    /// Turn an invite down. Nobody is told.
    pub fn ignore_group(&self, id: &[u8; 16]) -> Result<(), ClientError> {
        self.group_store
            .update(id, |group| {
                if group.state != GroupState::Invited {
                    return Err(refused("that is not an open invite"));
                }
                group.state = GroupState::Ignored;
                Ok(())
            })?
            .ok_or_else(no_such_group)??;
        Ok(self.group_store.drop_waiting_messages(id)?)
    }

    /// Leave a group somebody else runs. Everyone in it is told.
    pub fn leave_group(&self, id: &[u8; 16]) -> Result<(), ClientError> {
        let me = self.my_spk();
        self.group_store
            .update(id, |group| {
                if group.owner_spk == me {
                    return Err(refused("you made this group, so close it instead"));
                }
                if group.state != GroupState::Joined {
                    return Err(refused("you are not in that group"));
                }
                group.state = GroupState::Left;
                group.changed_at = unix_now();
                group.ack_due = false;
                group.ask_due = false;
                for member in &mut group.members {
                    if member.ed25519_spk != me && !member.has_left {
                        member.notice_due = true;
                        member.last_try_at = 0;
                    }
                }
                Ok(())
            })?
            .ok_or_else(no_such_group)??;
        Ok(self.group_store.drop_waiting_messages(id)?)
    }

    /// Write `text` to everyone else in the group.
    ///
    /// Everybody gets a copy of their own, so some can fail while others
    /// arrive. Those are named in the answer, and [`GroupSendOptions::retry`]
    /// sends only them again.
    pub async fn send_group_message(
        &self,
        id: &[u8; 16],
        text: &[u8],
        options: &GroupSendOptions<'_>,
    ) -> Result<GroupSend, ClientError> {
        check_message_ttl(options.ttl_seconds)?;
        let group = self.group_store.get(id)?.ok_or_else(no_such_group)?;
        if group.state != GroupState::Joined {
            return Err(refused("you are not in that group"));
        }
        let message_id = options
            .retry
            .as_ref()
            .map_or_else(fresh_id, |r| r.message_id);
        let payload =
            self.wrap_for_group(id, group.version, GroupKind::Message, message_id, text)?;
        let me = self.my_spk();
        let wanted = |m: &StoredMember| {
            options
                .retry
                .as_ref()
                .is_none_or(|r| r.to.contains(&m.address))
        };
        let to: Vec<StoredMember> = group
            .members
            .into_iter()
            .filter(|m| m.ed25519_spk != me && is_in(m) && wanted(m))
            .collect();
        let payload = &payload;
        let copies: Vec<Option<GroupCopy>> = stream::iter(to)
            .map(|member| async move {
                let error = match self
                    .send_copy(id, &member.ed25519_spk, payload, options.ttl_seconds)
                    .await
                {
                    Ok(true) => None,
                    Ok(false) => return None,
                    Err(e) => Some(e.to_string()),
                };
                Some(GroupCopy {
                    address: member.address,
                    error,
                })
            })
            .buffered(SEND_CONCURRENCY)
            .collect()
            .await;
        Ok(GroupSend {
            message_id,
            copies: copies.into_iter().flatten().collect(),
        })
    }

    /// `false` if they are not in the group any more.
    async fn send_copy(
        &self,
        id: &[u8; 16],
        spk: &[u8; 32],
        payload: &[u8],
        ttl: u64,
    ) -> Result<bool, ClientError> {
        // Looked up now, because the copies before this one take a while.
        let group = self.group_store.get(id)?.ok_or_else(no_such_group)?;
        if group.state != GroupState::Joined {
            return Err(refused("you are not in that group any more"));
        }
        let Some(member) = find(&group, spk).filter(|m| is_in(m)) else {
            return Ok(false);
        };
        if self.has_other_keys(member)? {
            return Err(refused(
                "your contact with this address has other keys than the group",
            ));
        }
        let to = contact_for(member).ok_or_else(|| refused("the address is not valid"))?;
        self.publish_group_copy(&to, payload, ttl, &[]).await?;
        Ok(true)
    }

    /// Whether we are in any group.
    pub(crate) fn in_a_group(groups: &[StoredGroup]) -> bool {
        groups.iter().any(|g| g.state == GroupState::Joined)
    }

    /// Servers to check for group mail, besides those of our contacts.
    pub(crate) fn group_zones(&self, groups: &[StoredGroup], now: u64) -> Vec<String> {
        let me = self.my_spk();
        groups
            .iter()
            .flat_map(|g| {
                g.members.iter().filter(move |m| match g.state {
                    GroupState::Joined => !m.has_left,
                    // Only what the sender of the invite can see anyway. Once
                    // we join, mail of the last day from the others is read.
                    GroupState::Invited => m.ed25519_spk == g.owner_spk,
                    // Answers to "this group is closed".
                    GroupState::Closed => g.owner_spk == me && m.acked_version < m.since,
                    // Another list from the owner tells us our goodbye was
                    // lost.
                    GroupState::Left => {
                        m.ed25519_spk == g.owner_spk
                            && now.abs_diff(g.changed_at) < REPEAT_FOR_SECONDS
                    }
                    GroupState::Ignored => false,
                })
            })
            .filter_map(|m| parse_address(&m.address))
            .map(|(_, host)| host)
            .collect()
    }

    /// Senders whose group mail we read even when they are blocked: everyone
    /// in a group we are in or run.
    pub(crate) fn group_peers(&self, groups: &[StoredGroup]) -> HashSet<[u8; 32]> {
        let me = self.my_spk();
        groups
            .iter()
            .filter(|g| g.owner_spk == me || g.state == GroupState::Joined)
            .flat_map(|g| g.members.iter().map(|m| m.ed25519_spk))
            .collect()
    }

    /// Act on a group message. Local only, so it can safely run before the
    /// message is marked as seen. Opening one twice costs an answer at most.
    pub(crate) fn open_group_message(&self, mail: &Arrived<'_>) -> Result<Outcome, ClientError> {
        if mail.sender_spk == self.my_spk() {
            return Ok(Outcome::Done);
        }
        match mail.tag.kind {
            GroupKind::List => self.open_list(mail),
            GroupKind::Message | GroupKind::Ack | GroupKind::Ask | GroupKind::Leave => {
                let me = self.my_spk();
                let now = unix_now();
                self.group_store.update(&mail.tag.group_id, |group| {
                    if group.owner_spk == me {
                        open_as_owner(group, mail, &me, now);
                    } else {
                        open_as_member(group, mail, now);
                    }
                })?;
                if mail.tag.kind == GroupKind::Message && !mail.blocked {
                    self.keep_text(mail, now)?;
                }
                Ok(Outcome::Done)
            }
        }
    }

    /// Store a text, unless it is already clear that nobody will read it.
    fn keep_text(&self, mail: &Arrived<'_>, now: u64) -> Result<(), ClientError> {
        // Mail comes in any order. Text that is found together with the list
        // that takes its sender off was most likely written before it.
        let version = mail.tag.version;
        let mut sender = mail
            .before
            .filter(|g| g.state == GroupState::Joined)
            .and_then(|g| find(g, &mail.sender_spk))
            .filter(|m| may_write(m, version))
            .map(|m| m.address.clone());
        if sender.is_none() {
            let group = self.group_store.get(&mail.tag.group_id)?;
            let room = match judge(group.as_ref(), &mail.sender_spk, version) {
                Verdict::Show => {
                    // A list in this same check may take them off again.
                    sender = group
                        .as_ref()
                        .and_then(|g| find(g, &mail.sender_spk))
                        .map(|m| m.address.clone());
                    true
                }
                Verdict::Wait => {
                    // Strangers can make up groups, and must not use up the
                    // room of those we know.
                    let known = group.as_ref().map(|g| &g.group_id);
                    self.group_store.count_waiting_messages(known)? < MAX_HELD_MESSAGES
                        || self.has_contact_key(&mail.sender_spk)?
                }
                Verdict::Drop => false,
            };
            if !room {
                return Ok(());
            }
        }
        self.group_store.keep_message(&StoredMessage {
            group_id: mail.tag.group_id,
            sender_spk: mail.sender_spk,
            message_id: mail.tag.message_id,
            version: mail.tag.version,
            copy_id: mail.copy_id,
            // Any number the sender likes, and the database has a limit.
            sent_at: mail.sent_at.min(i64::MAX.unsigned_abs()),
            arrived_at: now,
            sender,
            body: mail.body.to_vec(),
        })?;
        Ok(())
    }

    /// Stored messages that belong to a group we are in, each only once.
    pub(crate) fn take_group_messages(&self) -> Result<Vec<InboxMessage>, ClientError> {
        let waiting = self.group_store.waiting_messages()?;
        let groups = if waiting.is_empty() {
            Vec::new()
        } else {
            self.group_store.list()?
        };
        let mut shown = Vec::new();
        let mut unwanted = Vec::new();
        for message in waiting {
            let spk = message.sender_spk;
            let group = groups.iter().find(|g| g.group_id == message.group_id);
            let accepted = message.sender.clone().filter(|_| {
                group.is_some_and(|g| matches!(g.state, GroupState::Joined | GroupState::Closed))
            });
            let member = group.and_then(|g| find(g, &spk));
            let verdict = judge(group, &spk, message.version);
            let sender = accepted.or_else(|| {
                member
                    .filter(|_| verdict == Verdict::Show)
                    .map(|m| m.address.clone())
            });
            let Some(sender) = sender else {
                if verdict == Verdict::Drop {
                    // Not kept, or it could show if we are added again.
                    unwanted.push(message);
                }
                continue;
            };
            // They may have been blocked while it waited.
            if self.is_blocked_sender(&spk)? {
                continue;
            }
            let tag = GroupMessage {
                group_id: message.group_id,
                message_id: message.message_id,
                key_conflict: self.contact_at(&sender)?.is_some_and(|c| {
                    c.ed25519_spk != spk || member.is_some_and(|m| m.x25519_pk != c.x25519_pk)
                }),
                sender,
            };
            shown.push((message, tag));
        }
        let now = unix_now();
        let ours = self.group_store.take_messages(
            shown.iter().map(|(message, _)| message),
            &unwanted,
            now,
            now.saturating_sub(HOLD_SECONDS),
            now.saturating_sub(REMEMBER_MESSAGE_SECONDS),
        )?;
        Ok(shown
            .into_iter()
            .zip(ours)
            .filter(|(_, ours)| *ours)
            .map(|((message, tag), _)| InboxMessage {
                sender_signing_pk: message.sender_spk,
                plaintext: message.body,
                timestamp: message.sent_at,
                msg_id: message.copy_id,
                sender_label: None,
                group: Some(tag),
            })
            .collect())
    }

    fn open_list(&self, mail: &Arrived<'_>) -> Result<Outcome, ClientError> {
        let Some(list) = MemberList::from_bytes(mail.body) else {
            return Ok(Outcome::Done);
        };
        // Nobody but the person who made the group can pass this.
        if group_id(&mail.sender_spk, &list.nonce) != mail.tag.group_id {
            return Ok(Outcome::Done);
        }
        let version = mail.tag.version;
        if list
            .members
            .iter()
            .any(|m| m.since == 0 || m.since > version)
        {
            return Ok(Outcome::Done);
        }
        let stored = match self.group_store.get(&mail.tag.group_id)? {
            Some(stored) if !stored.members.is_empty() => stored,
            unknown => return self.open_first_list(mail, list, unknown.as_ref()),
        };
        if mail.blocked && stored.state != GroupState::Joined {
            return Ok(Outcome::Done);
        }
        let me = self.my_spk();
        let my_x25519 = self.crypto.public_key_bytes();
        let now = unix_now();
        let owner_address = find(&stored, &stored.owner_spk).map(|m| m.address.clone());
        let join_unasked = self.is_contact(owner_address.as_deref(), &stored.owner_spk)?
            && self.may_join_unasked(&stored.owner_spk)?;
        self.group_store.update(&mail.tag.group_id, |group| {
            if version < group.version {
                return;
            }
            if list.members.is_empty() {
                open_last_list(group, version, now);
                return;
            }
            let Some(mine) = list.members.iter().find(|m| m.ed25519_spk == me) else {
                return;
            };
            let same_owner = list
                .members
                .iter()
                .find(|m| m.ed25519_spk == group.owner_spk)
                .is_some_and(|m| Some(&m.address) == owner_address.as_ref());
            if mine.x25519_pk != my_x25519 || !same_owner {
                return;
            }
            if version == group.version {
                match group.state {
                    // They did not get our last answer.
                    GroupState::Joined => group.ack_due = true,
                    GroupState::Left => remind_that_we_left(group, &mail.sender_spk, now),
                    GroupState::Invited | GroupState::Ignored | GroupState::Closed => {}
                }
                return;
            }
            let added_again = find(group, &me).is_none_or(|m| mine.since > m.since);
            match group.state {
                GroupState::Invited => {}
                GroupState::Joined => {
                    group.ack_due = true;
                    group.ask_due = false;
                }
                GroupState::Left | GroupState::Ignored | GroupState::Closed if !added_again => {
                    if group.state == GroupState::Left {
                        remind_that_we_left(group, &mail.sender_spk, now);
                    }
                    return;
                }
                // Removed by somebody we know, who wants us back.
                GroupState::Closed if join_unasked => {
                    group.state = GroupState::Joined;
                    group.ack_due = true;
                }
                // We walked away, do not know them or are in many of their
                // groups, so it is our choice.
                // An answer about the last time must not count as a yes.
                GroupState::Left | GroupState::Ignored | GroupState::Closed => {
                    group.state = GroupState::Invited;
                    group.ack_due = false;
                }
            }
            group.version = version;
            group.name.clone_from(&list.name);
            group.changed_at = now;
            group.members = rows_from(list, &group.members, now);
        })?;
        Ok(Outcome::Done)
    }

    /// The first we hear of a group, or the first after hearing only that it
    /// is over (`ended`).
    fn open_first_list(
        &self,
        mail: &Arrived<'_>,
        list: MemberList,
        ended: Option<&StoredGroup>,
    ) -> Result<Outcome, ClientError> {
        let me = self.my_spk();
        if ended.is_some_and(|g| mail.tag.version <= g.version) {
            return Ok(Outcome::Done);
        }
        let now = unix_now();
        if list.members.is_empty() {
            // Mail can arrive in any order. Remember the end, so that the
            // invite it belongs to does not count when it turns up.
            // A contact's invite is taken without asking, so always for them.
            let remember = !mail.blocked
                && (ended.is_some()
                    || self.has_contact_key(&mail.sender_spk)?
                    || self.has_room_for_invites()?);
            if remember {
                let end = StoredGroup {
                    group_id: mail.tag.group_id,
                    nonce: list.nonce,
                    name: String::new(),
                    owner_spk: mail.sender_spk,
                    version: mail.tag.version,
                    state: GroupState::Closed,
                    changed_at: now,
                    ack_due: false,
                    ask_due: false,
                    last_ask_at: 0,
                    members: Vec::new(),
                };
                if !self.store_first(&end)? {
                    return self.open_list(mail);
                }
            }
            return Ok(Outcome::Done);
        }
        let invited = list
            .members
            .iter()
            .any(|m| m.ed25519_spk == me && m.x25519_pk == self.crypto.public_key_bytes());
        let owner = list
            .members
            .iter()
            .find(|m| m.ed25519_spk == mail.sender_spk)
            .map(|m| m.address.clone());
        let Some(owner) = owner.filter(|_| invited && !mail.blocked) else {
            return Ok(Outcome::Done);
        };
        let contact = self.is_contact(Some(&owner), &mail.sender_spk)?;
        if !contact {
            match mail.sender_label {
                Some(label) if label == owner => {}
                // They signed as somebody else than they put in the list.
                Some(_) => return Ok(Outcome::Done),
                // Their address could not be looked up, maybe only just now.
                None => return Ok(Outcome::Later),
            }
        }
        let join_unasked = contact && self.may_join_unasked(&mail.sender_spk)?;
        if !join_unasked && !self.has_room_for_invites()? {
            return Ok(Outcome::Done);
        }
        let group = StoredGroup {
            group_id: mail.tag.group_id,
            nonce: list.nonce,
            name: list.name.clone(),
            owner_spk: mail.sender_spk,
            version: mail.tag.version,
            state: if join_unasked {
                GroupState::Joined
            } else {
                GroupState::Invited
            },
            changed_at: now,
            ack_due: join_unasked,
            ask_due: false,
            last_ask_at: 0,
            members: rows_from(list, &[], now),
        };
        if !self.store_first(&group)? {
            return self.open_list(mail);
        }
        Ok(Outcome::Done)
    }

    /// Store a group, or replace what we have if that is older and only
    /// says the group is over. `false` if another check for mail stored more
    /// than that in the meantime: then the list has to be looked at again.
    fn store_first(&self, group: &StoredGroup) -> Result<bool, ClientError> {
        if self.group_store.insert(group)? {
            return Ok(true);
        }
        let replaced = self.group_store.update(&group.group_id, |known| {
            let older = known.members.is_empty() && known.version < group.version;
            if older {
                known.clone_from(group);
            }
            older
        })?;
        Ok(replaced == Some(true))
    }

    fn may_join_unasked(&self, owner: &[u8; 32]) -> Result<bool, ClientError> {
        let groups = self.group_store.list()?;
        let theirs = groups
            .iter()
            .filter(|g| g.owner_spk == *owner && g.state == GroupState::Joined);
        Ok(theirs.count() < MAX_JOINED_UNASKED)
    }

    fn has_contact_key(&self, spk: &[u8; 32]) -> Result<bool, ClientError> {
        let stored = self.contacts.list_contacts()?;
        Ok(stored
            .into_iter()
            .map(Contact::from_stored)
            .any(|c| c.ed25519_spk == *spk))
    }

    /// Strangers can send any number of invites.
    fn has_room_for_invites(&self) -> Result<bool, ClientError> {
        let groups = self.group_store.list()?;
        let open = groups
            .iter()
            .filter(|g| g.state == GroupState::Invited || g.members.is_empty());
        Ok(open.count() < MAX_OPEN_INVITES)
    }

    fn is_contact(&self, address: Option<&str>, spk: &[u8; 32]) -> Result<bool, ClientError> {
        let Some(address) = address else {
            return Ok(false);
        };
        Ok(self
            .contact_at(address)?
            .is_some_and(|c| c.ed25519_spk == *spk))
    }

    /// Whether a group message needs its sender's address looked up. Members
    /// are known by key, so only the first list does.
    pub(crate) fn needs_sender_label(&self, tag: &GroupTag) -> bool {
        tag.kind == GroupKind::List
            && !matches!(
                self.group_store.get(&tag.group_id),
                Ok(Some(g)) if !g.members.is_empty()
            )
    }

    /// Send everything groups still have to say: new lists, answers,
    /// requests and goodbyes. Call it after a change and after each check
    /// for mail. Without anything to say it costs no network traffic.
    ///
    /// `claim_via` are the zones that also tell a person who never answered
    /// that there is mail, as in [`crate::SendOptions`].
    ///
    /// Returns who could not be reached. The next call that comes at least
    /// five minutes later tries them again.
    pub async fn sync_groups(&self, claim_via: &[&str]) -> Result<Vec<GroupFailure>, ClientError> {
        // Two calls at once would send everything twice.
        let _turn = self.group_sync.lock().await;
        let errands = self.group_errands(unix_now())?;
        let outcomes: Vec<Option<GroupFailure>> = stream::iter(errands)
            .map(|errand| self.run_errand(errand, claim_via))
            .buffer_unordered(SEND_CONCURRENCY)
            .try_collect()
            .await?;
        Ok(outcomes.into_iter().flatten().collect())
    }

    fn group_errands(&self, now: u64) -> Result<Vec<Errand>, ClientError> {
        let me = self.my_spk();
        let mut errands = Vec::new();
        for mut group in self.group_store.list()? {
            if group.members.is_empty() {
                if now.abs_diff(group.changed_at) >= REMEMBER_END_SECONDS {
                    self.group_store
                        .delete_ended(&group.group_id, group.version)?;
                }
                continue;
            }
            let gave_up = |m: &StoredMember| {
                m.removed && !m.notice_due && now.abs_diff(m.added_at) >= REPEAT_FOR_SECONDS
            };
            if group.members.iter().any(gave_up) {
                self.group_store.update(&group.group_id, |g| {
                    g.members.retain(|m| !gave_up(m));
                })?;
                group.members.retain(|m| !gave_up(m));
            }
            for member in &group.members {
                if member.ed25519_spk == me {
                    continue;
                }
                let kinds = if group.owner_spk == me {
                    list_is_due(&group, member, now)
                        .then_some(GroupKind::List)
                        .into_iter()
                        .collect()
                } else {
                    answers_due(&group, member, now)
                };
                if kinds.is_empty() || self.has_other_keys(member)? {
                    continue;
                }
                let Some(to) = contact_for(member) else {
                    continue;
                };
                for kind in kinds {
                    errands.push(Errand {
                        group_id: group.group_id,
                        version: group.version,
                        state: group.state,
                        to: to.clone(),
                        address: member.address.clone(),
                        kind,
                        body: if kind == GroupKind::List {
                            list_for(&group, member)?
                        } else {
                            Vec::new()
                        },
                        claim: kind == GroupKind::List
                            && !member.removed
                            && member.acked_version < member.since,
                    });
                }
            }
        }
        Ok(errands)
    }

    async fn run_errand(
        &self,
        errand: Errand,
        claim_via: &[&str],
    ) -> Result<Option<GroupFailure>, ClientError> {
        // The group may have changed while this one waited. Then it is no
        // longer true, and might tell somebody who was removed too much.
        // Whoever has to hear the new state is marked, for the next sync.
        let still_true = self
            .group_store
            .get(&errand.group_id)?
            .is_some_and(|g| g.version == errand.version && g.state == errand.state);
        if !still_true {
            return Ok(None);
        }
        let zones = if errand.claim { claim_via } else { &[] };
        let sent = match self.wrap_for_group(
            &errand.group_id,
            errand.version,
            errand.kind,
            fresh_id(),
            &errand.body,
        ) {
            Ok(payload) => {
                self.publish_group_copy(&errand.to, &payload, MAX_MESSAGE_TTL_SECONDS, zones)
                    .await
            }
            Err(e) => Err(e),
        };
        let now = unix_now();
        self.group_store.update(&errand.group_id, |group| {
            if group.version == errand.version && group.state == errand.state {
                errand.record(group, sent.is_ok(), now);
            }
        })?;
        Ok(sent.err().map(|e| GroupFailure {
            group_id: errand.group_id,
            address: errand.address,
            reason: e.to_string(),
        }))
    }

    /// The encrypted part of a group copy.
    fn wrap_for_group(
        &self,
        group_id: &[u8; 16],
        version: u64,
        kind: GroupKind,
        message_id: [u8; 16],
        body: &[u8],
    ) -> Result<Vec<u8>, ClientError> {
        let tag = GroupTag {
            group_id: *group_id,
            kind,
            version,
            message_id,
        };
        envelope::encode_group(body, &self.my_group_address()?, &tag)
            .ok_or_else(|| refused("this identity's address is too long for a group"))
    }

    /// Publish one copy for one person, at the pace of a server.
    async fn publish_group_copy(
        &self,
        to: &Contact,
        payload: &[u8],
        ttl: u64,
        claim_via: &[&str],
    ) -> Result<(), ClientError> {
        let now = unix_now();
        let exp = now.saturating_add(ttl);
        // A group copy never falls back to the long-term key. A member with
        // no fresh prekey is simply owed the copy, and it is retried later.
        let msg_id = self
            .publish_payload(&self.group_writer, to, payload, now, exp, false)
            .await?
            .msg_id;
        // The copy is out. A claim only helps somebody who does not know us
        // yet to find it, so a zone that refuses one is not a failed copy.
        self.publish_claims(
            &self.group_writer,
            &derive_user_id(&to.x25519_pk),
            &msg_id,
            exp,
            claim_via,
        )
        .await?;
        Ok(())
    }
}

impl Errand {
    /// Write down how it went. The group is still the one we sent about.
    fn record(&self, group: &mut StoredGroup, sent: bool, now: u64) {
        let Some(member) = find_mut(group, &self.to.ed25519_spk) else {
            return;
        };
        if !sent {
            member.last_try_at = now;
            // A repeat that failed is owed like any other list.
            member.notice_due |= self.kind == GroupKind::List;
            return;
        }
        match self.kind {
            GroupKind::Ack | GroupKind::Ask => {
                member.last_try_at = 0;
                if self.kind == GroupKind::Ack {
                    group.ack_due = false;
                } else {
                    group.ask_due = false;
                    group.last_ask_at = now;
                }
            }
            GroupKind::List | GroupKind::Leave | GroupKind::Message => {
                member.notice_due = false;
                member.last_try_at = now;
            }
        }
    }
}

/// What the person who runs the group sends `member`: the list, or an empty
/// one if it is over for them.
fn list_for(group: &StoredGroup, member: &StoredMember) -> Result<Vec<u8>, ClientError> {
    let mut list = list_of(group);
    if member.removed || group.state == GroupState::Closed {
        list.members.clear();
        list.name.clear();
    }
    list.to_bytes()
        .ok_or_else(|| refused("the member list is not valid"))
}

fn list_is_due(group: &StoredGroup, member: &StoredMember, now: u64) -> bool {
    if member.notice_due {
        return waited(member.last_try_at, RETRY_SECONDS, now);
    }
    let (wanted, since) = if member.removed {
        (member.since, member.added_at)
    } else {
        (group.version, group.changed_at)
    };
    member.acked_version < wanted
        && now.abs_diff(since) < REPEAT_FOR_SECONDS
        && waited(member.last_try_at, DAY, now)
}

/// What somebody who does not run the group has to tell `member`.
fn answers_due(group: &StoredGroup, member: &StoredMember, now: u64) -> Vec<GroupKind> {
    if !waited(member.last_try_at, RETRY_SECONDS, now) {
        return Vec::new();
    }
    let to_owner = member.ed25519_spk == group.owner_spk;
    let mut kinds = Vec::new();
    if to_owner && group.ack_due && group.state != GroupState::Invited {
        kinds.push(GroupKind::Ack);
    }
    if to_owner && group.ask_due && group.state == GroupState::Joined {
        kinds.push(GroupKind::Ask);
    }
    if group.state == GroupState::Left {
        // Nobody answers a goodbye, so the owner hears it for some days.
        let again = to_owner
            && now.abs_diff(group.changed_at) < REPEAT_FOR_SECONDS
            && waited(member.last_try_at, DAY, now);
        if member.notice_due || again {
            kinds.push(GroupKind::Leave);
        }
    }
    kinds
}

/// Anything but a list, for a group we run.
fn open_as_owner(group: &mut StoredGroup, mail: &Arrived<'_>, me: &[u8; 32], now: u64) {
    let current = group.version;
    let closed = group.state == GroupState::Closed;
    let Some(member) = find_mut(group, &mail.sender_spk) else {
        return;
    };
    // Said during an earlier stay in the group.
    let outdated = mail.tag.version < member.since;
    let gone = member.removed;
    match mail.tag.kind {
        GroupKind::Ask => member.notice_due = true,
        GroupKind::Ack if gone && !outdated => {
            group.members.retain(|m| m.ed25519_spk != mail.sender_spk);
        }
        // Writing with a version says as much as an answer.
        GroupKind::Ack | GroupKind::Message if !gone && !outdated => {
            member.acked_version = member.acked_version.max(mail.tag.version.min(current));
            if mail.tag.version < current && waited(member.last_try_at, REMIND_SECONDS, now) {
                // They missed the last change. Within the hour it may just
                // have crossed this answer.
                member.notice_due = true;
            }
        }
        // Once we removed them or closed the group, they get our last list
        // all the same. Their goodbye may be about an earlier stay.
        GroupKind::Leave if !outdated && !gone && !closed => {
            group.members.retain(|m| m.ed25519_spk != mail.sender_spk);
            announce(group, me, now);
        }
        _ => {}
    }
}

/// A goodbye or a text in a group we are in.
fn open_as_member(group: &mut StoredGroup, mail: &Arrived<'_>, now: u64) {
    let is_text = mail.tag.kind == GroupKind::Message;
    if group.state != GroupState::Joined || (mail.sender_spk == group.owner_spk && !is_text) {
        return;
    }
    let newer = mail.tag.version > group.version;
    let may_ask = waited(group.last_ask_at, REMIND_SECONDS, now);
    if let Some(member) = find_mut(group, &mail.sender_spk) {
        if mail.tag.kind == GroupKind::Leave && mail.tag.version >= member.since {
            member.has_left = true;
        }
    } else if !is_text {
        return;
    }
    if newer && may_ask {
        group.ask_due = true;
    }
}

/// An empty list, at least as new as what we have: we were removed, or the
/// group was closed.
fn open_last_list(group: &mut StoredGroup, version: u64, now: u64) {
    let newer = version > group.version;
    match group.state {
        // Never joined, so there is nothing to keep but the version. Strangers
        // could fill the database otherwise.
        GroupState::Invited | GroupState::Ignored if newer => {
            group.state = GroupState::Closed;
            group.changed_at = now;
            group.name.clear();
            group.members.clear();
        }
        GroupState::Joined if newer => {
            group.state = GroupState::Closed;
            group.changed_at = now;
            group.ask_due = false;
            group.ack_due = true;
        }
        // Also if we said so before: that answer got lost.
        GroupState::Closed | GroupState::Left => group.ack_due = true,
        GroupState::Invited | GroupState::Joined | GroupState::Ignored => {}
    }
    group.version = version;
}

/// They still send us lists, so our goodbye did not arrive.
fn remind_that_we_left(group: &mut StoredGroup, spk: &[u8; 32], now: u64) {
    if let Some(member) = find_mut(group, spk) {
        if waited(member.last_try_at, REMIND_SECONDS, now) {
            member.notice_due = true;
        }
    }
}

fn checked_name(name: &str) -> Result<String, ClientError> {
    clean_group_name(name).ok_or_else(|| {
        refused(format!(
            "a group name needs 1 to {MAX_GROUP_NAME_CHARS} characters"
        ))
    })
}

fn check_members(group: &StoredGroup) -> Result<(), ClientError> {
    let mut keys = HashSet::new();
    let mut count = 0;
    for member in group.members.iter().filter(|m| !m.removed) {
        count += 1;
        if !keys.insert(member.ed25519_spk) {
            return Err(refused(format!(
                "{} is already in the group",
                member.address
            )));
        }
    }
    if count > MAX_GROUP_MEMBERS {
        return Err(refused(format!(
            "a group can have at most {MAX_GROUP_MEMBERS} people, you included"
        )));
    }
    // Anything else a reader would refuse.
    list_of(group)
        .to_bytes()
        .map(|_| ())
        .ok_or_else(|| refused("somebody is in the group twice"))
}

#[cfg(test)]
#[path = "groups_tests.rs"]
mod tests;
