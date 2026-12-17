//! Groups, their members, who still has to hear about a change, and the
//! messages that arrived.
//!
//! The rules of group chats live in the client crate. This store only keeps
//! the rows, and lets one change read and write a whole group in a single
//! transaction, so a command and a check for mail cannot undo each other.

use parking_lot::Mutex;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

use crate::connection::OpenedDb;
use crate::error::StorageError;

/// Where this identity stands in a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupState {
    /// Invited by someone we do not know, waiting for a decision.
    Invited,
    /// In the group.
    Joined,
    /// We left.
    Left,
    /// We turned the invite down, or it was taken back.
    Ignored,
    /// We were removed, or the group was closed.
    Closed,
}

impl GroupState {
    const ALL: [Self; 5] = [
        Self::Invited,
        Self::Joined,
        Self::Left,
        Self::Ignored,
        Self::Closed,
    ];

    fn as_str(self) -> &'static str {
        match self {
            Self::Invited => "invited",
            Self::Joined => "joined",
            Self::Left => "left",
            Self::Ignored => "ignored",
            Self::Closed => "closed",
        }
    }
}

/// One group with all its members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredGroup {
    pub group_id: [u8; 16],
    pub nonce: [u8; 16],
    pub name: String,
    pub owner_spk: [u8; 32],
    /// Version of the member list.
    pub version: u64,
    pub state: GroupState,
    /// When the member list last changed here, Unix seconds.
    pub changed_at: u64,
    /// The owner has to be told which version we have.
    pub ack_due: bool,
    /// The owner has to be asked for a newer list.
    pub ask_due: bool,
    pub last_ask_at: u64,
    /// In list order.
    pub members: Vec<StoredMember>,
}

/// One person in a [`StoredGroup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMember {
    pub address: String,
    pub x25519_pk: [u8; 32],
    pub ed25519_spk: [u8; 32],
    /// List version this person was added in. For a removed person, the
    /// version that removed them.
    pub since: u64,
    /// They told us they left, and the owner's list does not say so yet.
    pub has_left: bool,
    /// Taken off the list. Kept until they know, or for a week after they
    /// were told.
    pub removed: bool,
    /// Highest version they told the owner they have.
    pub acked_version: u64,
    pub added_at: u64,
    /// This person has to be told something.
    pub notice_due: bool,
    /// Last attempt to tell them. 0 means right away.
    pub last_try_at: u64,
}

/// A group message that arrived and was not handed out yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMessage {
    pub group_id: [u8; 16],
    pub sender_spk: [u8; 32],
    /// The same in every copy of one message.
    pub message_id: [u8; 16],
    /// Version of the member list the sender had.
    pub version: u64,
    /// Id of the copy that arrived.
    pub copy_id: [u8; 16],
    /// By the sender's clock, Unix seconds.
    pub sent_at: u64,
    /// Once it is handed out, the database keeps that time here instead.
    pub arrived_at: u64,
    /// Address of the sender, if they were in the group when it came.
    pub sender: Option<String>,
    pub body: Vec<u8>,
}

/// Sqlite-backed group store.
pub struct GroupStore {
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for GroupStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupStore").finish_non_exhaustive()
    }
}

impl GroupStore {
    #[must_use]
    pub fn new(db: OpenedDb) -> Self {
        Self {
            conn: Mutex::new(db.into_connection()),
        }
    }

    /// Every group, oldest first.
    pub fn list(&self) -> Result<Vec<StoredGroup>, StorageError> {
        let mut conn = self.conn.lock();
        // One transaction, so a group and its members belong together.
        let tx = conn.transaction()?;
        let ids = tx
            .prepare("SELECT group_id FROM groups ORDER BY rowid")?
            .query_map([], |row| row.get::<_, [u8; 16]>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        let mut groups = Vec::with_capacity(ids.len());
        for id in ids {
            groups.extend(read(&tx, &id)?);
        }
        Ok(groups)
    }

    pub fn get(&self, group_id: &[u8; 16]) -> Result<Option<StoredGroup>, StorageError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        read(&tx, group_id)
    }

    /// Store a new group. `false`, changing nothing, if the id is taken.
    pub fn insert(&self, group: &StoredGroup) -> Result<bool, StorageError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if read(&tx, &group.group_id)?.is_some() {
            return Ok(false);
        }
        write(&tx, group)?;
        tx.commit()?;
        Ok(true)
    }

    /// Forget a group that has no members, if it is still at `version`. It
    /// may have come back to life since the caller looked.
    pub fn delete_ended(&self, group_id: &[u8; 16], version: u64) -> Result<(), StorageError> {
        self.conn.lock().execute(
            "DELETE FROM groups WHERE group_id = ?1 AND version = ?2 AND NOT EXISTS \
             (SELECT 1 FROM group_members WHERE group_id = ?1)",
            params![group_id, version],
        )?;
        Ok(())
    }

    /// Change a group in one transaction. `None` if there is no such group.
    ///
    /// Nothing is written when `change` leaves the group as it was. `change`
    /// must not call this store again.
    pub fn update<T>(
        &self,
        group_id: &[u8; 16],
        change: impl FnOnce(&mut StoredGroup) -> T,
    ) -> Result<Option<T>, StorageError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(before) = read(&tx, group_id)? else {
            return Ok(None);
        };
        let mut after = before.clone();
        let answer = change(&mut after);
        if after != before {
            write(&tx, &after)?;
            tx.commit()?;
        }
        Ok(Some(answer))
    }

    /// Keep a message until [`Self::take_messages`]. Does nothing if another
    /// copy of it came before, also if that one was handed out already.
    pub fn keep_message(&self, message: &StoredMessage) -> Result<(), StorageError> {
        self.conn.lock().execute(
            "INSERT INTO group_messages (group_id, sender_spk, message_id, version, copy_id, \
             sent_at, arrived_at, sender, body) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
             ON CONFLICT DO NOTHING",
            params![
                message.group_id,
                message.sender_spk,
                message.message_id,
                message.version,
                message.copy_id,
                message.sent_at,
                message.arrived_at,
                message.sender,
                message.body,
            ],
        )?;
        Ok(())
    }

    /// Messages that were not handed out, in the order they came.
    pub fn waiting_messages(&self) -> Result<Vec<StoredMessage>, StorageError> {
        let conn = self.conn.lock();
        let found = conn
            .prepare(
                "SELECT group_id, sender_spk, message_id, version, copy_id, sent_at, \
                 arrived_at, sender, body FROM group_messages WHERE body IS NOT NULL ORDER BY rowid",
            )?
            .query_map([], |row| {
                Ok(StoredMessage {
                    group_id: row.get(0)?,
                    sender_spk: row.get(1)?,
                    message_id: row.get(2)?,
                    version: row.get(3)?,
                    copy_id: row.get(4)?,
                    sent_at: row.get(5)?,
                    arrived_at: row.get(6)?,
                    sender: row.get(7)?,
                    body: row.get(8)?,
                })
            })?
            .collect::<Result<_, _>>()?;
        Ok(found)
    }

    /// Messages that were not handed out, for one group, or for all groups
    /// together that are not stored.
    pub fn count_waiting_messages(
        &self,
        group_id: Option<&[u8; 16]>,
    ) -> Result<usize, StorageError> {
        Ok(self.conn.lock().query_row(
            "SELECT count(*) FROM group_messages WHERE body IS NOT NULL AND CASE \
             WHEN ?1 IS NULL THEN group_id NOT IN (SELECT group_id FROM groups) \
             ELSE group_id = ?1 END",
            params![group_id],
            |row| row.get(0),
        )?)
    }

    /// Mark `messages` as handed out at `now` and drop their text. Says for each one
    /// whether it is the caller's: another check may have taken it first.
    ///
    /// Then deletes `unwanted`, messages that still wait and arrived before
    /// `waiting_since`, and handed out ones from before `taken_since`.
    pub fn take_messages<'a>(
        &self,
        messages: impl IntoIterator<Item = &'a StoredMessage>,
        unwanted: &[StoredMessage],
        now: u64,
        waiting_since: u64,
        taken_since: u64,
    ) -> Result<Vec<bool>, StorageError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let taken = messages
            .into_iter()
            .map(|m| {
                let changed = tx.execute(
                    "UPDATE group_messages SET body = NULL, arrived_at = ?4 WHERE group_id = ?1 \
                     AND sender_spk = ?2 AND message_id = ?3 AND body IS NOT NULL",
                    params![m.group_id, m.sender_spk, m.message_id, now],
                )?;
                Ok(changed == 1)
            })
            .collect::<Result<_, StorageError>>()?;
        for m in unwanted {
            tx.execute(
                "DELETE FROM group_messages WHERE group_id = ?1 \
                 AND sender_spk = ?2 AND message_id = ?3 AND body IS NOT NULL",
                params![m.group_id, m.sender_spk, m.message_id],
            )?;
        }
        tx.execute(
            "DELETE FROM group_messages \
             WHERE arrived_at < CASE WHEN body IS NULL THEN ?2 ELSE ?1 END",
            params![waiting_since, taken_since],
        )?;
        tx.commit()?;
        Ok(taken)
    }

    /// Delete what a group still has waiting.
    pub fn drop_waiting_messages(&self, group_id: &[u8; 16]) -> Result<(), StorageError> {
        self.conn.lock().execute(
            "DELETE FROM group_messages WHERE group_id = ?1 AND body IS NOT NULL",
            params![group_id],
        )?;
        Ok(())
    }
}

fn read(conn: &Connection, group_id: &[u8; 16]) -> Result<Option<StoredGroup>, StorageError> {
    let found = conn
        .query_row(
            "SELECT nonce, name, owner_spk, version, state, changed_at, ack_due, ask_due, \
             last_ask_at FROM groups WHERE group_id = ?1",
            params![group_id],
            |row| {
                Ok((
                    row.get::<_, String>(4)?,
                    StoredGroup {
                        group_id: *group_id,
                        nonce: row.get(0)?,
                        name: row.get(1)?,
                        owner_spk: row.get(2)?,
                        version: row.get(3)?,
                        state: GroupState::Ignored,
                        changed_at: row.get(5)?,
                        ack_due: row.get(6)?,
                        ask_due: row.get(7)?,
                        last_ask_at: row.get(8)?,
                        members: Vec::new(),
                    },
                ))
            },
        )
        .optional()?;
    let Some((state, mut group)) = found else {
        return Ok(None);
    };
    group.state = GroupState::ALL
        .into_iter()
        .find(|s| s.as_str() == state)
        .ok_or(StorageError::UnknownGroupState(state))?;
    group.members = conn
        .prepare(
            "SELECT address, x25519_pk, ed25519_spk, since, has_left, removed, acked_version, \
             added_at, notice_due, last_try_at FROM group_members \
             WHERE group_id = ?1 ORDER BY position",
        )?
        .query_map(params![group_id], |row| {
            Ok(StoredMember {
                address: row.get(0)?,
                x25519_pk: row.get(1)?,
                ed25519_spk: row.get(2)?,
                since: row.get(3)?,
                has_left: row.get(4)?,
                removed: row.get(5)?,
                acked_version: row.get(6)?,
                added_at: row.get(7)?,
                notice_due: row.get(8)?,
                last_try_at: row.get(9)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(Some(group))
}

fn write(conn: &Connection, group: &StoredGroup) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO groups (group_id, nonce, name, owner_spk, version, state, changed_at, \
         ack_due, ask_due, last_ask_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
         ON CONFLICT (group_id) DO UPDATE SET name = ?3, version = ?5, state = ?6, \
         changed_at = ?7, ack_due = ?8, ask_due = ?9, last_ask_at = ?10",
        params![
            group.group_id,
            group.nonce,
            group.name,
            group.owner_spk,
            group.version,
            group.state.as_str(),
            group.changed_at,
            group.ack_due,
            group.ask_due,
            group.last_ask_at,
        ],
    )?;
    conn.execute(
        "DELETE FROM group_members WHERE group_id = ?1",
        params![group.group_id],
    )?;
    let mut insert = conn.prepare(
        "INSERT INTO group_members (group_id, position, address, x25519_pk, ed25519_spk, since, \
         has_left, removed, acked_version, added_at, notice_due, last_try_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
    )?;
    for (position, member) in group.members.iter().enumerate() {
        insert.execute(params![
            group.group_id,
            position,
            member.address,
            member.x25519_pk,
            member.ed25519_spk,
            member.since,
            member.has_left,
            member.removed,
            member.acked_version,
            member.added_at,
            member.notice_due,
            member.last_try_at,
        ])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::TEST_STORAGE_KEY;

    fn store() -> GroupStore {
        GroupStore::new(OpenedDb::open_in_memory(&TEST_STORAGE_KEY).unwrap())
    }

    /// Fields of one kind differ from each other, so a swapped column shows.
    fn group(id: u8) -> StoredGroup {
        StoredGroup {
            group_id: [id; 16],
            nonce: [2; 16],
            name: "Dinner 🎉".to_string(),
            owner_spk: [3; 32],
            version: 4,
            state: GroupState::Joined,
            changed_at: 5,
            ack_due: true,
            ask_due: false,
            last_ask_at: 6,
            members: vec![member(30, true), member(20, false), member(10, true)],
        }
    }

    fn member(n: u8, on: bool) -> StoredMember {
        StoredMember {
            address: format!("user{n}@node.example"),
            x25519_pk: [n; 32],
            ed25519_spk: [n + 1; 32],
            since: u64::from(n) + 2,
            has_left: on,
            removed: !on,
            acked_version: u64::from(n) + 3,
            added_at: u64::from(n) + 4,
            notice_due: n == 30 || n == 20,
            last_try_at: u64::from(n) + 5,
        }
    }

    #[test]
    fn groups_come_back_as_they_were_stored() {
        let store = store();
        assert!(store.insert(&group(9)).unwrap());
        assert!(store.insert(&group(1)).unwrap());
        assert_eq!(store.get(&[9; 16]).unwrap(), Some(group(9)));
        assert_eq!(store.list().unwrap(), [group(9), group(1)]);
        assert_eq!(store.get(&[8; 16]).unwrap(), None);
    }

    #[test]
    fn every_state_is_stored() {
        let store = store();
        store.insert(&group(1)).unwrap();
        for state in GroupState::ALL {
            store.update(&[1; 16], |g| g.state = state).unwrap();
            assert_eq!(store.get(&[1; 16]).unwrap().unwrap().state, state);
        }
    }

    #[test]
    fn insert_does_not_replace_a_group() {
        let store = store();
        store.insert(&group(1)).unwrap();
        let mut other = group(1);
        other.name = "Other".to_string();
        other.members.clear();
        assert!(!store.insert(&other).unwrap());
        assert_eq!(store.get(&[1; 16]).unwrap(), Some(group(1)));
    }

    #[test]
    fn update_replaces_the_group_and_its_members_only() {
        let store = store();
        store.insert(&group(1)).unwrap();
        store.insert(&group(2)).unwrap();
        let mut expected = group(1);
        expected.name = "Lunch".to_string();
        expected.version = 5;
        expected.state = GroupState::Closed;
        expected.changed_at = 50;
        expected.ack_due = false;
        expected.ask_due = true;
        expected.last_ask_at = 60;
        expected.members = vec![member(40, false)];
        let answer = store
            .update(&[1; 16], |g| {
                *g = expected.clone();
                "done"
            })
            .unwrap();
        assert_eq!(answer, Some("done"));
        assert_eq!(store.list().unwrap(), [expected, group(2)]);
        assert_eq!(store.update(&[7; 16], |_| ()).unwrap(), None);
    }

    #[test]
    fn only_an_ended_group_at_the_same_version_is_deleted() {
        let store = store();
        let mut ended = group(1);
        ended.members.clear();
        store.insert(&ended).unwrap();
        store.insert(&group(2)).unwrap();
        store.delete_ended(&[1; 16], ended.version + 1).unwrap();
        store.delete_ended(&[2; 16], group(2).version).unwrap();
        assert_eq!(store.list().unwrap().len(), 2);
        store.delete_ended(&[1; 16], ended.version).unwrap();
        assert_eq!(store.list().unwrap(), [group(2)]);
    }

    /// Two members with one key cannot be stored, and a write that fails
    /// must not leave half a group behind.
    #[test]
    fn a_failed_update_changes_nothing() {
        let store = store();
        store.insert(&group(1)).unwrap();
        let failed = store.update(&[1; 16], |g| {
            g.version = 99;
            g.members = vec![member(30, true), member(30, true)];
        });
        assert!(failed.is_err());
        assert_eq!(store.get(&[1; 16]).unwrap(), Some(group(1)));
    }

    fn message(n: u8, arrived_at: u64) -> StoredMessage {
        StoredMessage {
            group_id: [1; 16],
            sender_spk: [n; 32],
            message_id: [n + 1; 16],
            version: u64::from(n) + 2,
            copy_id: [n + 3; 16],
            sent_at: u64::from(n) + 4,
            arrived_at,
            sender: (n == 5).then(|| "ana@node.example".to_string()),
            // Empty is a text too, and not the same as taken.
            body: vec![n; usize::from(n % 4)],
        }
    }

    #[test]
    fn a_message_is_handed_out_once() {
        let store = store();
        let (a, b) = (message(8, 100), message(5, 90));
        store.keep_message(&a).unwrap();
        store.keep_message(&b).unwrap();
        // Another copy of the first.
        let mut again = a.clone();
        again.body = b"changed".to_vec();
        store.keep_message(&again).unwrap();
        let waiting = [a.clone(), b.clone()];
        assert_eq!(store.waiting_messages().unwrap(), waiting);
        assert_eq!(store.count_waiting_messages(None).unwrap(), 2);

        assert_eq!(store.take_messages([&a], &[], 0, 0, 0).unwrap(), [true]);
        assert_eq!(store.waiting_messages().unwrap(), [b]);
        // Two checks for mail at once both saw it waiting.
        assert_eq!(
            store.take_messages(&waiting, &[], 0, 0, 0).unwrap(),
            [false, true]
        );
        store.keep_message(&again).unwrap();
        assert_eq!(store.waiting_messages().unwrap(), []);
        assert_eq!(store.count_waiting_messages(None).unwrap(), 0);
    }

    #[test]
    fn the_same_message_id_from_two_people_is_two_messages() {
        let store = store();
        let a = message(8, 100);
        let b = StoredMessage {
            sender_spk: [9; 32],
            ..a.clone()
        };
        let c = StoredMessage {
            group_id: [2; 16],
            ..a.clone()
        };
        for m in [&a, &b, &c] {
            store.keep_message(m).unwrap();
        }
        assert_eq!(store.waiting_messages().unwrap(), [a, b.clone(), c.clone()]);
        store.take_messages([&b], &[], 0, 0, 0).unwrap();
        store.drop_waiting_messages(&[1; 16]).unwrap();
        assert_eq!(store.waiting_messages().unwrap(), [c]);
    }

    #[test]
    fn unwanted_messages_are_deleted_and_not_remembered() {
        let store = store();
        let (a, mut b) = (message(8, 100), message(5, 100));
        b.sender_spk = a.sender_spk;
        store.keep_message(&a).unwrap();
        store.keep_message(&b).unwrap();
        store
            .take_messages([], std::slice::from_ref(&a), 0, 0, 0)
            .unwrap();
        assert_eq!(store.waiting_messages().unwrap().len(), 1);
        store.keep_message(&a).unwrap();
        assert_eq!(store.waiting_messages().unwrap(), [b, a]);
    }

    #[test]
    fn known_groups_are_counted_apart() {
        let store = store();
        assert!(store.insert(&group(1)).unwrap());
        for (n, id) in [(1, 1), (2, 2), (3, 2), (4, 3)] {
            let mut m = message(n, 100);
            m.group_id = [id; 16];
            store.keep_message(&m).unwrap();
        }
        let count = |id: Option<[u8; 16]>| store.count_waiting_messages(id.as_ref()).unwrap();
        assert_eq!(count(None), 3);
        assert_eq!(count(Some([1; 16])), 1);
        assert_eq!(count(Some([2; 16])), 2);
    }

    #[test]
    fn waiting_and_taken_messages_expire_apart() {
        let store = store();
        let remembered = |m: &StoredMessage| {
            let before = store.count_waiting_messages(None).unwrap();
            store.keep_message(m).unwrap();
            store.count_waiting_messages(None).unwrap() == before
        };
        let (a, b, c, d) = (
            message(1, 99),
            message(2, 100),
            message(3, 1),
            message(4, 1),
        );
        for m in [&a, &b, &c, &d] {
            store.keep_message(m).unwrap();
        }
        // These count from when they were handed out.
        store.take_messages([&c], &[], 49, 0, 0).unwrap();
        store.take_messages([&d], &[], 50, 100, 50).unwrap();
        assert_eq!(store.waiting_messages().unwrap(), [b]);
        assert!(remembered(&d));
        assert!(!remembered(&c));
        assert!(!remembered(&a));
    }
}
