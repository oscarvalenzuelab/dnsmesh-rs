//! Group chat wire format: the tag a group copy carries in its encrypted
//! header, and the member list.
//!
//! A group message is one ordinary encrypted message per person. What makes
//! it a group message is a [`GroupTag`] inside the encrypted part, so nothing
//! that is published says which messages belong together. See
//! [`crate::envelope`] for where the tag sits.

use std::collections::HashSet;

use sha2::{Digest, Sha256};

use crate::envelope::canonicalize_address;

/// Most people in one group, including the one who made it.
pub const MAX_GROUP_MEMBERS: usize = 20;

/// Longest group name, in characters.
pub const MAX_GROUP_NAME_CHARS: usize = 64;

/// Highest list version. Every JSON reader holds integers up to here exactly.
pub const MAX_GROUP_VERSION: u64 = (1 << 53) - 1;

const LIST_FORMAT: u8 = 1;
const GROUP_ID_DOMAIN: &[u8] = b"dnsmesh-group-v1";

/// What a group copy is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupKind {
    /// Text written by a person.
    Message,
    /// The member list, sent by the person who runs the group.
    List,
    /// "I have this version of the list."
    Ack,
    /// "Send me the list."
    Ask,
    /// "I left."
    Leave,
}

impl GroupKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Message => "msg",
            Self::List => "list",
            Self::Ack => "ack",
            Self::Ask => "ask",
            Self::Leave => "leave",
        }
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        [Self::Message, Self::List, Self::Ack, Self::Ask, Self::Leave]
            .into_iter()
            .find(|kind| kind.as_str() == text)
    }
}

/// The group part of an encrypted header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupTag {
    pub group_id: [u8; 16],
    pub kind: GroupKind,
    /// Version of the member list the sender has.
    pub version: u64,
    /// The same in every copy of one group message.
    pub message_id: [u8; 16],
}

/// One person in a [`MemberList`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedMember {
    /// Canonical `user@host`.
    pub address: String,
    pub x25519_pk: [u8; 32],
    pub ed25519_spk: [u8; 32],
    /// List version this person was added in.
    pub since: u64,
}

/// Who is in a group.
///
/// Without members the group is over for the reader. Such a list has no name
/// either, since somebody who was removed has no business knowing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberList {
    /// Random number behind the group id. See [`group_id`].
    pub nonce: [u8; 16],
    pub name: String,
    pub members: Vec<ListedMember>,
}

/// Id of the group that `owner_spk` made with `nonce`.
///
/// The id is tied to the key, so only that key can sign lists for it.
#[must_use]
pub fn group_id(owner_spk: &[u8; 32], nonce: &[u8; 16]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(GROUP_ID_DOMAIN);
    hasher.update(owner_spk);
    hasher.update(nonce);
    let digest = hasher.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id
}

/// A group name without surrounding space, or `None` if it is empty, longer
/// than [`MAX_GROUP_NAME_CHARS`] or holds control characters.
#[must_use]
pub fn clean_group_name(name: &str) -> Option<String> {
    let name = name.trim();
    if name.is_empty()
        || name.chars().count() > MAX_GROUP_NAME_CHARS
        || name.chars().any(char::is_control)
    {
        return None;
    }
    Some(name.to_string())
}

impl MemberList {
    fn is_valid(&self) -> bool {
        let mut addresses = HashSet::new();
        let mut keys = HashSet::new();
        let name_fits = if self.members.is_empty() {
            self.name.is_empty()
        } else {
            clean_group_name(&self.name).as_deref() == Some(self.name.as_str())
        };
        name_fits
            && self.members.len() <= MAX_GROUP_MEMBERS
            && self.members.iter().all(|m| {
                canonicalize_address(&m.address).as_deref() == Some(m.address.as_str())
                    && m.since <= MAX_GROUP_VERSION
                    && addresses.insert(m.address.as_str())
                    && keys.insert(m.ed25519_spk)
            })
    }

    /// Wire form: format byte, nonce, name, member count, then per member
    /// both keys, `since` and the address. Text has a two-byte length in
    /// front. Numbers are big-endian.
    ///
    /// `None` if the list breaks a rule [`Self::from_bytes`] would refuse.
    #[must_use]
    pub fn to_bytes(&self) -> Option<Vec<u8>> {
        if !self.is_valid() {
            return None;
        }
        let mut out = vec![LIST_FORMAT];
        out.extend_from_slice(&self.nonce);
        push_text(&mut out, &self.name)?;
        out.push(u8::try_from(self.members.len()).ok()?);
        for member in &self.members {
            out.extend_from_slice(&member.x25519_pk);
            out.extend_from_slice(&member.ed25519_spk);
            out.extend_from_slice(&member.since.to_be_bytes());
            push_text(&mut out, &member.address)?;
        }
        Some(out)
    }

    /// Read the wire form. `None` unless every byte is accounted for, the
    /// name and addresses are canonical, and nobody is in the list twice.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut rest = bytes;
        if take::<1>(&mut rest)? != [LIST_FORMAT] {
            return None;
        }
        let nonce = take::<16>(&mut rest)?;
        let name = take_text(&mut rest)?;
        let [count] = take::<1>(&mut rest)?;
        let mut members = Vec::new();
        for _ in 0..count {
            members.push(ListedMember {
                x25519_pk: take(&mut rest)?,
                ed25519_spk: take(&mut rest)?,
                since: u64::from_be_bytes(take(&mut rest)?),
                address: take_text(&mut rest)?,
            });
        }
        let list = Self {
            nonce,
            name,
            members,
        };
        (rest.is_empty() && list.is_valid()).then_some(list)
    }
}

fn push_text(out: &mut Vec<u8>, text: &str) -> Option<()> {
    out.extend_from_slice(&u16::try_from(text.len()).ok()?.to_be_bytes());
    out.extend_from_slice(text.as_bytes());
    Some(())
}

fn take<const N: usize>(rest: &mut &[u8]) -> Option<[u8; N]> {
    let (head, tail) = rest.split_first_chunk::<N>()?;
    *rest = tail;
    Some(*head)
}

fn take_text(rest: &mut &[u8]) -> Option<String> {
    let len = usize::from(u16::from_be_bytes(take(rest)?));
    let (head, tail) = rest.split_at_checked(len)?;
    *rest = tail;
    String::from_utf8(head.to_vec()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(n: u8) -> ListedMember {
        ListedMember {
            address: format!("user{n}@node.example"),
            x25519_pk: [n; 32],
            ed25519_spk: [n + 100; 32],
            since: u64::from(n) + 1,
        }
    }

    fn list(people: u8) -> MemberList {
        MemberList {
            nonce: [7; 16],
            name: "Ana 🎉".to_string(),
            members: (0..people).map(member).collect(),
        }
    }

    #[test]
    fn full_and_empty_lists_round_trip() {
        for people in [0, 1, 20] {
            let mut list = list(people);
            if people == 0 {
                assert_eq!(list.to_bytes(), None, "no members, so no name");
                list.name.clear();
            }
            let bytes = list.to_bytes().unwrap();
            assert_eq!(MemberList::from_bytes(&bytes), Some(list));
        }
        // The longest name is 256 bytes when every character takes four.
        let mut long = list(1);
        long.name = "🎉".repeat(64);
        let bytes = long.to_bytes().unwrap();
        assert_eq!(MemberList::from_bytes(&bytes), Some(long));
    }

    #[test]
    fn list_layout_is_fixed() {
        let mut list = list(1);
        list.name = "ab".to_string();
        let mut expected = vec![1];
        expected.extend([7; 16]);
        expected.extend([0, 2, b'a', b'b', 1]);
        expected.extend([0; 32]);
        expected.extend([100; 32]);
        expected.extend([0, 0, 0, 0, 0, 0, 0, 1]);
        expected.extend([0, 18]);
        expected.extend(b"user0@node.example");
        assert_eq!(list.to_bytes(), Some(expected));
    }

    #[test]
    fn cut_off_or_padded_lists_are_refused() {
        let bytes = list(2).to_bytes().unwrap();
        for len in 0..bytes.len() {
            assert_eq!(MemberList::from_bytes(&bytes[..len]), None, "{len} bytes");
        }
        let mut padded = bytes.clone();
        padded.push(0);
        assert_eq!(MemberList::from_bytes(&padded), None);
        let mut other_format = bytes;
        other_format[0] = 2;
        assert_eq!(MemberList::from_bytes(&other_format), None);
    }

    /// Both directions have to refuse, because a reader cannot trust the
    /// writer. The bytes are made by editing a good list in place.
    #[test]
    fn bad_lists_are_refused_both_ways() {
        assert_eq!(list(21).to_bytes(), None);

        let mut same_address = list(2);
        same_address.members[1].address = same_address.members[0].address.clone();
        assert_eq!(same_address.to_bytes(), None);

        let mut same_key = list(2);
        same_key.members[1].ed25519_spk = same_key.members[0].ed25519_spk;
        assert_eq!(same_key.to_bytes(), None);

        let mut uppercase = list(1);
        uppercase.members[0].address = "User0@node.example".to_string();
        assert_eq!(uppercase.to_bytes(), None);

        let replace = |from: &[u8], to: &[u8]| {
            let bytes = list(2).to_bytes().unwrap();
            let at = bytes.windows(from.len()).position(|w| w == from).unwrap();
            let mut edited = bytes;
            edited[at..at + to.len()].copy_from_slice(to);
            edited
        };
        assert!(MemberList::from_bytes(&replace(b"user1", b"user1")).is_some());
        assert_eq!(MemberList::from_bytes(&replace(b"user1", b"user0")), None);
        assert_eq!(MemberList::from_bytes(&replace(b"user1", b"User1")), None);
        assert_eq!(
            MemberList::from_bytes(&replace(&[101; 32], &[100; 32])),
            None
        );
        assert_eq!(MemberList::from_bytes(&replace(b"Ana", b"A\na")), None);

        // 21 members, each well formed.
        let mut bytes = list(20).to_bytes().unwrap();
        let count_at = 1 + 16 + 2 + "Ana 🎉".len();
        assert_eq!(bytes[count_at], 20);
        bytes[count_at] = 21;
        let extra = member(20);
        bytes.extend(extra.x25519_pk);
        bytes.extend(extra.ed25519_spk);
        bytes.extend(extra.since.to_be_bytes());
        bytes.extend([0, 19]);
        bytes.extend(extra.address.as_bytes());
        assert_eq!(MemberList::from_bytes(&bytes), None);
    }

    #[test]
    fn names_are_trimmed_and_bounded() {
        assert_eq!(clean_group_name("  Ana 🎉 ").as_deref(), Some("Ana 🎉"));
        assert_eq!(clean_group_name(&"é".repeat(64)), Some("é".repeat(64)));
        for bad in ["", "   ", "a\nb", &"a".repeat(65)] {
            assert_eq!(clean_group_name(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn id_depends_on_key_and_nonce() {
        let id = group_id(&[1; 32], &[2; 16]);
        assert_eq!(id, group_id(&[1; 32], &[2; 16]));
        assert_ne!(id, group_id(&[3; 32], &[2; 16]));
        assert_ne!(id, group_id(&[1; 32], &[3; 16]));
    }
}
