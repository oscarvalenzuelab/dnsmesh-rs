use std::sync::Arc;

use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use dnsmesh_net::{DnsRecordReader, DnsRecordWriter, InMemoryDnsStore, NetError};
use parking_lot::Mutex;

use super::*;
use crate::addressing::hash12;
use crate::client::DmpClientConfig;
use crate::receive::InboxMessage;

const ZONE: &str = "mesh.local";

/// The in-memory server, with writes and lookups that can be made to fail.
#[derive(Default)]
struct Server {
    store: InMemoryDnsStore,
    /// Writes to names holding this text fail.
    refuse: Mutex<Option<String>>,
    /// Everything that was published, as name and value.
    log: Mutex<Vec<(String, String)>>,
    /// Lookups of names holding this text find nothing.
    hide: Mutex<Option<String>>,
    writes: Mutex<usize>,
}

#[async_trait]
impl DnsRecordWriter for Server {
    async fn publish_txt_record(
        &self,
        name: &str,
        value: &str,
        ttl: u32,
    ) -> Result<bool, NetError> {
        *self.writes.lock() += 1;
        if self
            .refuse
            .lock()
            .as_ref()
            .is_some_and(|t| name.contains(t))
        {
            return Err(NetError::InvalidConfig("server is down".to_string()));
        }
        self.log.lock().push((name.to_string(), value.to_string()));
        self.store.publish_txt_record(name, value, ttl).await
    }

    async fn delete_txt_record(&self, name: &str, value: Option<&str>) -> Result<bool, NetError> {
        self.store.delete_txt_record(name, value).await
    }
}

#[async_trait]
impl DnsRecordReader for Server {
    async fn query_txt_record(&self, name: &str) -> Result<Option<Vec<String>>, NetError> {
        // As real resolvers do.
        if name.len() > 253 {
            return Err(NetError::InvalidConfig("name is too long".to_string()));
        }
        if self.hide.lock().as_ref().is_some_and(|t| name.contains(t)) {
            return Ok(None);
        }
        self.store.query_txt_record(name).await
    }
}

async fn person_at(name: &str, zone: &str, server: &Arc<Server>) -> DmpClient {
    let client = DmpClient::new(DmpClientConfig {
        username: name.to_string(),
        passphrase: format!("passphrase-for-{name}"),
        domain: zone.to_string(),
        kdf_salt: Some(format!("{name:.<16}").into_bytes()),
        db_path: None,
        writer: server.clone(),
        reader: server.clone(),
        rotation_chain_enabled: false,
    })
    .await
    .unwrap();
    client.publish_identity(false).await.unwrap();
    client.refresh_prekeys(20, 86_400).await.unwrap();
    client
}

async fn person(name: &str, server: &Arc<Server>) -> DmpClient {
    person_at(name, ZONE, server).await
}

async fn pin(who: &DmpClient, whom: &DmpClient) {
    let address = format!("{}@{}", whom.username, whom.domain);
    let contact = who.fetch_identity(&address).await.unwrap();
    who.add_contact(contact).await.unwrap();
}

/// Send what is due and expect it all to arrive.
async fn sync(who: &DmpClient) {
    assert_eq!(who.sync_groups(&[]).await.unwrap(), []);
}

async fn check(who: &DmpClient) -> Vec<InboxMessage> {
    who.receive_messages().await.unwrap()
}

/// Everyone sends, then everyone checks for mail, until nothing is left.
async fn settle(people: &[&DmpClient]) {
    for _ in 0..4 {
        for person in people {
            sync(person).await;
        }
        for person in people {
            check(person).await;
        }
    }
    // Some of it may have to wait, but nothing may go around in circles.
    let server_writes = |who: &DmpClient| who.group_errands(unix_now()).unwrap().len();
    for person in people {
        assert_eq!(server_writes(person), 0, "{}", person.username);
    }
}

fn names(group: &Group) -> Vec<&str> {
    group
        .members
        .iter()
        .map(|m| m.address.split('@').next().unwrap())
        .collect()
}

fn only_group(who: &DmpClient) -> Group {
    let mut groups = who.groups().unwrap();
    assert_eq!(groups.len(), 1, "{}", who.username);
    groups.pop().unwrap()
}

/// Let `seconds` pass for one group, as far as its stored times go.
fn age(who: &DmpClient, id: &[u8; 16], seconds: u64) {
    who.group_store
        .update(id, |g| {
            g.changed_at -= seconds;
            g.last_ask_at = g.last_ask_at.saturating_sub(seconds);
            for m in &mut g.members {
                m.added_at -= seconds;
                m.last_try_at = m.last_try_at.saturating_sub(seconds);
            }
        })
        .unwrap()
        .unwrap();
}

/// Send `body` as a group message of `kind`, whatever the rules say.
async fn send_raw(
    from: &DmpClient,
    to: &DmpClient,
    id: &[u8; 16],
    version: u64,
    kind: GroupKind,
    body: &[u8],
) {
    let payload = from.wrap_for_group(id, version, kind, body).unwrap();
    let to = from
        .fetch_identity(&format!("{}@{}", to.username, to.domain))
        .await
        .unwrap();
    from.publish_group_copy(&to, &payload, &[]).await.unwrap();
}

/// A list as `owner` would send it now.
fn current_list(owner: &DmpClient, id: &[u8; 16]) -> Vec<u8> {
    let group = owner.group_store.get(id).unwrap().unwrap();
    list_of(&group).to_bytes().unwrap()
}

/// Ana's group with bob and kim. Everyone knows everyone.
async fn friends(server: &Arc<Server>) -> (DmpClient, DmpClient, DmpClient, [u8; 16]) {
    let ana = person("ana", server).await;
    let bob = person("bob", server).await;
    let kim = person("kim", server).await;
    for (a, b) in [
        (&ana, &bob),
        (&ana, &kim),
        (&bob, &ana),
        (&bob, &kim),
        (&kim, &ana),
        (&kim, &bob),
    ] {
        pin(a, b).await;
    }
    let id = ana
        .create_group(" Dinner 🎉 ", &["bob", "kim@mesh.local"])
        .unwrap()
        .id;
    settle(&[&ana, &bob, &kim]).await;
    (ana, bob, kim, id)
}

#[tokio::test(start_paused = true)]
async fn a_contact_s_group_is_joined_at_once() {
    let server = Arc::new(Server::default());
    let (ana, bob, kim, id) = friends(&server).await;

    let group = only_group(&ana);
    assert_eq!(group.name, "Dinner 🎉");
    assert!(group.owned);
    assert_eq!(names(&group), ["ana", "bob", "kim"]);
    let joined: Vec<_> = group.members.iter().map(|m| m.joined).collect();
    assert_eq!(joined, [None, Some(true), Some(true)]);

    for friend in [&bob, &kim] {
        let group = only_group(friend);
        assert_eq!((group.id, group.version), (id, 1));
        assert_eq!(group.state, GroupState::Joined);
        assert_eq!(group.owner, "ana@mesh.local");
        assert!(!group.owned);
        assert_eq!(names(&group), ["ana", "bob", "kim"]);
        assert!(group.members.iter().all(|m| m.joined.is_none()));
        assert!(friend.list_intros().await.unwrap().is_empty());
    }
    // Nothing is left to say.
    let writes = *server.writes.lock();
    sync(&ana).await;
    sync(&bob).await;
    assert_eq!(*server.writes.lock(), writes);
}

#[tokio::test(start_paused = true)]
async fn a_stranger_s_group_waits_for_an_answer() {
    for has_contact in [false, true] {
        let server = Arc::new(Server::default());
        let ana = person("ana", &server).await;
        let bob = person("bob", &server).await;
        pin(&ana, &bob).await;
        if has_contact {
            let kim = person("kim", &server).await;
            pin(&bob, &kim).await;
        }
        let id = ana.create_group("Club", &["bob"]).unwrap().id;
        sync(&ana).await;
        assert_eq!(check(&bob).await, []);
        assert_eq!(only_group(&bob).state, GroupState::Invited);

        // Nothing is said before bob chooses, and the list can still change.
        sync(&bob).await;
        check(&ana).await;
        assert_eq!(only_group(&ana).members[1].joined, Some(false));
        ana.rename_group(&id, "Book club").unwrap();
        sync(&ana).await;
        check(&bob).await;
        assert_eq!(only_group(&bob).name, "Book club");

        assert_eq!(bob.join_group(&id).unwrap().state, GroupState::Joined);
        sync(&bob).await;
        check(&ana).await;
        assert_eq!(only_group(&ana).members[1].joined, Some(true));
        assert!(bob.ignore_group(&id).is_err(), "already joined");
    }
}

#[tokio::test(start_paused = true)]
async fn an_ignored_invite_stays_away_until_we_are_added_again() {
    let server = Arc::new(Server::default());
    let ana = person("ana", &server).await;
    let bob = person("bob", &server).await;
    let kim = person("kim", &server).await;
    pin(&ana, &bob).await;
    pin(&ana, &kim).await;
    let id = ana.create_group("Club", &["bob", "kim"]).unwrap().id;
    sync(&ana).await;
    check(&bob).await;
    bob.ignore_group(&id).unwrap();
    assert_eq!(bob.groups().unwrap(), []);
    ana.rename_group(&id, "Other").unwrap();
    settle(&[&ana, &bob]).await;
    assert_eq!(bob.groups().unwrap(), []);
    assert!(bob.join_group(&id).is_err());
    assert_eq!(only_group(&ana).members[1].joined, Some(false));

    ana.remove_group_member(&id, "bob@mesh.local").unwrap();
    ana.add_group_members(&id, &["bob"]).unwrap();
    settle(&[&ana, &bob]).await;
    assert_eq!(only_group(&bob).state, GroupState::Invited);
}

#[tokio::test(start_paused = true)]
async fn an_invite_that_is_taken_back_disappears() {
    let server = Arc::new(Server::default());
    let ana = person("ana", &server).await;
    let bob = person("bob", &server).await;
    pin(&ana, &bob).await;
    let id = ana.create_group("Club", &["bob"]).unwrap().id;
    sync(&ana).await;
    let old = current_list(&ana, &id);
    check(&bob).await;
    ana.close_group(&id).unwrap();
    sync(&ana).await;
    check(&bob).await;
    assert_eq!(bob.groups().unwrap(), []);
    // The first list, arriving late.
    send_raw(&ana, &bob, &id, 1, GroupKind::List, &old).await;
    check(&bob).await;
    assert_eq!(bob.groups().unwrap(), []);
}

#[tokio::test(start_paused = true)]
async fn an_owner_we_cannot_look_up_is_tried_again() {
    let server = Arc::new(Server::default());
    let ana = person("ana", &server).await;
    let bob = person("bob", &server).await;
    pin(&ana, &bob).await;
    ana.create_group("Club", &["bob"]).unwrap();
    sync(&ana).await;
    *server.hide.lock() = Some("id-".to_string());
    check(&bob).await;
    check(&bob).await;
    assert_eq!(bob.groups().unwrap(), []);
    *server.hide.lock() = None;
    check(&bob).await;
    assert_eq!(only_group(&bob).state, GroupState::Invited);
}

#[tokio::test(start_paused = true)]
async fn an_owner_cannot_use_somebody_else_s_address() {
    let server = Arc::new(Server::default());
    let eve = person("eve", &server).await;
    let ana = person("ana", &server).await;
    let bob = person("bob", &server).await;
    pin(&eve, &bob).await;
    let id = eve.create_group("Club", &["bob"]).unwrap().id;
    let group = eve.group_store.get(&id).unwrap().unwrap();
    let mut list = list_of(&group);
    list.members[0].address = "ana@mesh.local".to_string();
    let forged = list.to_bytes().unwrap();
    send_raw(&eve, &bob, &id, 1, GroupKind::List, &forged).await;
    check(&bob).await;
    assert_eq!(bob.groups().unwrap(), []);
    // Also once the group is known under the right address.
    sync(&eve).await;
    check(&bob).await;
    assert_eq!(only_group(&bob).owner, "eve@mesh.local");
    send_raw(&eve, &bob, &id, 2, GroupKind::List, &forged).await;
    check(&bob).await;
    assert_eq!(only_group(&bob).owner, "eve@mesh.local");
    drop(ana);
}

#[tokio::test(start_paused = true)]
async fn only_the_owner_s_newest_list_counts() {
    let server = Arc::new(Server::default());
    let (ana, bob, kim, id) = friends(&server).await;
    let old = current_list(&ana, &id);

    // A member signs a list with a new name.
    let mut forged = list_of(&kim.group_store.get(&id).unwrap().unwrap());
    forged.name = "Mine now".to_string();
    let forged = forged.to_bytes().unwrap();
    send_raw(&kim, &bob, &id, 9, GroupKind::List, &forged).await;
    send_raw(&kim, &bob, &id, 9, GroupKind::List, b"garbage").await;
    check(&bob).await;
    assert_eq!(only_group(&bob).name, "Dinner 🎉");

    ana.rename_group(&id, "Lunch").unwrap();
    sync(&ana).await;
    check(&bob).await;
    send_raw(&ana, &bob, &id, 1, GroupKind::List, &old).await;
    check(&bob).await;
    let group = only_group(&bob);
    assert_eq!((group.name.as_str(), group.version), ("Lunch", 2));
}

#[tokio::test(start_paused = true)]
async fn a_list_that_comes_twice_counts_once() {
    let server = Arc::new(Server::default());
    let ana = person("ana", &server).await;
    let bob = person_at("bob", "other.zone", &server).await;
    pin(&ana, &bob).await;
    let id = ana.create_group("Club", &["bob@other.zone"]).unwrap().id;
    // Bob never looks at ana's server, so only the claim reaches him.
    assert_eq!(ana.sync_groups(&["other.zone"]).await.unwrap(), []);
    check(&bob).await;
    assert_eq!(bob.groups().unwrap(), []);
    assert_eq!(bob.receive_via_claim("other.zone").await.unwrap(), []);
    assert_eq!(only_group(&bob).state, GroupState::Invited);
    bob.join_group(&id).unwrap();
    sync(&bob).await;
    // Now he does look there and meets the same record again.
    check(&bob).await;
    bob.receive_via_claim("other.zone").await.unwrap();
    assert_eq!(only_group(&bob).version, 1);
    let writes = *server.writes.lock();
    sync(&bob).await;
    assert_eq!(*server.writes.lock(), writes, "answered once");
    check(&ana).await;
    assert_eq!(only_group(&ana).members[1].joined, Some(true));
}

#[tokio::test(start_paused = true)]
async fn a_missed_change_is_asked_for() {
    let server = Arc::new(Server::default());
    let (ana, bob, kim, id) = friends(&server).await;
    let lost = format!("mb-{}", hash12(&bob.user_id()));
    ana.rename_group(&id, "Lunch").unwrap();
    *server.refuse.lock() = Some(lost);
    let failed = ana.sync_groups(&[]).await.unwrap();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].address, "bob@mesh.local");
    *server.refuse.lock() = None;
    // As far as ana knows, bob got it.
    ana.group_store
        .update(&id, |g| {
            let row = find_mut(g, &bob.my_spk()).unwrap();
            row.notice_due = false;
        })
        .unwrap();
    check(&kim).await;

    // Bob has version 1 and hears of version 2 from kim. Ana is not told,
    // so only bob's question can make her send the list.
    send_raw(&kim, &bob, &id, 2, GroupKind::Leave, &[]).await;
    check(&bob).await;
    assert_eq!(only_group(&bob).version, 1);
    sync(&bob).await;
    age(&ana, &id, RETRY_SECONDS);
    sync(&ana).await;
    check(&bob).await;
    assert_eq!(only_group(&bob).version, 1);
    check(&ana).await;
    sync(&ana).await;
    check(&bob).await;
    assert_eq!(only_group(&bob).name, "Lunch");

    // A second hint within the hour does not make him ask again.
    sync(&bob).await;
    let asks = || bob.group_store.get(&id).unwrap().unwrap().ask_due;
    send_raw(&kim, &bob, &id, 50, GroupKind::Leave, &[]).await;
    check(&bob).await;
    assert!(!asks());
    age(&bob, &id, REMIND_SECONDS);
    send_raw(&kim, &bob, &id, 50, GroupKind::Leave, &[]).await;
    check(&bob).await;
    assert!(asks());
}

/// Everyone lives somewhere else, and bob has no contacts. After the first
/// list, which comes with a claim, he finds the rest by himself.
#[tokio::test(start_paused = true)]
async fn group_mail_is_read_from_the_servers_of_its_members() {
    let server = Arc::new(Server::default());
    let ana = person_at("ana", "a.zone", &server).await;
    let bob = person_at("bob", "b.zone", &server).await;
    let kim = person_at("kim", "c.zone", &server).await;
    pin(&ana, &bob).await;
    pin(&ana, &kim).await;
    let id = ana
        .create_group("Club", &["bob@b.zone", "kim@c.zone"])
        .unwrap()
        .id;
    ana.sync_groups(&["b.zone", "c.zone"]).await.unwrap();
    bob.receive_via_claim("b.zone").await.unwrap();
    kim.receive_via_claim("c.zone").await.unwrap();
    ana.rename_group(&id, "Book club").unwrap();
    sync(&ana).await;
    check(&bob).await;
    assert_eq!(only_group(&bob).name, "Book club", "while invited");
    bob.join_group(&id).unwrap();
    kim.join_group(&id).unwrap();
    settle(&[&ana, &bob, &kim]).await;
    kim.leave_group(&id).unwrap();
    sync(&kim).await;
    check(&bob).await;
    assert!(only_group(&bob).members[2].has_left, "from kim's server");

    // Those who answered find us without claims.
    settle(&[&ana, &bob, &kim]).await;
    let claims = || {
        let names = server.store.list_names();
        names.iter().filter(|n| n.starts_with("claim-")).count()
    };
    let before = claims();
    assert!(before > 0);
    ana.rename_group(&id, "Club").unwrap();
    ana.sync_groups(&["b.zone", "c.zone"]).await.unwrap();
    assert_eq!(claims(), before);
    check(&bob).await;
    assert_eq!(only_group(&bob).name, "Club");
}

#[tokio::test(start_paused = true)]
async fn two_syncs_at_once_send_everything_once() {
    let server = Arc::new(Server::default());
    let (ana, bob, _kim, id) = friends(&server).await;
    ana.rename_group(&id, "Lunch").unwrap();
    let (a, b) = tokio::join!(ana.sync_groups(&[]), ana.sync_groups(&[]));
    a.unwrap();
    b.unwrap();
    let mailbox = format!("mb-{}", hash12(&bob.user_id()));
    let mut lists = 0;
    for name in server.store.list_names() {
        if name.contains(&mailbox) {
            let records = server.query_txt_record(&name).await.unwrap().unwrap();
            lists += records.len();
        }
    }
    // The first list and the new one.
    assert_eq!(lists, 2);
}

#[tokio::test(start_paused = true)]
async fn a_removed_person_is_told_once_and_gets_nothing_more() {
    let server = Arc::new(Server::default());
    let (ana, bob, kim, id) = friends(&server).await;
    ana.remove_group_member(&id, "Bob@mesh.local").unwrap();
    assert_eq!(names(&only_group(&ana)), ["ana", "kim"]);
    settle(&[&ana, &bob, &kim]).await;
    assert_eq!(names(&only_group(&kim)), ["ana", "kim"]);
    let group = only_group(&bob);
    assert_eq!(group.state, GroupState::Closed);
    assert_eq!(
        names(&group),
        ["ana", "bob", "kim"],
        "history stays readable"
    );

    // He knows, so he is forgotten. Asking again gets no list.
    let stored = ana.group_store.get(&id).unwrap().unwrap();
    assert!(find(&stored, &bob.my_spk()).is_none());
    ana.rename_group(&id, "Without bob").unwrap();
    send_raw(&bob, &ana, &id, 2, GroupKind::Ask, &[]).await;
    settle(&[&ana, &bob, &kim]).await;
    assert_eq!(only_group(&bob).name, "Dinner 🎉");
    assert_eq!(only_group(&kim).name, "Without bob");

    // Ana is his contact, so being added again needs no decision.
    ana.add_group_members(&id, &["bob"]).unwrap();
    settle(&[&ana, &bob, &kim]).await;
    let group = only_group(&bob);
    assert_eq!(group.state, GroupState::Joined);
    assert_eq!(group.name, "Without bob");
    assert_eq!(names(&only_group(&kim)), ["ana", "kim", "bob"]);
}

/// A removed person who asks before their last list arrived gets that one.
#[tokio::test(start_paused = true)]
async fn asking_after_a_removal_gets_the_last_list() {
    let server = Arc::new(Server::default());
    let (ana, bob, _kim, id) = friends(&server).await;
    ana.remove_group_member(&id, "bob@mesh.local").unwrap();
    // The last list is sent, but is lost before bob looks.
    sync(&ana).await;
    let mailbox = format!("mb-{}", hash12(&bob.user_id()));
    for name in server.store.list_names() {
        if name.contains(&mailbox) {
            server.delete_txt_record(&name, None).await.unwrap();
        }
    }
    check(&bob).await;
    assert_eq!(only_group(&bob).state, GroupState::Joined);
    age(&ana, &id, RETRY_SECONDS);
    let writes = *server.writes.lock();
    sync(&ana).await;
    assert_eq!(*server.writes.lock(), writes);
    send_raw(&bob, &ana, &id, 1, GroupKind::Ask, &[]).await;
    check(&ana).await;
    sync(&ana).await;
    check(&bob).await;
    assert_eq!(only_group(&bob).state, GroupState::Closed);
}

#[tokio::test(start_paused = true)]
async fn leaving_takes_us_off_everyone_s_list() {
    let server = Arc::new(Server::default());
    let (ana, bob, kim, id) = friends(&server).await;
    let old = current_list(&ana, &id);
    bob.leave_group(&id).unwrap();
    assert_eq!(only_group(&bob).state, GroupState::Left);
    sync(&bob).await;

    // Kim stops sending to bob before ana's new list says so, and an
    // unrelated change that still has him does not bring him back.
    check(&kim).await;
    assert!(only_group(&kim).members[1].has_left);
    ana.rename_group(&id, "Lunch").unwrap();
    sync(&ana).await;
    check(&kim).await;
    let group = only_group(&kim);
    assert_eq!(group.name, "Lunch");
    assert!(group.members[1].has_left);

    settle(&[&ana, &bob, &kim]).await;
    assert_eq!(names(&only_group(&ana)), ["ana", "kim"]);
    assert_eq!(names(&only_group(&kim)), ["ana", "kim"]);

    // An old list does not pull bob back, and a new one asks him.
    send_raw(&ana, &bob, &id, 9, GroupKind::List, &old).await;
    check(&bob).await;
    assert_eq!(only_group(&bob).state, GroupState::Left);
    ana.group_store.update(&id, |g| g.version = 10).unwrap();
    ana.add_group_members(&id, &["bob"]).unwrap();
    settle(&[&ana, &bob, &kim]).await;
    assert_eq!(only_group(&bob).state, GroupState::Invited);

    // His old goodbye, arriving late, does not throw him out again.
    bob.join_group(&id).unwrap();
    send_raw(&bob, &ana, &id, 1, GroupKind::Leave, &[]).await;
    send_raw(&bob, &kim, &id, 1, GroupKind::Leave, &[]).await;
    settle(&[&ana, &bob, &kim]).await;
    assert_eq!(names(&only_group(&ana)), ["ana", "kim", "bob"]);
    assert!(!only_group(&kim).members[2].has_left);
}

/// The goodbye got lost, so the owner goes on sending lists.
#[tokio::test(start_paused = true)]
async fn a_lost_goodbye_is_said_again() {
    let server = Arc::new(Server::default());
    let (ana, bob, kim, id) = friends(&server).await;
    bob.leave_group(&id).unwrap();
    bob.group_store
        .update(&id, |g| {
            for m in &mut g.members {
                m.notice_due = false;
            }
        })
        .unwrap();
    ana.rename_group(&id, "Lunch").unwrap();
    settle(&[&ana, &bob, &kim]).await;
    assert_eq!(names(&only_group(&ana)), ["ana", "kim"]);
    assert_eq!(only_group(&bob).state, GroupState::Left);
}

#[tokio::test(start_paused = true)]
async fn two_people_can_leave_at_the_same_time() {
    let server = Arc::new(Server::default());
    let (ana, bob, kim, id) = friends(&server).await;
    bob.leave_group(&id).unwrap();
    kim.leave_group(&id).unwrap();
    settle(&[&ana, &bob, &kim]).await;
    let group = only_group(&ana);
    assert_eq!(names(&group), ["ana"]);
    assert_eq!(group.version, 3);
    assert_eq!(only_group(&bob).state, GroupState::Left);
    assert_eq!(only_group(&kim).state, GroupState::Left);
}

#[tokio::test(start_paused = true)]
async fn closing_ends_the_group_for_everyone() {
    let server = Arc::new(Server::default());
    let (ana, bob, kim, id) = friends(&server).await;
    ana.close_group(&id).unwrap();
    settle(&[&ana, &bob, &kim]).await;
    for person in [&ana, &bob, &kim] {
        let group = only_group(person);
        assert_eq!(group.state, GroupState::Closed);
        assert_eq!(names(&group), ["ana", "bob", "kim"]);
    }
    let stored = ana.group_store.get(&id).unwrap().unwrap();
    assert!(stored
        .members
        .iter()
        .all(|m| m.acked_version == 2 || m.ed25519_spk == ana.my_spk()));
    // Ana repeats herself only if bob's answer was lost, so he says it again.
    send_raw(&ana, &bob, &id, 2, GroupKind::List, &{
        let mut last = list_of(&stored);
        last.members.clear();
        last.name.clear();
        last.to_bytes().unwrap()
    })
    .await;
    check(&bob).await;
    assert!(bob.group_store.get(&id).unwrap().unwrap().ack_due);
    assert!(ana.rename_group(&id, "No").is_err());
    assert!(ana.close_group(&id).is_err());
    assert!(bob.leave_group(&id).is_err());
}

#[tokio::test(start_paused = true)]
async fn only_the_owner_changes_the_group_and_cannot_leave_it() {
    let server = Arc::new(Server::default());
    let (ana, bob, _kim, id) = friends(&server).await;
    let before = ana.groups().unwrap();
    assert!(bob.rename_group(&id, "x").is_err());
    assert!(bob.add_group_members(&id, &["kim"]).is_err());
    assert!(bob.remove_group_member(&id, "kim@mesh.local").is_err());
    assert!(bob.close_group(&id).is_err());
    assert!(ana.leave_group(&id).is_err());
    assert!(ana.remove_group_member(&id, "ana@mesh.local").is_err());
    assert!(ana.remove_group_member(&id, "eve@mesh.local").is_err());
    assert!(ana.add_group_members(&id, &["bob"]).is_err());
    assert!(ana.add_group_members(&id, &["nobody"]).is_err());
    assert!(ana.rename_group(&id, "  ").is_err());
    assert!(ana.rename_group(&[0; 16], "x").is_err());
    // A refused change leaves no trace.
    assert_eq!(ana.groups().unwrap(), before);
    assert!(ana.create_group("x", &[]).is_err());
    assert!(ana.create_group("x", &["bob", "bob"]).is_err());
    assert!(ana.create_group("", &["bob"]).is_err());
}

#[tokio::test(start_paused = true)]
async fn twenty_people_fit_and_twenty_one_do_not() {
    let server = Arc::new(Server::default());
    let ana = person("ana", &server).await;
    let mut people = Vec::new();
    for n in 1..=20u8 {
        let name = format!("user{n}");
        ana.add_contact(Contact {
            username: name.clone(),
            x25519_pk: [n; 32],
            ed25519_spk: [n; 32],
            domain: ZONE.to_string(),
        })
        .await
        .unwrap();
        people.push(name);
    }
    let people: Vec<&str> = people.iter().map(String::as_str).collect();
    assert!(ana.create_group("Big", &people).is_err());
    let id = ana.create_group("Big", &people[..19]).unwrap().id;
    let refused = ana.add_group_members(&id, &people[19..]).unwrap_err();
    assert!(refused.to_string().contains("at most 20"), "{refused}");
    ana.remove_group_member(&id, "user1@mesh.local").unwrap();
    ana.add_group_members(&id, &people[19..]).unwrap();
    assert_eq!(only_group(&ana).members.len(), 20);
}

#[tokio::test(start_paused = true)]
async fn a_member_whose_keys_differ_from_our_contact_is_marked() {
    let server = Arc::new(Server::default());
    let (ana, bob, kim, id) = friends(&server).await;
    let mut contact = bob.fetch_identity("ana@mesh.local").await.unwrap();
    contact.x25519_pk = [9; 32];
    bob.add_contact(contact).await.unwrap();
    let group = only_group(&bob);
    let conflicts: Vec<_> = group.members.iter().map(|m| m.key_conflict).collect();
    assert_eq!(conflicts, [true, false, false]);

    // Bob's goodbye goes to kim and not to ana.
    bob.leave_group(&id).unwrap();
    settle(&[&ana, &bob, &kim]).await;
    assert!(only_group(&kim).members[1].has_left);
    assert_eq!(names(&only_group(&ana)), ["ana", "bob", "kim"]);
}

#[tokio::test(start_paused = true)]
async fn a_blocked_owner_is_heard_only_about_the_group() {
    let server = Arc::new(Server::default());
    let ana = person("ana", &server).await;
    let bob = person("bob", &server).await;
    pin(&ana, &bob).await;
    let id = ana.create_group("Club", &["bob"]).unwrap().id;
    sync(&ana).await;
    check(&bob).await;
    bob.join_group(&id).unwrap();
    // With no contacts at all, strangers still go to the requests now.
    ana.send_message("bob", b"hi").await.unwrap();
    assert_eq!(check(&bob).await, []);
    let intro = bob.list_intros().await.unwrap().pop().unwrap();
    assert!(bob.block_intro(intro.intro_id, "").await.unwrap());

    assert!(only_group(&bob).members[0].blocked);
    ana.send_message("bob", b"hello?").await.unwrap();
    ana.rename_group(&id, "Book club").unwrap();
    ana.create_group("Another", &["bob"]).unwrap();
    sync(&ana).await;
    assert_eq!(check(&bob).await, []);
    assert!(bob.list_intros().await.unwrap().is_empty());
    assert_eq!(only_group(&bob).name, "Book club");
}

#[tokio::test(start_paused = true)]
async fn one_failing_copy_does_not_stop_the_others() {
    let server = Arc::new(Server::default());
    let (ana, bob, kim, id) = friends(&server).await;
    ana.rename_group(&id, "Lunch").unwrap();
    *server.refuse.lock() = Some(format!("mb-{}", hash12(&bob.user_id())));
    let failed = ana.sync_groups(&[]).await.unwrap();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].group_id, id);
    assert!(failed[0].reason.contains("server is down"), "{failed:?}");
    check(&kim).await;
    assert_eq!(only_group(&kim).name, "Lunch");

    // Not again right away, and then it works.
    *server.refuse.lock() = None;
    let writes = *server.writes.lock();
    sync(&ana).await;
    assert_eq!(*server.writes.lock(), writes);
    age(&ana, &id, RETRY_SECONDS);
    sync(&ana).await;
    check(&bob).await;
    assert_eq!(only_group(&bob).name, "Lunch");
}

#[tokio::test(start_paused = true)]
async fn a_sync_that_was_cut_off_is_finished_by_the_next() {
    let server = Arc::new(Server::default());
    let (ana, bob, kim, id) = friends(&server).await;
    ana.rename_group(&id, "Lunch").unwrap();
    let writes = *server.writes.lock();
    let cut = tokio::time::timeout(std::time::Duration::from_millis(60), ana.sync_groups(&[]));
    assert!(cut.await.is_err());
    assert!(*server.writes.lock() > writes, "it had begun");
    sync(&ana).await;
    for friend in [&bob, &kim] {
        check(friend).await;
        assert_eq!(only_group(friend).name, "Lunch");
    }
}

/// A change made while the previous one is on its way must still go out.
#[tokio::test(start_paused = true)]
async fn a_change_during_a_sync_is_not_forgotten() {
    let server = Arc::new(Server::default());
    let (ana, bob, _kim, id) = friends(&server).await;
    ana.rename_group(&id, "Lunch").unwrap();
    let (synced, renamed) = tokio::join!(ana.sync_groups(&[]), async {
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        ana.rename_group(&id, "Breakfast")
    });
    synced.unwrap();
    renamed.unwrap();
    sync(&ana).await;
    check(&bob).await;
    assert_eq!(only_group(&bob).name, "Breakfast");
}

#[tokio::test(start_paused = true)]
async fn silence_gets_the_list_again_for_a_week() {
    let server = Arc::new(Server::default());
    let ana = person("ana", &server).await;
    let bob = person("bob", &server).await;
    let kim = person("kim", &server).await;
    pin(&ana, &bob).await;
    pin(&ana, &kim).await;
    pin(&kim, &ana).await;
    let id = ana.create_group("Club", &["bob", "kim"]).unwrap().id;
    settle(&[&ana, &kim]).await;

    let mailbox = |who: &DmpClient| format!("mb-{}", hash12(&who.user_id()));
    let mail = |who: &DmpClient| {
        let names = server.store.list_names();
        let mailbox = mailbox(who);
        let server = server.clone();
        async move {
            let mut count = 0;
            for name in names.iter().filter(|n| n.contains(&mailbox)) {
                count += server
                    .query_txt_record(name)
                    .await
                    .unwrap()
                    .map_or(0, |r| r.len());
            }
            count
        }
    };
    assert_eq!((mail(&bob).await, mail(&kim).await), (1, 1));
    sync(&ana).await;
    assert_eq!(mail(&bob).await, 1, "not before a day has passed");
    for day in 1..=9 {
        age(&ana, &id, DAY);
        sync(&ana).await;
        let expected = 1 + day.min(6);
        assert_eq!(mail(&bob).await, expected, "day {day}");
    }
    assert_eq!(mail(&kim).await, 1, "kim answered");
}

#[tokio::test(start_paused = true)]
async fn a_removed_person_who_never_answers_is_forgotten_after_a_week() {
    let server = Arc::new(Server::default());
    let (ana, bob, _kim, id) = friends(&server).await;
    ana.remove_group_member(&id, "bob@mesh.local").unwrap();
    sync(&ana).await;
    let has_bob = || {
        let group = ana.group_store.get(&id).unwrap().unwrap();
        find(&group, &bob.my_spk()).is_some()
    };
    age(&ana, &id, 6 * DAY);
    sync(&ana).await;
    assert!(has_bob());
    age(&ana, &id, DAY);
    sync(&ana).await;
    assert!(!has_bob());
}

/// A message that says it is for a group but has a damaged tag.
#[tokio::test(start_paused = true)]
async fn a_damaged_tag_is_never_shown_as_a_private_message() {
    let server = Arc::new(Server::default());
    let (ana, bob, _kim, _id) = friends(&server).await;
    let to = ana.fetch_identity("bob@mesh.local").await.unwrap();
    let now = unix_now();
    for payload in [
        &b"DMPV2:{\"from\":\"ana@mesh.local\",\"g\":\"short\"}\nsecret"[..],
        &b"DMPV2:{\"from\":\"ana@mesh.local\"}\nprivate"[..],
    ] {
        ana.publish_payload(server.as_ref(), &to, payload, now, now + 600)
            .await
            .unwrap();
    }
    let seen: Vec<_> = check(&bob).await.into_iter().map(|m| m.plaintext).collect();
    assert_eq!(seen, [b"private"]);
}

/// Everything on the server, searched for what it must not give away. The
/// sender's signing key is published and proves the search can find things.
#[tokio::test(start_paused = true)]
async fn nothing_published_gives_the_group_away() {
    let server = Arc::new(Server::default());
    let ana = person("ana", &server).await;
    let bob = person("bob", &server).await;
    let kim = person("kim", &server).await;
    pin(&ana, &bob).await;
    pin(&ana, &kim).await;
    pin(&bob, &ana).await;
    pin(&kim, &ana).await;
    server.log.lock().clear();
    let id = ana.create_group("Dinner club", &["bob", "kim"]).unwrap().id;
    ana.sync_groups(&["other.zone"]).await.unwrap();
    settle(&[&ana, &bob, &kim]).await;
    bob.leave_group(&id).unwrap();
    settle(&[&ana, &bob, &kim]).await;

    let log = server.log.lock().clone();
    assert!(log.iter().any(|(name, _)| name.starts_with("claim-")));
    let mut published = Vec::new();
    for (name, record) in log {
        let data = record.rsplit(';').next().unwrap_or(&record);
        let data = data.strip_prefix("d=").unwrap_or(data);
        published.push(STANDARD.decode(data).expect("every record is base64"));
        published.push(name.into_bytes());
        published.push(record.into_bytes());
    }
    let holds = |needle: &[u8]| {
        published
            .iter()
            .any(|p| p.windows(needle.len()).any(|w| w == needle))
    };
    assert!(holds(&ana.my_spk()));
    for secret in [
        &id[..],
        hex::encode(id).as_bytes(),
        URL_SAFE_NO_PAD.encode(id).as_bytes(),
        b"Dinner club",
        b"mesh.local\"",
        b"bob@",
        b"kim@",
        b"ana@",
        b"DMPV2",
        b"\"gk\"",
    ] {
        assert!(!holds(secret), "{}", String::from_utf8_lossy(secret));
    }
}

/// The app runs these on a multi-threaded runtime.
#[tokio::test(start_paused = true)]
async fn syncing_can_be_spawned() {
    let server = Arc::new(Server::default());
    let ana = Arc::new(person("ana", &server).await);
    tokio::spawn(async move {
        ana.sync_groups(&["other.zone"]).await.unwrap();
        ana.receive_messages().await.unwrap();
    })
    .await
    .unwrap();
}

/// An empty list, as `owner` sends it to somebody who is out.
fn last_list(owner: &DmpClient, id: &[u8; 16]) -> Vec<u8> {
    let nonce = owner.group_store.get(id).unwrap().unwrap().nonce;
    MemberList {
        nonce,
        name: String::new(),
        members: Vec::new(),
    }
    .to_bytes()
    .unwrap()
}

/// `list` with everyone's `since` set by `change`.
fn edited(list: &[u8], change: impl Fn(&mut ListedMember)) -> Vec<u8> {
    let mut list = MemberList::from_bytes(list).unwrap();
    list.members.iter_mut().for_each(change);
    list.to_bytes().unwrap()
}

/// Mail is read in no particular order.
#[tokio::test(start_paused = true)]
async fn a_removal_can_arrive_before_the_invite() {
    for known in [false, true] {
        let server = Arc::new(Server::default());
        let ana = person("ana", &server).await;
        let bob = person("bob", &server).await;
        pin(&ana, &bob).await;
        if known {
            pin(&bob, &ana).await;
        }
        let id = ana.create_group("Club", &["bob"]).unwrap().id;
        let first = current_list(&ana, &id);
        send_raw(&ana, &bob, &id, 2, GroupKind::List, &last_list(&ana, &id)).await;
        check(&bob).await;
        send_raw(&ana, &bob, &id, 1, GroupKind::List, &first).await;
        check(&bob).await;
        assert_eq!(bob.groups().unwrap(), []);
        sync(&bob).await;

        // Being added after that does count.
        let again = edited(&first, |m| m.since = 3);
        send_raw(&ana, &bob, &id, 3, GroupKind::List, &again).await;
        check(&bob).await;
        let expected = if known {
            GroupState::Joined
        } else {
            GroupState::Invited
        };
        assert_eq!(only_group(&bob).state, expected);
    }
}

#[tokio::test(start_paused = true)]
async fn the_end_of_an_unknown_group_is_forgotten_after_two_days() {
    let server = Arc::new(Server::default());
    let ana = person("ana", &server).await;
    let bob = person("bob", &server).await;
    pin(&ana, &bob).await;
    let id = ana.create_group("Club", &["bob"]).unwrap().id;
    send_raw(&ana, &bob, &id, 2, GroupKind::List, &last_list(&ana, &id)).await;
    check(&bob).await;
    age(&bob, &id, DAY);
    sync(&bob).await;
    assert_eq!(bob.group_store.list().unwrap().len(), 1);
    age(&bob, &id, DAY);
    sync(&bob).await;
    assert_eq!(bob.group_store.list().unwrap(), []);
}

/// Removed, added and removed again, with the list in the middle last.
#[tokio::test(start_paused = true)]
async fn a_late_invite_does_not_undo_a_later_removal() {
    let server = Arc::new(Server::default());
    let (ana, bob, _kim, id) = friends(&server).await;
    let last = last_list(&ana, &id);
    let middle = edited(&current_list(&ana, &id), |m| m.since = 3);
    send_raw(&ana, &bob, &id, 2, GroupKind::List, &last).await;
    check(&bob).await;
    send_raw(&ana, &bob, &id, 4, GroupKind::List, &last).await;
    check(&bob).await;
    send_raw(&ana, &bob, &id, 3, GroupKind::List, &middle).await;
    check(&bob).await;
    let group = only_group(&bob);
    assert_eq!((group.state, group.version), (GroupState::Closed, 4));
}

#[tokio::test(start_paused = true)]
async fn a_list_that_contradicts_itself_is_refused() {
    let server = Arc::new(Server::default());
    let (ana, bob, _kim, id) = friends(&server).await;
    let list = current_list(&ana, &id);
    for since in [0, 3] {
        let wrong = edited(&list, |m| m.since = since);
        send_raw(&ana, &bob, &id, 2, GroupKind::List, &wrong).await;
    }
    check(&bob).await;
    assert_eq!(only_group(&bob).version, 1);

    // The same version with another content does not open a group we left.
    bob.leave_group(&id).unwrap();
    bob.group_store.update(&id, |g| g.version = 5).unwrap();
    let same = edited(&list, |m| m.since = 5);
    send_raw(&ana, &bob, &id, 5, GroupKind::List, &same).await;
    check(&bob).await;
    assert_eq!(only_group(&bob).state, GroupState::Left);
}

/// The answer to a removal, still waiting, must not accept a new invite.
#[tokio::test(start_paused = true)]
async fn an_old_answer_does_not_accept_a_new_invite() {
    let server = Arc::new(Server::default());
    let ana = person("ana", &server).await;
    let bob = person("bob", &server).await;
    pin(&ana, &bob).await;
    let id = ana.create_group("Club", &["bob"]).unwrap().id;
    sync(&ana).await;
    check(&bob).await;
    bob.join_group(&id).unwrap();
    settle(&[&bob, &ana]).await;
    ana.remove_group_member(&id, "bob@mesh.local").unwrap();
    sync(&ana).await;
    check(&bob).await;
    assert!(bob.group_store.get(&id).unwrap().unwrap().ack_due);
    ana.add_group_members(&id, &["bob"]).unwrap();
    sync(&ana).await;
    check(&bob).await;
    assert_eq!(only_group(&bob).state, GroupState::Invited);
    bob.ignore_group(&id).unwrap();
    settle(&[&bob, &ana]).await;
    assert_eq!(only_group(&ana).members[1].joined, Some(false));
}

/// A list that waited for its turn is not sent to somebody who was removed
/// in the meantime.
#[tokio::test(start_paused = true)]
async fn a_waiting_list_is_dropped_when_the_group_changes() {
    let server = Arc::new(Server::default());
    let (ana, bob, kim, id) = friends(&server).await;
    ana.rename_group(&id, "Lunch").unwrap();
    let errands = ana.group_errands(unix_now()).unwrap();
    assert_eq!(errands.len(), 2);
    ana.remove_group_member(&id, "bob@mesh.local").unwrap();
    let sent = server.log.lock().len();
    for errand in errands {
        assert_eq!(ana.run_errand(errand, &[]).await.unwrap(), None);
    }
    assert_eq!(server.log.lock().len(), sent);
    settle(&[&ana, &bob, &kim]).await;
    let group = only_group(&bob);
    assert_eq!(group.state, GroupState::Closed);
    assert_eq!(group.name, "Dinner 🎉", "bob does not learn the new name");
    assert_eq!(only_group(&kim).name, "Lunch");
}

/// Bob leaves, is removed, added and removed again, and only then his first
/// goodbye arrives.
#[tokio::test(start_paused = true)]
async fn an_old_goodbye_does_not_cancel_a_removal() {
    let server = Arc::new(Server::default());
    let (ana, bob, _kim, id) = friends(&server).await;
    ana.remove_group_member(&id, "bob@mesh.local").unwrap();
    ana.add_group_members(&id, &["bob"]).unwrap();
    settle(&[&ana, &bob]).await;
    assert_eq!(only_group(&bob).state, GroupState::Joined);
    ana.remove_group_member(&id, "bob@mesh.local").unwrap();
    send_raw(&bob, &ana, &id, 1, GroupKind::Leave, &[]).await;
    check(&ana).await;
    settle(&[&ana, &bob]).await;
    assert_eq!(only_group(&bob).state, GroupState::Closed);
}

#[tokio::test(start_paused = true)]
async fn a_removal_that_could_not_be_sent_is_kept() {
    let server = Arc::new(Server::default());
    let (ana, bob, _kim, id) = friends(&server).await;
    ana.remove_group_member(&id, "bob@mesh.local").unwrap();
    *server.refuse.lock() = Some(format!("mb-{}", hash12(&bob.user_id())));
    for _ in 0..10 {
        assert_eq!(ana.sync_groups(&[]).await.unwrap().len(), 1);
        age(&ana, &id, DAY);
    }
    *server.refuse.lock() = None;
    sync(&ana).await;
    check(&bob).await;
    assert_eq!(only_group(&bob).state, GroupState::Closed);
}

#[tokio::test(start_paused = true)]
async fn a_failed_repeat_is_tried_again_after_five_minutes() {
    let server = Arc::new(Server::default());
    let ana = person("ana", &server).await;
    let bob = person("bob", &server).await;
    pin(&ana, &bob).await;
    let id = ana.create_group("Club", &["bob"]).unwrap().id;
    sync(&ana).await;
    age(&ana, &id, DAY);
    *server.refuse.lock() = Some("mb-".to_string());
    assert_eq!(ana.sync_groups(&[]).await.unwrap().len(), 1);
    *server.refuse.lock() = None;
    age(&ana, &id, RETRY_SECONDS);
    let sent = server.log.lock().len();
    sync(&ana).await;
    assert!(server.log.lock().len() > sent);
}

#[tokio::test(start_paused = true)]
async fn an_answer_with_an_old_version_gets_the_list() {
    let server = Arc::new(Server::default());
    let (ana, bob, _kim, id) = friends(&server).await;
    ana.rename_group(&id, "Lunch").unwrap();
    sync(&ana).await;
    let due = || {
        let group = ana.group_store.get(&id).unwrap().unwrap();
        find(&group, &bob.my_spk()).unwrap().notice_due
    };
    send_raw(&bob, &ana, &id, 1, GroupKind::Ack, &[]).await;
    check(&ana).await;
    assert!(!due(), "the list and the answer crossed");
    age(&ana, &id, 8 * DAY);
    send_raw(&bob, &ana, &id, 1, GroupKind::Ack, &[]).await;
    check(&ana).await;
    assert!(due());
}

#[tokio::test(start_paused = true)]
async fn a_repeated_old_list_does_not_cancel_a_question() {
    let server = Arc::new(Server::default());
    let (ana, bob, kim, id) = friends(&server).await;
    send_raw(&kim, &bob, &id, 2, GroupKind::Leave, &[]).await;
    check(&bob).await;
    let list = current_list(&ana, &id);
    send_raw(&ana, &bob, &id, 1, GroupKind::List, &list).await;
    check(&bob).await;
    assert!(bob.group_store.get(&id).unwrap().unwrap().ask_due);
}

#[tokio::test(start_paused = true)]
async fn invites_from_strangers_are_limited_and_those_of_contacts_are_not() {
    let server = Arc::new(Server::default());
    let eve = person("eve", &server).await;
    let ana = person("ana", &server).await;
    let bob = person("bob", &server).await;
    pin(&eve, &bob).await;
    pin(&ana, &bob).await;
    pin(&bob, &ana).await;
    let id = eve.create_group("Spam", &["bob"]).unwrap().id;
    let mut filler = eve.group_store.get(&id).unwrap().unwrap();
    filler.state = GroupState::Invited;
    for n in 1..MAX_OPEN_INVITES {
        filler.group_id = [u8::try_from(n).unwrap(); 16];
        bob.group_store.insert(&filler).unwrap();
    }
    sync(&eve).await;
    check(&bob).await;
    assert_eq!(bob.groups().unwrap().len(), MAX_OPEN_INVITES);
    let extra = eve.create_group("More", &["bob"]).unwrap().id;
    let end = last_list(&eve, &extra);
    send_raw(&eve, &bob, &extra, 2, GroupKind::List, &end).await;
    check(&bob).await;
    assert_eq!(bob.group_store.list().unwrap().len(), MAX_OPEN_INVITES);
    sync(&eve).await;
    check(&bob).await;
    assert_eq!(bob.group_store.list().unwrap().len(), MAX_OPEN_INVITES);

    ana.create_group("Friends", &["bob"]).unwrap();
    sync(&ana).await;
    check(&bob).await;
    assert_eq!(bob.groups().unwrap().len(), MAX_OPEN_INVITES + 1);
    // Nor is a contact's removal forgotten when it overtakes the invite.
    let late = ana.create_group("Late", &["bob"]).unwrap().id;
    let end = last_list(&ana, &late);
    send_raw(&ana, &bob, &late, 2, GroupKind::List, &end).await;
    check(&bob).await;
    sync(&ana).await;
    check(&bob).await;
    assert_eq!(bob.groups().unwrap().len(), MAX_OPEN_INVITES + 1);
}

/// A header grows with the version number, so the longest one has to fit.
#[tokio::test(start_paused = true)]
async fn an_address_that_is_too_long_is_refused_at_the_start() {
    let server = Arc::new(Server::default());
    let zone = format!("{}.{}.example", "b".repeat(60), "c".repeat(30));
    let ana = person_at(&"a".repeat(64), &zone, &server).await;
    let bob = person("bob", &server).await;
    pin(&ana, &bob).await;
    let refused = ana.create_group("Club", &["bob"]).unwrap_err();
    assert!(refused.to_string().contains("too long"), "{refused}");
}

/// Bob left before he heard that the group was closed.
#[tokio::test(start_paused = true)]
async fn a_goodbye_after_closing_changes_nothing() {
    let server = Arc::new(Server::default());
    let (ana, bob, kim, id) = friends(&server).await;
    ana.close_group(&id).unwrap();
    bob.leave_group(&id).unwrap();
    settle(&[&bob, &ana, &kim]).await;
    let group = only_group(&ana);
    assert_eq!((group.state, group.version), (GroupState::Closed, 2));
    assert_eq!(names(&group), ["ana", "bob", "kim"]);
    assert_eq!(only_group(&kim).state, GroupState::Closed);
    // He confirms the end, so ana stops repeating it.
    age(&bob, &id, RETRY_SECONDS);
    settle(&[&bob, &ana]).await;
    let stored = ana.group_store.get(&id).unwrap().unwrap();
    assert_eq!(find(&stored, &bob.my_spk()).unwrap().acked_version, 2);
}

/// An app that does not follow the rules says goodbye with a version that is
/// too new, after it was removed or the group was closed.
#[tokio::test(start_paused = true)]
async fn a_goodbye_from_somebody_who_is_out_changes_nothing() {
    let server = Arc::new(Server::default());
    let (ana, bob, kim, id) = friends(&server).await;
    ana.remove_group_member(&id, "bob@mesh.local").unwrap();
    send_raw(&bob, &ana, &id, 9, GroupKind::Leave, &[]).await;
    check(&ana).await;
    assert_eq!(only_group(&ana).version, 2);
    ana.close_group(&id).unwrap();
    send_raw(&kim, &ana, &id, 9, GroupKind::Leave, &[]).await;
    check(&ana).await;
    let group = only_group(&ana);
    assert_eq!((group.version, names(&group)), (3, vec!["ana", "kim"]));
}

/// Bob knows neither ana nor kim.
#[tokio::test(start_paused = true)]
async fn a_blocked_member_is_heard_when_leaving_and_not_in_private() {
    let server = Arc::new(Server::default());
    let ana = person("ana", &server).await;
    let bob = person("bob", &server).await;
    let kim = person("kim", &server).await;
    pin(&ana, &bob).await;
    pin(&ana, &kim).await;
    pin(&kim, &bob).await;
    let id = ana.create_group("Club", &["bob", "kim"]).unwrap().id;
    sync(&ana).await;
    for person in [&bob, &kim] {
        check(person).await;
        person.join_group(&id).unwrap();
    }
    kim.send_message("bob", b"hi").await.unwrap();
    check(&bob).await;
    let intro = bob.list_intros().await.unwrap().pop().unwrap();
    assert!(bob.block_intro(intro.intro_id, "").await.unwrap());
    kim.leave_group(&id).unwrap();
    sync(&kim).await;
    check(&bob).await;
    assert!(only_group(&bob).members[2].has_left);

    // Out of the group bob has no contacts and no group, and takes messages
    // from everyone, except from somebody he blocked.
    bob.leave_group(&id).unwrap();
    kim.send_message("bob", b"still there?").await.unwrap();
    ana.send_message("bob", b"bye").await.unwrap();
    let seen: Vec<_> = check(&bob).await.into_iter().map(|m| m.plaintext).collect();
    assert_eq!(seen, [b"bye"]);
    assert!(bob.list_intros().await.unwrap().is_empty());
}

/// Two checks for mail can open the first two lists of a group at once.
#[tokio::test(start_paused = true)]
async fn the_newer_of_two_first_lists_wins() {
    let server = Arc::new(Server::default());
    let (ana, bob, _kim, id) = friends(&server).await;
    let open = |version, body: &[u8]| {
        let mail = Arrived {
            sender_spk: ana.my_spk(),
            sender_label: None,
            blocked: false,
            tag: &GroupTag {
                group_id: id,
                version,
                kind: GroupKind::List,
                message_id: [0; 16],
            },
            body,
        };
        // As if bob did not have the group when this one began.
        let list = MemberList::from_bytes(body).unwrap();
        assert_eq!(
            bob.open_first_list(&mail, list, None).unwrap(),
            Outcome::Done
        );
    };
    ana.rename_group(&id, "Lunch").unwrap();
    open(2, &current_list(&ana, &id));
    assert_eq!(only_group(&bob).name, "Lunch");
    open(3, &last_list(&ana, &id));
    assert_eq!(only_group(&bob).state, GroupState::Closed);
}

/// Invites that were taken back must not pile up, nor the ones bob refused.
#[tokio::test(start_paused = true)]
async fn an_invite_that_was_taken_back_is_forgotten() {
    let server = Arc::new(Server::default());
    let eve = person("eve", &server).await;
    let bob = person("bob", &server).await;
    pin(&eve, &bob).await;
    for refuse in [false, true] {
        let id = eve.create_group("Spam", &["bob"]).unwrap().id;
        sync(&eve).await;
        check(&bob).await;
        if refuse {
            bob.ignore_group(&id).unwrap();
        }
        eve.close_group(&id).unwrap();
        sync(&eve).await;
        check(&bob).await;
        let stored = bob.group_store.get(&id).unwrap().unwrap();
        assert_eq!((stored.version, stored.members.len()), (2, 0));
        age(&bob, &id, REMEMBER_END_SECONDS);
        sync(&bob).await;
        assert_eq!(bob.group_store.list().unwrap(), []);
    }
    let group = eve.groups().unwrap().pop().unwrap();
    assert_eq!(group.members[1].joined, None, "no longer of interest");
}

/// Eve puts somebody on a server whose name is too long to look up.
#[tokio::test(start_paused = true)]
async fn a_bad_server_in_a_group_does_not_stop_other_mail() {
    let server = Arc::new(Server::default());
    let eve = person("eve", &server).await;
    let ana = person("ana", &server).await;
    let bob = person("bob", &server).await;
    pin(&eve, &bob).await;
    pin(&ana, &bob).await;
    pin(&bob, &eve).await;
    pin(&bob, &ana).await;
    let label = "a".repeat(60);
    eve.add_contact(Contact {
        username: "x".to_string(),
        x25519_pk: [7; 32],
        ed25519_spk: [7; 32],
        domain: format!("{label}.{label}.{label}.{label}"),
    })
    .await
    .unwrap();
    eve.create_group("Trap", &["bob", "x"]).unwrap();
    sync(&eve).await;
    check(&bob).await;
    assert_eq!(only_group(&bob).state, GroupState::Joined);
    ana.send_message("bob", b"hello").await.unwrap();
    let seen: Vec<_> = check(&bob).await.into_iter().map(|m| m.plaintext).collect();
    assert_eq!(seen, [b"hello"]);
}

/// Ana was away while bob left, and bob has no other reason to look at her
/// server.
#[tokio::test(start_paused = true)]
async fn a_lost_goodbye_is_said_again_across_servers() {
    let server = Arc::new(Server::default());
    let ana = person_at("ana", "a.zone", &server).await;
    let bob = person_at("bob", "b.zone", &server).await;
    pin(&ana, &bob).await;
    let id = ana.create_group("Club", &["bob@b.zone"]).unwrap().id;
    ana.sync_groups(&["b.zone"]).await.unwrap();
    bob.receive_via_claim("b.zone").await.unwrap();
    bob.join_group(&id).unwrap();
    settle(&[&bob, &ana]).await;
    bob.leave_group(&id).unwrap();
    bob.group_store
        .update(&id, |g| {
            for m in &mut g.members {
                m.notice_due = false;
            }
        })
        .unwrap();
    ana.rename_group(&id, "Book club").unwrap();
    settle(&[&ana, &bob]).await;
    assert_eq!(names(&only_group(&ana)), ["ana"]);

    let zones = || {
        let groups = bob.group_store.list().unwrap();
        bob.group_zones(&groups, unix_now())
    };
    assert_eq!(zones(), ["a.zone"]);
    age(&bob, &id, 7 * DAY);
    assert_eq!(zones(), [""; 0]);
}

#[tokio::test(start_paused = true)]
async fn a_contact_cannot_put_us_in_any_number_of_groups() {
    let server = Arc::new(Server::default());
    let ana = person("ana", &server).await;
    let bob = person("bob", &server).await;
    pin(&ana, &bob).await;
    pin(&bob, &ana).await;
    let first = ana.create_group("First", &["bob"]).unwrap().id;
    settle(&[&ana, &bob]).await;
    ana.remove_group_member(&first, "bob@mesh.local").unwrap();
    settle(&[&ana, &bob]).await;
    for n in 1..=MAX_JOINED_UNASKED {
        ana.create_group(&format!("Group {n}"), &["bob"]).unwrap();
        settle(&[&ana, &bob]).await;
    }
    let invites = || {
        let groups = bob.groups().unwrap();
        let invites = groups.iter().filter(|g| g.state == GroupState::Invited);
        invites.count()
    };
    assert_eq!(invites(), 0);
    ana.create_group("One more", &["bob"]).unwrap();
    settle(&[&ana, &bob]).await;
    assert_eq!(invites(), 1);
    ana.add_group_members(&first, &["bob"]).unwrap();
    settle(&[&ana, &bob]).await;
    assert_eq!(invites(), 2);
}
