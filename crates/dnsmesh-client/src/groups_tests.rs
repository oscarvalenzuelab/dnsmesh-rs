use std::sync::Arc;

use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use dnsmesh_net::{DnsRecordReader, DnsRecordWriter, InMemoryDnsStore, NetError};
use parking_lot::Mutex;

use dnsmesh_core::envelope::GroupField;
use dnsmesh_core::manifest::SlotManifest;

use super::*;
use crate::addressing::hash12;
use crate::client::DmpClientConfig;
use crate::receive::{Decoded, Handoff, InboxMessage, Standing};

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
    /// Writes a node still takes, and when that was. It drops the rest.
    bucket: Mutex<Option<(f64, tokio::time::Instant)>>,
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
        if let Some((tokens, since)) = self.bucket.lock().as_mut() {
            let now = tokio::time::Instant::now();
            *tokens = (*tokens + (now - *since).as_secs_f64() * 50.0).min(200.0);
            *since = now;
            if *tokens < 1.0 {
                return Err(NetError::InvalidConfig("dropped".to_string()));
            }
            *tokens -= 1.0;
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
    let payload = from
        .wrap_for_group(id, version, kind, fresh_id(), body)
        .unwrap();
    let to = from
        .fetch_identity(&format!("{}@{}", to.username, to.domain))
        .await
        .unwrap();
    from.publish_group_copy(&to, &payload, 3600, &[])
        .await
        .unwrap();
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
        ana.publish_payload(server.as_ref(), &to, payload, now, now + 600, false)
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
    let sent = say(&bob, &id, "Friday at eight").await;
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
        &sent.message_id[..],
        URL_SAFE_NO_PAD.encode(sent.message_id).as_bytes(),
        b"Friday at eight",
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
            before: None,
            copy_id: [0; 16],
            sent_at: 0,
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
    // The copy for x cannot even look up x's prekeys. That is reported for
    // x alone, and is not turned into a send with x's long-term key.
    let failed: Vec<_> = eve
        .sync_groups(&[])
        .await
        .unwrap()
        .into_iter()
        .map(|f| f.address)
        .collect();
    assert_eq!(failed, [format!("x@{label}.{label}.{label}.{label}")]);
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

async fn say(who: &DmpClient, id: &[u8; 16], text: &str) -> GroupSend {
    who.send_group_message(id, text.as_bytes(), &GroupSendOptions::default())
        .await
        .unwrap()
}

fn failed(sent: &GroupSend) -> Vec<&str> {
    let copies = sent.copies.iter();
    copies
        .filter(|c| c.error.is_some())
        .map(|c| c.address.as_str())
        .collect()
}

/// What a check for mail shows, as sender and text. Private messages have
/// no sender here.
async fn read(who: &DmpClient) -> Vec<(String, String)> {
    let shown = check(who).await.into_iter().map(|m| {
        let sender = m.group.map(|g| g.sender).unwrap_or_default();
        (sender, String::from_utf8(m.plaintext).unwrap())
    });
    shown.collect()
}

fn texts<const N: usize>(expected: [(&str, &str); N]) -> Vec<(String, String)> {
    let expected = expected.into_iter();
    expected
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

/// Send a text with any version, as a client with other rules might.
async fn say_at(from: &DmpClient, to: &DmpClient, id: &[u8; 16], version: u64, text: &str) {
    send_raw(from, to, id, version, GroupKind::Message, text.as_bytes()).await;
}

async fn block(who: &DmpClient, whom: &DmpClient) {
    whom.send_message(&who.username, b"hi").await.unwrap();
    check(who).await;
    let intro = who.list_intros().await.unwrap().pop().unwrap();
    assert!(who.block_intro(intro.intro_id, "").await.unwrap());
}

/// Let `seconds` pass for the messages that are stored.
fn age_messages(who: &DmpClient, seconds: u64) {
    let waiting = who.group_store.waiting_messages().unwrap();
    for message in &waiting {
        who.group_store
            .drop_waiting_messages(&message.group_id)
            .unwrap();
    }
    for mut message in waiting {
        message.arrived_at -= seconds;
        who.group_store.keep_message(&message).unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn everyone_gets_a_message_once_and_sees_who_wrote_it() {
    let server = Arc::new(Server::default());
    let (ana, bob, kim, id) = friends(&server).await;
    let sent = say(&bob, &id, "Friday at 8?").await;
    let copies: Vec<_> = sent.copies.iter().map(|c| c.address.as_str()).collect();
    assert_eq!(copies, ["ana@mesh.local", "kim@mesh.local"]);
    assert_eq!(failed(&sent), [""; 0]);

    let mut ids = HashSet::new();
    for friend in [&ana, &kim] {
        let mut got = check(friend).await;
        assert_eq!(got.len(), 1);
        let message = got.pop().unwrap();
        assert_eq!(message.plaintext, b"Friday at 8?");
        assert_eq!(message.sender_signing_pk, bob.my_spk());
        assert!(unix_now().abs_diff(message.timestamp) < 60);
        ids.insert(message.msg_id);
        assert_eq!(
            message.group,
            Some(GroupMessage {
                group_id: id,
                message_id: sent.message_id,
                sender: "bob@mesh.local".to_string(),
                key_conflict: false,
            })
        );
        assert_eq!(check(friend).await, []);
    }
    assert_eq!(ids.len(), 2, "every copy has its own id");
    assert_eq!(check(&bob).await, []);

    // Private messages stay apart.
    bob.send_message("ana", b"psst").await.unwrap();
    assert_eq!(read(&ana).await, texts([("", "psst")]));
}

#[tokio::test(start_paused = true)]
async fn a_failed_copy_is_named_and_sent_again_alone() {
    let server = Arc::new(Server::default());
    let (ana, bob, kim, id) = friends(&server).await;
    *server.refuse.lock() = Some(format!("mb-{}", hash12(&kim.user_id())));
    let sent = say(&bob, &id, "Friday?").await;
    assert_eq!(sent.copies.len(), 2);
    assert_eq!(failed(&sent), ["kim@mesh.local"]);
    assert_eq!(read(&ana).await, texts([("bob@mesh.local", "Friday?")]));
    *server.refuse.lock() = None;

    // Ana is asked for too, as if her copy had only seemed to fail.
    for to in [
        vec!["kim@mesh.local".to_string()],
        vec!["ana@mesh.local".to_string(), "kim@mesh.local".to_string()],
    ] {
        let again = bob
            .send_group_message(
                &id,
                b"Friday?",
                &GroupSendOptions {
                    retry: Some(GroupRetry {
                        message_id: sent.message_id,
                        to: &to,
                    }),
                    ..GroupSendOptions::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(again.message_id, sent.message_id);
        let copies: Vec<_> = again.copies.iter().map(|c| c.address.clone()).collect();
        assert_eq!(copies, to);
        assert_eq!(failed(&again), [""; 0]);
        let expected = if to.len() == 1 {
            texts([("bob@mesh.local", "Friday?")])
        } else {
            texts([])
        };
        assert_eq!(read(&kim).await, expected, "only once");
    }
    assert_eq!(read(&ana).await, texts([]), "she has it already");
    // The same words again are a new message.
    say(&bob, &id, "Friday?").await;
    assert_eq!(read(&ana).await, texts([("bob@mesh.local", "Friday?")]));
}

/// Two messages may carry one id if two people chose it, by accident or not.
#[tokio::test(start_paused = true)]
async fn nobody_can_hide_the_message_of_another() {
    let server = Arc::new(Server::default());
    let (ana, bob, kim, id) = friends(&server).await;
    let options = |to| GroupSendOptions {
        retry: Some(GroupRetry {
            message_id: [7; 16],
            to,
        }),
        ..GroupSendOptions::default()
    };
    let to = ["ana@mesh.local".to_string()];
    for (who, text) in [(&kim, "noise"), (&bob, "news")] {
        who.send_group_message(&id, text.as_bytes(), &options(&to))
            .await
            .unwrap();
    }
    let mut got = read(&ana).await;
    got.sort();
    assert_eq!(
        got,
        texts([("bob@mesh.local", "news"), ("kim@mesh.local", "noise")])
    );
}

#[tokio::test(start_paused = true)]
async fn messages_wait_for_the_list_that_names_their_sender() {
    let server = Arc::new(Server::default());
    let (ana, bob, kim, id) = friends(&server).await;
    let eve = person("eve", &server).await;
    pin(&ana, &eve).await;
    pin(&eve, &ana).await;
    // Bob does not get the list that has eve on it.
    ana.add_group_members(&id, &["eve"]).unwrap();
    *server.refuse.lock() = Some(format!("mb-{}", hash12(&bob.user_id())));
    assert_eq!(ana.sync_groups(&[]).await.unwrap().len(), 1);
    *server.refuse.lock() = None;
    check(&eve).await;
    say(&eve, &id, "Hi all").await;

    assert_eq!(read(&bob).await, texts([]));
    assert!(
        bob.list_intros().await.unwrap().is_empty(),
        "not shown as a private message of a stranger"
    );
    assert!(bob.group_store.get(&id).unwrap().unwrap().ask_due);
    settle(&[&kim]).await;
    sync(&bob).await;
    age(&ana, &id, RETRY_SECONDS);
    sync(&ana).await;
    assert_eq!(read(&bob).await, texts([("eve@mesh.local", "Hi all")]));
    assert_eq!(read(&bob).await, texts([]));
}

/// The text is found before the first list.
#[tokio::test(start_paused = true)]
async fn messages_can_overtake_the_invite() {
    let server = Arc::new(Server::default());
    let (ana, bob, _kim, id) = friends(&server).await;
    let eve = person("eve", &server).await;
    pin(&eve, &ana).await;
    say_at(&bob, &eve, &id, 2, "Welcome").await;
    assert_eq!(read(&eve).await, texts([]));
    pin(&ana, &eve).await;
    ana.add_group_members(&id, &["eve"]).unwrap();
    sync(&ana).await;
    assert_eq!(read(&eve).await, texts([("bob@mesh.local", "Welcome")]));
}

#[tokio::test(start_paused = true)]
async fn messages_from_before_joining_show_on_joining() {
    for joins in [true, false] {
        let server = Arc::new(Server::default());
        let ana = person("ana", &server).await;
        let bob = person("bob", &server).await;
        pin(&ana, &bob).await;
        let id = ana.create_group("Club", &["bob"]).unwrap().id;
        sync(&ana).await;
        say(&ana, &id, "Welcome").await;
        assert_eq!(read(&bob).await, texts([]));
        assert!(bob.list_intros().await.unwrap().is_empty());
        if joins {
            bob.join_group(&id).unwrap();
            assert_eq!(read(&bob).await, texts([("ana@mesh.local", "Welcome")]));
            continue;
        }
        bob.ignore_group(&id).unwrap();
        // And one that comes later.
        say(&ana, &id, "Anyone?").await;
        assert_eq!(read(&bob).await, texts([]));
        // Asked again, he has not missed anything he was not there for.
        ana.remove_group_member(&id, "bob@mesh.local").unwrap();
        ana.add_group_members(&id, &["bob"]).unwrap();
        settle(&[&ana, &bob]).await;
        bob.join_group(&id).unwrap();
        assert_eq!(read(&bob).await, texts([]));
        say(&ana, &id, "Hello again").await;
        assert_eq!(read(&bob).await, texts([("ana@mesh.local", "Hello again")]));
    }
}

#[tokio::test(start_paused = true)]
async fn waiting_messages_are_dropped_after_a_day() {
    for (seconds, shown) in [(HOLD_SECONDS - 100, true), (HOLD_SECONDS + 100, false)] {
        let server = Arc::new(Server::default());
        let ana = person("ana", &server).await;
        let bob = person("bob", &server).await;
        pin(&ana, &bob).await;
        let id = ana.create_group("Club", &["bob"]).unwrap().id;
        sync(&ana).await;
        say(&ana, &id, "Welcome").await;
        check(&bob).await;
        age_messages(&bob, seconds);
        check(&bob).await;
        bob.join_group(&id).unwrap();
        assert_eq!(read(&bob).await.len(), usize::from(shown), "{seconds}");
    }
}

#[tokio::test(start_paused = true)]
async fn after_leaving_or_a_removal_nothing_comes_in() {
    for leaves in [true, false] {
        let server = Arc::new(Server::default());
        let (ana, bob, kim, id) = friends(&server).await;
        // Not looked at yet when bob leaves.
        say(&kim, &id, "Missed").await;
        if leaves {
            bob.leave_group(&id).unwrap();
            assert_eq!(read(&bob).await, texts([]));
            sync(&bob).await;
        } else {
            ana.remove_group_member(&id, "bob@mesh.local").unwrap();
            sync(&ana).await;
            // This was written while he was in the group.
            assert_eq!(read(&bob).await, texts([("kim@mesh.local", "Missed")]));
            assert_eq!(only_group(&bob).state, GroupState::Closed);
        }
        say_at(&kim, &bob, &id, 1, "Still there?").await;
        assert_eq!(read(&bob).await, texts([]));
        assert!(bob
            .send_group_message(&id, b"Hi", &GroupSendOptions::default())
            .await
            .is_err());

        // He cannot write to the others either, whatever his app does.
        settle(&[&ana, &bob, &kim]).await;
        say_at(&bob, &kim, &id, 1, "Boo").await;
        say_at(&bob, &ana, &id, 1, "Boo").await;
        say_at(&bob, &ana, &id, 99, "Boo").await;
        assert_eq!(read(&kim).await, texts([]));
        assert_eq!(read(&ana).await, texts([]));
        // Nobody sends him anything.
        let sent = say(&kim, &id, "Gone").await;
        assert_eq!(sent.copies.len(), 1);
    }
}

/// Bob says goodbye in the chat and leaves. Kim looks much later and finds
/// both his words and the list without him.
#[tokio::test(start_paused = true)]
async fn the_last_words_of_somebody_who_left_are_shown() {
    let server = Arc::new(Server::default());
    let (ana, bob, kim, id) = friends(&server).await;
    say(&bob, &id, "Bye").await;
    bob.leave_group(&id).unwrap();
    sync(&bob).await;
    assert_eq!(read(&ana).await, texts([("bob@mesh.local", "Bye")]));
    sync(&ana).await;
    assert_eq!(read(&kim).await, texts([("bob@mesh.local", "Bye")]));
    assert_eq!(names(&only_group(&kim)), ["ana", "kim"]);
}

#[tokio::test(start_paused = true)]
async fn messages_of_a_blocked_member_stay_hidden() {
    for has_contact in [true, false] {
        let server = Arc::new(Server::default());
        let ana = person("ana", &server).await;
        let bob = person("bob", &server).await;
        let kim = person("kim", &server).await;
        pin(&ana, &bob).await;
        pin(&ana, &kim).await;
        pin(&bob, &kim).await;
        if has_contact {
            pin(&kim, &ana).await;
        }
        let id = ana.create_group("Club", &["bob", "kim"]).unwrap().id;
        sync(&ana).await;
        for friend in [&bob, &kim] {
            check(friend).await;
            friend.join_group(&id).unwrap();
        }
        settle(&[&ana, &bob, &kim]).await;
        block(&kim, &bob).await;
        say(&bob, &id, "Hey").await;
        say(&ana, &id, "Hello").await;
        assert_eq!(read(&kim).await, texts([("ana@mesh.local", "Hello")]));
        assert!(kim.list_intros().await.unwrap().is_empty());
        assert_eq!(kim.group_store.waiting_messages().unwrap(), []);
        // Kim still writes to everyone.
        assert_eq!(say(&kim, &id, "Hi").await.copies.len(), 2);
    }
}

#[tokio::test(start_paused = true)]
async fn somebody_blocked_while_a_message_waits_is_not_shown() {
    let server = Arc::new(Server::default());
    let ana = person("ana", &server).await;
    let bob = person("bob", &server).await;
    let kim = person("kim", &server).await;
    pin(&ana, &bob).await;
    pin(&ana, &kim).await;
    pin(&bob, &kim).await;
    let id = ana.create_group("Club", &["bob", "kim"]).unwrap().id;
    sync(&ana).await;
    check(&bob).await;
    bob.join_group(&id).unwrap();
    say(&bob, &id, "Hey").await;
    say(&ana, &id, "Hello").await;
    // An eve among her contacts makes everybody else a stranger.
    let eve = person("eve", &server).await;
    pin(&kim, &eve).await;
    check(&kim).await;
    block(&kim, &bob).await;
    kim.join_group(&id).unwrap();
    assert_eq!(read(&kim).await, texts([("ana@mesh.local", "Hello")]));
}

#[tokio::test(start_paused = true)]
async fn a_member_with_other_keys_gets_no_copy_and_is_marked() {
    let server = Arc::new(Server::default());
    let (_ana, bob, kim, id) = friends(&server).await;
    // Bob pins somebody else under kim's address.
    let mut contact = bob.fetch_identity("kim@mesh.local").await.unwrap();
    let real = contact.clone();
    for other in [true, false] {
        // Either key is enough.
        contact = real.clone();
        if other {
            contact.ed25519_spk = [9; 32];
        } else {
            contact.x25519_pk = [9; 32];
        }
        bob.remove_contact("kim@mesh.local").await.unwrap();
        bob.add_contact(contact).await.unwrap();
        let sent = say(&bob, &id, "Hi").await;
        assert_eq!(sent.copies.len(), 2);
        assert_eq!(failed(&sent), ["kim@mesh.local"]);
        assert_eq!(read(&kim).await, texts([]));

        say(&kim, &id, "Hello").await;
        let got = check(&bob).await.pop().unwrap();
        assert!(got.group.unwrap().key_conflict);
    }
}

#[tokio::test(start_paused = true)]
async fn nineteen_copies_arrive_at_a_server_with_limits() {
    let server = Arc::new(Server::default());
    let ana = person("ana", &server).await;
    let mut others = Vec::new();
    for n in 0..19 {
        let other = person(&format!("user{n}"), &server).await;
        pin(&ana, &other).await;
        pin(&other, &ana).await;
        others.push(other);
    }
    let contacts: Vec<String> = others.iter().map(|o| o.username.clone()).collect();
    let contacts: Vec<&str> = contacts.iter().map(String::as_str).collect();
    let id = ana.create_group("Crowd", &contacts).unwrap().id;
    sync(&ana).await;
    for other in &others {
        check(other).await;
    }

    *server.bucket.lock() = Some((50.0, tokio::time::Instant::now()));
    *server.writes.lock() = 0;
    server.log.lock().clear();
    let sent = say(&ana, &id, &"Dinner on Friday? ".repeat(20)).await;
    assert_eq!(sent.copies.len(), 19);
    assert_eq!(failed(&sent), [""; 0]);
    let (writes, kept) = (*server.writes.lock(), server.log.lock().len());
    assert_eq!(writes, kept, "nothing was dropped");
    *server.bucket.lock() = None;
    for other in &others {
        assert_eq!(read(other).await.len(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn the_lifetime_of_a_message_can_be_chosen() {
    let server = Arc::new(Server::default());
    let (ana, _bob, _kim, id) = friends(&server).await;
    for ttl in [299, 85_801] {
        let options = GroupSendOptions {
            ttl_seconds: ttl,
            retry: None,
        };
        assert!(ana.send_group_message(&id, b"Hi", &options).await.is_err());
    }
    assert_eq!(GroupSendOptions::default().ttl_seconds, 85_800);
    server.log.lock().clear();
    let options = GroupSendOptions {
        ttl_seconds: 300,
        retry: None,
    };
    ana.send_group_message(&id, b"Hi", &options).await.unwrap();
    let log = server.log.lock().clone();
    let expiry: Vec<u64> = log
        .iter()
        .filter_map(|(_, record)| SlotManifest::parse_and_verify(record))
        .map(|(manifest, _)| manifest.exp - manifest.ts)
        .collect();
    assert_eq!(expiry, [300, 300]);
}

/// The last of six copies is still waiting for its turn.
#[tokio::test(start_paused = true)]
async fn a_queued_copy_is_not_sent_after_a_removal() {
    let server = Arc::new(Server::default());
    let ana = person("ana", &server).await;
    let mut others = Vec::new();
    for name in ["a", "b", "c", "d", "e", "f"] {
        let other = person(name, &server).await;
        pin(&ana, &other).await;
        others.push(other);
    }
    let id = ana
        .create_group("Crowd", &["a", "b", "c", "d", "e", "f"])
        .unwrap()
        .id;
    sync(&ana).await;
    for other in &others {
        check(other).await;
        other.join_group(&id).unwrap();
    }
    server.log.lock().clear();
    let (sent, ()) = tokio::join!(say(&ana, &id, "Hi"), async {
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        ana.remove_group_member(&id, "f@mesh.local").unwrap();
    });
    assert_eq!(sent.copies.len(), 5);
    assert_eq!(failed(&sent), [""; 0]);
    let manifests = server
        .log
        .lock()
        .iter()
        .filter(|(_, r)| SlotManifest::parse_and_verify(r).is_some())
        .count();
    assert_eq!(manifests, 5);
}

/// Somebody is taken off, or we leave, while the copies go out one after the
/// other.
#[tokio::test(start_paused = true)]
async fn a_removal_during_a_send_stops_that_copy() {
    let server = Arc::new(Server::default());
    let (ana, bob, kim, id) = friends(&server).await;
    let payload = ana
        .wrap_for_group(&id, 1, GroupKind::Message, fresh_id(), b"Hi")
        .unwrap();
    let [to_bob, to_kim] = [bob.my_spk(), kim.my_spk()];
    assert!(ana.send_copy(&id, &to_kim, &payload, 300).await.unwrap());
    assert_eq!(read(&kim).await.len(), 1);
    ana.remove_group_member(&id, "kim@mesh.local").unwrap();
    let writes = *server.writes.lock();
    assert!(!ana.send_copy(&id, &to_kim, &payload, 300).await.unwrap());
    ana.close_group(&id).unwrap();
    let error = ana.send_copy(&id, &to_bob, &payload, 300).await;
    assert!(error.unwrap_err().to_string().contains("not in that group"));
    assert_eq!(*server.writes.lock(), writes);
}

#[tokio::test(start_paused = true)]
async fn a_message_tells_the_owner_which_list_its_sender_has() {
    let server = Arc::new(Server::default());
    let (ana, bob, _kim, id) = friends(&server).await;
    let row = || ana.group_store.get(&id).unwrap().unwrap().members[1].clone();
    ana.rename_group(&id, "Lunch").unwrap();
    *server.refuse.lock() = Some(format!("mb-{}", hash12(&bob.user_id())));
    assert_eq!(ana.sync_groups(&[]).await.unwrap().len(), 1);
    *server.refuse.lock() = None;
    ana.group_store
        .update(&id, |g| {
            find_mut(g, &bob.my_spk()).unwrap().notice_due = false;
        })
        .unwrap();

    say(&bob, &id, "Hi").await;
    check(&ana).await;
    assert!(!row().notice_due, "may just have crossed");
    age(&ana, &id, REMIND_SECONDS);
    say(&bob, &id, "Hi").await;
    check(&ana).await;
    assert!(row().notice_due);
    sync(&ana).await;
    check(&bob).await;
    assert_eq!(only_group(&bob).name, "Lunch");
    // His next message is as good as an answer.
    assert_eq!(row().acked_version, 1);
    say(&bob, &id, "Nice name").await;
    check(&ana).await;
    assert_eq!(row().acked_version, 2);
}

/// A sender can put any time in a message, also one no database can store.
#[tokio::test(start_paused = true)]
async fn a_message_from_the_far_future_does_not_stop_the_mail() {
    let server = Arc::new(Server::default());
    let (ana, bob, _kim, id) = friends(&server).await;
    let group = ana.group_store.get(&id).unwrap().unwrap();
    let tag = GroupTag {
        group_id: id,
        kind: GroupKind::Message,
        version: 1,
        message_id: [1; 16],
    };
    let mail = Arrived {
        sender_spk: bob.my_spk(),
        sender_label: None,
        blocked: false,
        tag: &tag,
        before: Some(&group),
        copy_id: [2; 16],
        sent_at: u64::MAX,
        body: b"Hi",
    };
    assert_eq!(ana.open_group_message(&mail).unwrap(), Outcome::Done);
    bob.send_message("ana", b"psst").await.unwrap();
    let expected = texts([("", "psst"), ("bob@mesh.local", "Hi")]);
    assert_eq!(read(&ana).await, expected);
}

/// And it is no error for the rest of the check, whose messages are already
/// marked as seen.
#[tokio::test(start_paused = true)]
async fn a_group_message_that_cannot_be_stored_is_looked_at_again() {
    let server = Arc::new(Server::default());
    let (ana, bob, _kim, id) = friends(&server).await;
    server.log.lock().clear();
    say(&bob, &id, "Hi").await;
    let manifest = server
        .log
        .lock()
        .iter()
        .find_map(|(_, record)| SlotManifest::parse_and_verify(record))
        .unwrap()
        .0;
    let decoded = |version| Decoded {
        message: InboxMessage {
            sender_signing_pk: bob.my_spk(),
            plaintext: b"Hi".to_vec(),
            timestamp: 0,
            msg_id: manifest.msg_id,
            sender_label: None,
            group: None,
        },
        group: GroupField::Tag(GroupTag {
            group_id: id,
            kind: GroupKind::Message,
            version,
            message_id: [1; 16],
        }),
    };
    let standing = Standing {
        quarantine: false,
        blocked: false,
    };
    let seen = || {
        ana.replay_cache
            .has_seen(&manifest.sender_spk, &manifest.msg_id)
            .unwrap()
    };
    // The database has no room for a number this big.
    for (version, done) in [(u64::MAX, false), (1, true)] {
        let mut inbox = Handoff::default();
        let settled = ana.settle(&manifest, decoded(version), standing, &[], &mut inbox);
        assert_eq!(settled.unwrap(), done);
        assert_eq!(seen(), done);
        assert!(inbox.is_empty());
    }
}

/// Kim knows that bob left, and the owner's list does not say so yet.
#[tokio::test(start_paused = true)]
async fn somebody_who_left_cannot_go_on_writing() {
    let server = Arc::new(Server::default());
    let (_ana, bob, kim, id) = friends(&server).await;
    bob.leave_group(&id).unwrap();
    sync(&bob).await;
    assert_eq!(read(&kim).await, texts([]));
    assert!(only_group(&kim).members[1].has_left);
    assert_eq!(say(&kim, &id, "Bye").await.copies.len(), 1, "only to ana");
    say_at(&bob, &kim, &id, 1, "One more thing").await;
    assert_eq!(read(&kim).await, texts([]));
}

/// Bob is off the list, and ana does not know yet whether he heard it.
#[tokio::test(start_paused = true)]
async fn a_removed_person_cannot_write_to_the_owner() {
    let server = Arc::new(Server::default());
    let (ana, bob, _kim, id) = friends(&server).await;
    ana.remove_group_member(&id, "bob@mesh.local").unwrap();
    sync(&ana).await;
    say(&bob, &id, "Why?").await;
    assert_eq!(read(&ana).await, texts([]));
    let group = ana.group_store.get(&id).unwrap().unwrap();
    assert!(find(&group, &bob.my_spk()).unwrap().removed);
}

/// The user leaves while a check for mail runs.
#[tokio::test(start_paused = true)]
async fn leaving_during_a_check_hides_what_it_found() {
    let server = Arc::new(Server::default());
    let (ana, bob, _kim, id) = friends(&server).await;
    let before = bob.group_store.get(&id).unwrap().unwrap();
    bob.leave_group(&id).unwrap();
    let tag = GroupTag {
        group_id: id,
        kind: GroupKind::Message,
        version: 1,
        message_id: [1; 16],
    };
    bob.open_group_message(&Arrived {
        sender_spk: ana.my_spk(),
        sender_label: None,
        blocked: false,
        tag: &tag,
        before: Some(&before),
        copy_id: [2; 16],
        sent_at: 0,
        body: b"Hi",
    })
    .unwrap();
    assert_eq!(bob.group_store.waiting_messages().unwrap().len(), 1);
    assert_eq!(read(&bob).await, texts([]));
    assert_eq!(bob.group_store.waiting_messages().unwrap(), []);
}

/// Eve knows the id of the group and writes before she is let in.
#[tokio::test(start_paused = true)]
async fn a_text_that_was_turned_down_does_not_show_later() {
    let server = Arc::new(Server::default());
    let (ana, bob, _kim, id) = friends(&server).await;
    let eve = person("eve", &server).await;
    pin(&ana, &eve).await;
    pin(&bob, &eve).await;
    say_at(&eve, &bob, &id, 2, "Let me in").await;
    assert_eq!(read(&bob).await, texts([]));
    let waiting = || bob.group_store.waiting_messages().unwrap().len();
    assert_eq!(waiting(), 1, "there may be a list 2 with her on it");
    ana.rename_group(&id, "Lunch").unwrap();
    sync(&ana).await;
    assert_eq!(read(&bob).await, texts([]));
    assert_eq!(waiting(), 0);
    ana.add_group_members(&id, &["eve"]).unwrap();
    sync(&ana).await;
    assert_eq!(read(&bob).await, texts([]));
    assert_eq!(names(&only_group(&bob)), ["ana", "bob", "kim", "eve"]);
}

/// The same, when bob finds her text and the list with her on it together.
#[tokio::test(start_paused = true)]
async fn a_text_from_before_its_sender_was_added_does_not_show() {
    for (version, shown) in [(2, 0), (3, 1)] {
        let server = Arc::new(Server::default());
        let (ana, bob, _kim, id) = friends(&server).await;
        let eve = person("eve", &server).await;
        pin(&ana, &eve).await;
        pin(&bob, &eve).await;
        ana.rename_group(&id, "Lunch").unwrap();
        ana.add_group_members(&id, &["eve"]).unwrap();
        say_at(&eve, &bob, &id, version, "Let me in").await;
        assert_eq!(read(&bob).await.len(), 0);
        sync(&ana).await;
        assert_eq!(read(&bob).await.len(), shown, "{version}");
    }
}

/// Bob finds eve's text while she is on the list, and the list without her
/// later in the same check.
#[tokio::test(start_paused = true)]
async fn a_short_stay_is_enough_to_be_heard() {
    let server = Arc::new(Server::default());
    let (ana, bob, _kim, id) = friends(&server).await;
    let eve = person("eve", &server).await;
    pin(&ana, &eve).await;
    let before = bob.group_store.get(&id).unwrap().unwrap();
    ana.add_group_members(&id, &["eve"]).unwrap();
    sync(&ana).await;
    assert_eq!(read(&bob).await, texts([]));
    let tag = GroupTag {
        group_id: id,
        kind: GroupKind::Message,
        version: 2,
        message_id: [1; 16],
    };
    bob.open_group_message(&Arrived {
        sender_spk: eve.my_spk(),
        sender_label: None,
        blocked: false,
        tag: &tag,
        before: Some(&before),
        copy_id: [2; 16],
        sent_at: 0,
        body: b"Hi",
    })
    .unwrap();
    ana.remove_group_member(&id, "eve@mesh.local").unwrap();
    sync(&ana).await;
    assert_eq!(read(&bob).await, texts([("eve@mesh.local", "Hi")]));
}

/// Strangers can make up groups we never hear of.
#[tokio::test(start_paused = true)]
async fn waiting_messages_of_strangers_are_limited() {
    let server = Arc::new(Server::default());
    let (ana, bob, _kim, id) = friends(&server).await;
    let arrive = |group_id: [u8; 16], spk: [u8; 32], n: usize| {
        let mut message_id = [0; 16];
        message_id[..8].copy_from_slice(&n.to_be_bytes());
        let tag = GroupTag {
            group_id,
            kind: GroupKind::Message,
            version: 9,
            message_id,
        };
        ana.open_group_message(&Arrived {
            sender_spk: spk,
            sender_label: None,
            blocked: false,
            tag: &tag,
            before: None,
            copy_id: [2; 16],
            sent_at: 0,
            body: b"Hi",
        })
        .unwrap();
    };
    let count = |group: Option<&[u8; 16]>| ana.group_store.count_waiting_messages(group).unwrap();
    // They cannot get around it with many groups.
    for n in 0..=MAX_HELD_MESSAGES {
        arrive([if n % 2 == 0 { 5 } else { 6 }; 16], [8; 32], n);
    }
    assert_eq!(count(None), MAX_HELD_MESSAGES);
    arrive([5; 16], bob.my_spk(), 0);
    assert_eq!(count(None), MAX_HELD_MESSAGES + 1);
    // A group we are in has room of its own, and not without end.
    for n in 0..=MAX_HELD_MESSAGES {
        arrive(id, [8; 32], n);
    }
    assert_eq!(count(Some(&id)), MAX_HELD_MESSAGES);
}

/// Nobody answers a goodbye, so it is said to the owner on several days.
#[tokio::test(start_paused = true)]
async fn the_owner_hears_a_goodbye_for_a_week() {
    let server = Arc::new(Server::default());
    let (_ana, bob, _kim, id) = friends(&server).await;
    bob.leave_group(&id).unwrap();
    sync(&bob).await;
    let due = || -> Vec<(GroupKind, String)> {
        let errands = bob.group_errands(unix_now()).unwrap();
        errands.into_iter().map(|e| (e.kind, e.address)).collect()
    };
    let mut days = 0;
    for _ in 0..10 {
        assert_eq!(due(), []);
        age(&bob, &id, DAY);
        if due().is_empty() {
            continue;
        }
        assert_eq!(due(), [(GroupKind::Leave, "ana@mesh.local".to_string())]);
        sync(&bob).await;
        days += 1;
    }
    assert_eq!(days, 6);
}
