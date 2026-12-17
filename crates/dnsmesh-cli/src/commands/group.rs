//! `dnsmesh group ...`: group chats.
//!
//! Every change is stored first and then sent. What could not be sent is
//! tried again by `dnsmesh recv`, five minutes later at the earliest.

use std::io::Read as _;
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use dnsmesh_client::{DmpClient, Group, GroupMember, GroupRetry, GroupSendOptions, GroupState};

use crate::cli::GroupCmd;
use crate::client_factory::{build_client, maybe_flush, require_publish, PassphraseSource};
use crate::config::ConfigFile;

pub async fn run(
    cmd: GroupCmd,
    config_override: Option<&Path>,
    passphrase_env: Option<&str>,
) -> Result<()> {
    let cfg = ConfigFile::load(config_override)?;
    let source = PassphraseSource::from_cli(passphrase_env);
    let built = build_client(&cfg, source).await?;
    let client = &built.client;
    if !matches!(cmd, GroupCmd::List | GroupCmd::Show { .. }) {
        require_publish(&built)?;
    }

    let result = act(client, cmd).await;
    // Also after a failed send: some copies may be out.
    maybe_flush(&built).await?;
    result
}

async fn act(client: &DmpClient, cmd: GroupCmd) -> Result<()> {
    let mut claim_via = Vec::new();
    match cmd {
        GroupCmd::Create {
            name,
            contacts,
            via,
        } => {
            let group = client.create_group(&name, &strs(&contacts))?;
            println!("made {:?} ({})", group.name, short(&group.id));
            claim_via = via.claim_via;
        }
        GroupCmd::List => {
            let groups = client.groups()?;
            if groups.is_empty() {
                println!("(no groups)");
            }
            for group in groups {
                println!(
                    "{}  {:<8} {:>2} people  {:?}  (by {})",
                    short(&group.id),
                    state(&group),
                    group.members.len(),
                    group.name,
                    group.owner,
                );
            }
            return Ok(());
        }
        GroupCmd::Show { group } => {
            show(&find(client, &group)?);
            return Ok(());
        }
        GroupCmd::Add {
            group,
            contacts,
            via,
        } => {
            let group = find(client, &group)?;
            client.add_group_members(&group.id, &strs(&contacts))?;
            claim_via = via.claim_via;
        }
        GroupCmd::Remove { group, address } => {
            let group = find(client, &group)?;
            client.remove_group_member(&group.id, &address)?;
        }
        GroupCmd::Rename { group, name } => {
            let group = find(client, &group)?;
            client.rename_group(&group.id, &name)?;
        }
        GroupCmd::Close { group } => client.close_group(&find(client, &group)?.id)?,
        GroupCmd::Join { group } => {
            let group = client.join_group(&find(client, &group)?.id)?;
            println!("joined {:?}", group.name);
        }
        GroupCmd::Ignore { group } => client.ignore_group(&find(client, &group)?.id)?,
        GroupCmd::Leave { group } => client.leave_group(&find(client, &group)?.id)?,
        GroupCmd::Send {
            group,
            message,
            ttl,
            retry,
            to,
        } => {
            let group = find(client, &group)?;
            let retry = retry.map(|id| message_id(&id)).transpose()?;
            return send(client, &group, message, ttl, retry, &to).await;
        }
    }
    sync(client, &claim_via).await;
    Ok(())
}

/// Send what groups still have to say. A failure is only reported, because
/// the change itself is stored and will be sent later.
pub async fn sync(client: &DmpClient, claim_via: &[String]) {
    match client.sync_groups(&strs(claim_via)).await {
        Ok(failures) => {
            for f in failures {
                eprintln!(
                    "note: {} could not be told about a group change: {}. \
                     `dnsmesh recv` tries again after five minutes.",
                    f.address, f.reason
                );
            }
        }
        Err(e) => eprintln!("note: group changes could not be sent: {e}"),
    }
}

async fn send(
    client: &DmpClient,
    group: &Group,
    message: Option<String>,
    ttl: u64,
    retry: Option<[u8; 16]>,
    to: &[String],
) -> Result<()> {
    let mut given = String::new();
    let text = if let Some(text) = message {
        given = format!(" --message={}", quoted(&text));
        text.into_bytes()
    } else {
        let mut text = Vec::new();
        std::io::stdin()
            .read_to_end(&mut text)
            .context("reading the message from stdin")?;
        text
    };
    let options = GroupSendOptions {
        ttl_seconds: ttl,
        retry: retry.map(|message_id| GroupRetry { message_id, to }),
    };
    let sent = client
        .send_group_message(&group.id, &text, &options)
        .await?;
    let id = hex::encode(sent.message_id);
    println!("{id}");

    // An address that is not in the group gets no copy and no answer.
    for address in to {
        if !sent.copies.iter().any(|c| c.address == *address) {
            eprintln!("note: {address} is not in the group, so nothing was sent");
        }
    }
    let mut again = String::new();
    let mut failed = 0;
    for copy in &sent.copies {
        if let Some(error) = &copy.error {
            eprintln!("not sent to {}: {error}", copy.address);
            again.push_str(" --to ");
            again.push_str(&copy.address);
            failed += 1;
        }
    }
    if failed > 0 {
        let how = if given.is_empty() {
            "give this command the same text on stdin"
        } else {
            "use"
        };
        bail!(
            "{failed} of {} copies were not sent. To send the same text only to them, {how}:\n  \
             dnsmesh group send {} --ttl {ttl} --retry {id}{again}{given}",
            sent.copies.len(),
            hex::encode(group.id),
        );
    }
    Ok(())
}

/// `text` as one word for a shell.
fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

fn show(group: &Group) {
    println!("name:   {:?}", group.name);
    println!("id:     {}", hex::encode(group.id));
    println!("state:  {}", state(group));
    for member in &group.members {
        println!("  {}{}", member.address, notes(member));
    }
}

fn notes(member: &GroupMember) -> String {
    let notes: Vec<&str> = [
        (member.is_me, "you"),
        (member.is_owner, "made the group"),
        (member.joined == Some(false), "not joined yet"),
        (member.has_left, "left"),
        (member.blocked, "blocked by you"),
        (
            member.key_conflict,
            "has other keys than your contact, gets no messages from you",
        ),
    ]
    .into_iter()
    .filter_map(|(on, text)| on.then_some(text))
    .collect();
    if notes.is_empty() {
        String::new()
    } else {
        format!("  ({})", notes.join(", "))
    }
}

pub fn state(group: &Group) -> &'static str {
    match group.state {
        GroupState::Invited => "invited",
        GroupState::Joined => "joined",
        GroupState::Left => "left",
        GroupState::Ignored => "ignored",
        GroupState::Closed => "closed",
    }
}

/// The group meant by `wanted`: its whole name, or the start of its id. Other
/// people choose names, so a whole id always wins.
fn find(client: &DmpClient, wanted: &str) -> Result<Group> {
    pick(client.groups()?, wanted)
}

fn pick(groups: Vec<Group>, wanted: &str) -> Result<Group> {
    let id = wanted.to_ascii_lowercase();
    if let Some(group) = groups.iter().find(|g| hex::encode(g.id) == id) {
        return Ok(group.clone());
    }
    let by_id = |g: &Group| id.len() >= 4 && hex::encode(g.id).starts_with(&id);
    let mut found: Vec<Group> = groups
        .into_iter()
        .filter(|g| g.name == wanted || by_id(g))
        .collect();
    match found.len() {
        0 => Err(anyhow!("no group {wanted:?}. See `dnsmesh group list`")),
        1 => Ok(found.remove(0)),
        _ => {
            let ids: Vec<String> = found.iter().map(|g| short(&g.id)).collect();
            Err(anyhow!(
                "more than one group is called {wanted:?}. Use an id instead: {}",
                ids.join(", ")
            ))
        }
    }
}

pub fn short(id: &[u8; 16]) -> String {
    hex::encode(&id[..4])
}

fn message_id(text: &str) -> Result<[u8; 16]> {
    hex::decode(text)
        .ok()
        .and_then(|id| id.try_into().ok())
        .ok_or_else(|| anyhow!("--retry needs the 32-character id that `group send` printed"))
}

fn strs(list: &[String]) -> Vec<&str> {
    list.iter().map(String::as_str).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(id: [u8; 2], name: &str) -> Group {
        let mut full = [0; 16];
        full[..2].copy_from_slice(&id);
        Group {
            id: full,
            name: name.to_string(),
            state: GroupState::Joined,
            owned: false,
            owner: String::new(),
            version: 1,
            members: Vec::new(),
        }
    }

    #[test]
    fn a_group_is_found_by_name_or_id() {
        let all = || {
            vec![
                group([0xab, 0xcd], "Club"),
                group([0xab, 0xce], "Club"),
                group([0x12, 0x34], "Dinner"),
            ]
        };
        assert_eq!(pick(all(), "Dinner").unwrap().id[0], 0x12);
        assert_eq!(pick(all(), "ABCE").unwrap().id[1], 0xce);
        let full = hex::encode(all()[0].id);
        let mut groups = all();
        groups.insert(0, group([0x99, 0x99], &full));
        assert_eq!(pick(groups, &full).unwrap().id[0], 0xab);
        for (wanted, reason) in [
            ("Club", "abcd0000, abce0000"),
            ("dinner", "no group"),
            // Too short to be meant as an id.
            ("123", "no group"),
            ("", "no group"),
        ] {
            let error = pick(all(), wanted).unwrap_err().to_string();
            assert!(error.contains(reason), "{wanted}: {error}");
        }
    }

    #[test]
    fn a_shell_reads_a_quoted_text_as_it_was() {
        let text = "It's $HOME `date` \"x\" \\ !\n-- ok";
        let output = std::process::Command::new("sh")
            .args(["-c", &format!("printf %s {}", quoted(text))])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8(output.stdout).unwrap(), text);
    }

    #[test]
    fn a_message_id_is_32_hex_characters() {
        assert_eq!(message_id(&"0f".repeat(16)).unwrap(), [15; 16]);
        assert!(message_id(&"0f".repeat(15)).is_err());
        assert!(message_id("x").is_err());
    }
}
