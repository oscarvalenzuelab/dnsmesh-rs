//! `dnsmesh recv` — poll mailbox slots, optionally deliver to a Maildir.
//!
//! Without `--maildir` the decrypted messages are emitted to stdout in
//! a human-readable format. With `--maildir` they're written into a
//! standard cur/new/tmp tree mutt can poll. `--watch` re-polls on
//! `--interval` seconds; `--once` (the default) does one pass and
//! exits, which is the right shape for cron and for `set
//! mail_check_recent` setups.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use dnsmesh_client::{DmpClient, GroupState, InboxMessage, Received};
use tokio::time::sleep;

use crate::cli::RecvArgs;
use crate::client_factory::{build_client, maybe_flush, BuiltClient, PassphraseSource};
use crate::commands::group;
use crate::config::ConfigFile;
use crate::mua::maildir as maildir_writer;

pub async fn run(
    args: RecvArgs,
    config_override: Option<&Path>,
    passphrase_env: Option<&str>,
) -> Result<()> {
    let cfg = ConfigFile::load(config_override)?;
    let source = PassphraseSource::from_cli(passphrase_env);
    let built = build_client(&cfg, source).await?;

    if args.watch {
        let interval = Duration::from_secs(args.interval.max(1));
        loop {
            poll_once(&built, args.maildir.as_deref(), &args.claim_via).await?;
            // Flush each pass so an external observer (a watching test,
            // mutt's poll loop) sees the prekey-consume deletes that
            // receive performs. The watch loop never returns from this
            // function, so the after-loop flush below would never fire.
            maybe_flush(&built).await?;
            sleep(interval).await;
        }
    } else {
        poll_once(&built, args.maildir.as_deref(), &args.claim_via).await?;
    }
    maybe_flush(&built).await?;
    Ok(())
}

async fn poll_once(
    built: &BuiltClient,
    maildir_root: Option<&Path>,
    claim_via: &[String],
) -> Result<()> {
    let client = &built.client;
    let invites = open_invites(client)?;
    // Handed out before asking another server, because it comes only once.
    let inbox = client
        .receive_messages_reporting()
        .await
        .context("polling mailbox slots")?;
    hand_out(client, maildir_root, &inbox.messages).await?;
    let mut shown = inbox.messages.len();
    let mut unchecked = report_unchecked(&inbox);
    // Each `--claim-via` provider zone gets its own sweep through the
    // claim path. Replay-cache + intro-queue routing are shared, so
    // double-discovery (one zone publishes for the same message twice,
    // or own-zone walk also picks it up) deduplicates cleanly.
    for zone in claim_via {
        let from_claims = client
            .receive_via_claim_reporting(zone)
            .await
            .with_context(|| format!("polling claim provider zone {zone}"))?;
        hand_out(client, maildir_root, &from_claims.messages).await?;
        shown += from_claims.messages.len();
        unchecked += report_unchecked(&from_claims);
    }
    if shown == 0 && unchecked == 0 && maildir_root.is_none() {
        println!("(no new messages)");
    }
    for (id, invite) in open_invites(client)? {
        if !invites.contains_key(&id) {
            eprintln!("{invite}");
        }
    }
    // Without a writer everything would count as sent.
    if built.publish_configured {
        group::sync(client, claim_via).await;
    }
    Ok(())
}

/// Say on stderr that some messages could not be checked. They stay unread
/// and come again on the next check.
fn report_unchecked(received: &Received) -> usize {
    if let Some(e) = &received.error {
        eprintln!(
            "some messages could not be checked ({}), they come again next time: {e}",
            received.unchecked
        );
    }
    received.unchecked
}

fn open_invites(client: &DmpClient) -> Result<BTreeMap<[u8; 16], String>> {
    let groups = client.groups()?;
    Ok(groups
        .into_iter()
        .filter(|g| g.state == GroupState::Invited)
        .map(|g| {
            let id = group::short(&g.id);
            let text = format!(
                "{} invites you to the group {:?}. To join:\n  dnsmesh group join {id}",
                g.owner, g.name
            );
            (g.id, text)
        })
        .collect())
}

async fn hand_out(
    client: &DmpClient,
    maildir_root: Option<&Path>,
    inbox: &[InboxMessage],
) -> Result<()> {
    if inbox.is_empty() {
        return Ok(());
    }

    if let Some(root) = maildir_root {
        // Build an spk → "user@domain" map ONCE per poll so the
        // Maildir writer can stamp the real address into From: for
        // pinned senders. Without this every delivered message had a
        // synthetic `dmp-<spk>@dmp.local` From: header — replies in
        // mutt would land at that nonexistent address. Looking up
        // per-message would issue N sqlite queries; one bulk fetch
        // is fine.
        let address_by_spk = build_spk_address_map(client).await?;
        for msg in inbox {
            let resolved = match &msg.group {
                Some(g) if g.key_conflict => None,
                Some(g) => Some(g.sender.as_str()),
                None => address_by_spk
                    .get(&msg.sender_signing_pk)
                    .map(String::as_str),
            };
            let id = maildir_writer::deliver(root, msg, resolved)
                .with_context(|| format!("delivering to {}", root.display()))?;
            println!(
                "delivered {} to {}/new/{}",
                short_id(msg),
                root.display(),
                id
            );
        }
    } else {
        let labels: HashMap<[u8; 16], String> = client
            .groups()?
            .into_iter()
            .map(|g| {
                // Quoted, because somebody else chose the name.
                let label = format!("{:?} {}", g.name, group::short(&g.id));
                (g.id, label)
            })
            .collect();
        for msg in inbox {
            print_human(msg, &labels);
        }
    }
    Ok(())
}

/// Pull the contact store and produce an `spk → "user@domain"` map.
/// Runs once per poll iteration so every Maildir delivery in that
/// pass shares the same snapshot.
async fn build_spk_address_map(client: &DmpClient) -> Result<HashMap<[u8; 32], String>> {
    let contacts = client
        .list_contacts()
        .await
        .context("loading pinned contacts for sender-address resolution")?;
    let mut out = HashMap::with_capacity(contacts.len());
    for c in contacts {
        out.insert(c.ed25519_spk, format!("{}@{}", c.username, c.domain));
    }
    Ok(out)
}

fn short_id(msg: &InboxMessage) -> String {
    let s = hex::encode(msg.msg_id);
    s[..s.len().min(12)].to_string()
}

fn print_human(msg: &InboxMessage, group_labels: &HashMap<[u8; 16], String>) {
    let sender = hex::encode(msg.sender_signing_pk);
    let short_sender = &sender[..sender.len().min(16)];
    let msg_id = hex::encode(msg.msg_id);
    // Show the SPK-verified envelope label when present; fall back
    // to the SPK hex for v1 (no envelope) or label-failed-verify
    // cases. `sender_label` arrives populated only when the
    // inbound DMPv2 envelope's `from` claim resolved back to an
    // IdentityRecord pinning the same Ed25519 key as the manifest.
    let label = if let Some(tag) = &msg.group {
        let group = group_labels
            .get(&tag.group_id)
            .map_or("group", String::as_str);
        print!("[{group}] ");
        if tag.key_conflict {
            print!("(not the key you have for this contact) ");
        }
        Some(&tag.sender)
    } else {
        msg.sender_label.as_ref()
    };
    match label {
        Some(label) => println!(
            "from {label} ({short_sender}…)  msg_id={msg_id}  ts={}",
            msg.timestamp
        ),
        None => println!(
            "from {short_sender}…  msg_id={msg_id}  ts={}",
            msg.timestamp
        ),
    }
    match std::str::from_utf8(&msg.plaintext) {
        Ok(text) => println!("{}", indented(text)),
        Err(_) => println!("  (binary, {} bytes)", msg.plaintext.len()),
    }
    println!();
}

/// Every line of `text` set in, and nothing in it that moves the cursor. It
/// could look like the start of somebody else's message otherwise.
fn indented(text: &str) -> String {
    let mut out = String::from("  ");
    for c in text.replace("\r\n", "\n").chars() {
        match c {
            '\n' => out.push_str("\n  "),
            c if c.is_control() && c != '\t' => out.extend(c.escape_default()),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_cannot_look_like_another_message() {
        assert_eq!(indented("Hé 🎉\tok"), "  Hé 🎉\tok");
        assert_eq!(indented(""), "  ");
        assert_eq!(
            indented("a\r\n[\"Club\" 12345678] from ana\r\u{1b}[2K\u{9b}b\n"),
            "  a\n  [\"Club\" 12345678] from ana\\r\\u{1b}[2K\\u{9b}b\n  "
        );
    }
}
