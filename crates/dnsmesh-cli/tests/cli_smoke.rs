//! M4 gate proxy: drive the `dnsmesh` binary at the process boundary.
//!
//! Each test runs in a fresh `DMP_CONFIG_HOME` tempdir and supplies the
//! passphrase via the `--insecure-passphrase-env` opt-in so we never
//! prompt. Everything that matters for the M4 gate — init, identity
//! show, contacts add+list — is exercised here.

use std::process::Command;

use assert_cmd::prelude::*;
use predicates::prelude::*;
use tempfile::TempDir;

const PASSPHRASE: &str = "smoke-test-passphrase";

/// Build a clean `Command` whose env points the CLI at `home` for both
/// config and HOME (so default_db_path resolves there too).
fn dnsmesh(home: &TempDir) -> Command {
    let mut cmd = Command::cargo_bin("dnsmesh").expect("binary built");
    cmd.env_remove("DMP_CONFIG")
        .env("DMP_CONFIG_HOME", home.path())
        .env("HOME", home.path())
        .env("DMP_PASSPHRASE", PASSPHRASE)
        .env("DMP_INSECURE_PASSPHRASE_ENV", "DMP_PASSPHRASE");
    cmd
}

#[test]
fn help_exits_zero_and_mentions_dmp() {
    let mut cmd = Command::cargo_bin("dnsmesh").expect("binary built");
    cmd.arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("DMP"));
}

#[test]
fn version_exits_zero() {
    let mut cmd = Command::cargo_bin("dnsmesh").expect("binary built");
    cmd.arg("--version").assert().success();
}

#[test]
fn init_then_identity_show_then_contacts_round_trip() {
    let home = TempDir::new().unwrap();

    // init
    dnsmesh(&home)
        .args(["init", "alice", "--domain", "mesh.local"])
        .assert()
        .success()
        .stdout(predicate::str::contains("alice@mesh.local"));

    // identity show — should print a 64-char hex pubkey.
    dnsmesh(&home)
        .args(["identity", "show"])
        .assert()
        .success()
        .stdout(predicate::str::contains("username:   alice"))
        .stdout(predicate::str::is_match(r"x25519_pk:\s+[0-9a-f]{64}").unwrap())
        .stdout(predicate::str::is_match(r"ed25519_spk:\s+[0-9a-f]{64}").unwrap());

    // contacts add — uses 32-byte placeholder keys.
    let x25519 = "11".repeat(32);
    let ed25519 = "22".repeat(32);
    dnsmesh(&home)
        .args([
            "contacts",
            "add",
            "bob@mesh.local",
            "--x25519",
            &x25519,
            "--ed25519",
            &ed25519,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("pinned bob@mesh.local"));

    // contacts list — should show the row.
    dnsmesh(&home)
        .args(["contacts", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("bob"))
        .stdout(predicate::str::contains("mesh.local"));
}

#[test]
fn init_refuses_to_overwrite_existing_config() {
    let home = TempDir::new().unwrap();
    dnsmesh(&home)
        .args(["init", "alice", "--domain", "mesh.local"])
        .assert()
        .success();
    dnsmesh(&home)
        .args(["init", "alice", "--domain", "mesh.local"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));
}

#[test]
fn identity_publish_without_publish_block_fails_with_helpful_message() {
    let home = TempDir::new().unwrap();
    dnsmesh(&home)
        .args(["init", "alice", "--domain", "mesh.local"])
        .assert()
        .success();
    dnsmesh(&home)
        .args(["identity", "publish"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("publish:"));
}

/// Every file under `dir` with its bytes, to tell whether a run changed
/// anything on disk.
fn snapshot(dir: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(snapshot(&path));
        } else {
            let bytes = std::fs::read(&path).unwrap();
            out.push((path, bytes));
        }
    }
    out.sort();
    out
}

/// A config written by the Python `dnsmesh` CLI (`CLIConfig.save`). It
/// shares `username`, `domain` and `kdf_salt` with ours, so this CLI used to
/// read it as its own and create its database beside it (#40).
const PYTHON_CONFIG: &str = include_str!("fixtures/python-cli-config.yaml");

#[test]
fn a_python_cli_config_is_refused_and_left_as_it_was() {
    let home = TempDir::new().unwrap();
    std::fs::write(home.path().join("config.yaml"), PYTHON_CONFIG).unwrap();
    let before = snapshot(home.path());

    let commands: &[&[&str]] = &[
        &["identity", "show"],
        &["recv"],
        &["contacts", "list"],
        &["doctor"],
        &["purge", "--yes"],
        &[
            "tsig",
            "register",
            "--node",
            "127.0.0.1:9",
            "--scheme",
            "http",
        ],
    ];
    for args in commands {
        dnsmesh(&home)
            .args(*args)
            .assert()
            .failure()
            .stderr(predicate::str::contains("Python"))
            .stderr(predicate::str::contains("tsig_secret_hex"));
        assert_eq!(
            snapshot(home.path()),
            before,
            "`dnsmesh {}` changed the directory",
            args.join(" ")
        );
    }
    dnsmesh(&home)
        .args(["init", "alice", "--domain", "mesh.local"])
        .assert()
        .failure();
    assert_eq!(snapshot(home.path()), before);
}

/// The Python CLI wrote keys into configs of ours before it learned to
/// refuse them. With our database beside it the config is still ours.
#[test]
fn our_config_with_keys_the_python_cli_added_still_works() {
    let home = TempDir::new().unwrap();
    dnsmesh(&home)
        .args(["init", "alice", "--domain", "mesh.local"])
        .assert()
        .success();
    let path = home.path().join("config.yaml");
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str("verify_pubkey: ''\ncontacts: {}\n");
    std::fs::write(&path, text).unwrap();
    dnsmesh(&home)
        .args(["identity", "show"])
        .assert()
        .success()
        .stdout(predicate::str::contains("username:   alice"));
}

#[cfg(unix)]
#[test]
fn init_writes_the_config_readable_by_its_owner_only() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = TempDir::new().unwrap();
    dnsmesh(&home)
        .args(["init", "alice", "--domain", "mesh.local"])
        .assert()
        .success();
    let mode = std::fs::metadata(home.path().join("config.yaml"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}
