//! Three people and a group, through the `dnsmesh` binary. They share an
//! in-memory server that is kept in a file between commands.

use std::path::Path;
use std::process::Command;

use assert_cmd::cargo::CommandCargoExt;
use tempfile::TempDir;

struct Person<'a> {
    name: &'static str,
    root: &'a Path,
}

impl Person<'_> {
    /// Run a command. Returns whether it worked and all it printed.
    fn run(&self, args: &[&str]) -> (bool, String) {
        let home = self.root.join(self.name);
        std::fs::create_dir_all(&home).unwrap();
        let output = Command::cargo_bin("dnsmesh")
            .unwrap()
            .env_remove("DMP_CONFIG")
            .env("DMP_CONFIG_HOME", &home)
            .env("HOME", &home)
            .env(
                "DMP_TEST_INMEMORY_STORE_FILE",
                self.root.join("server.json"),
            )
            .env("PASS", format!("passphrase of {}", self.name))
            .env("DMP_INSECURE_PASSPHRASE_ENV", "PASS")
            .args(args)
            .output()
            .unwrap();
        let mut text = String::from_utf8(output.stdout).unwrap();
        text.push_str(&String::from_utf8(output.stderr).unwrap());
        (output.status.success(), text)
    }

    fn ok(&self, args: &[&str]) -> String {
        let (worked, text) = self.run(args);
        assert!(worked, "{} {args:?}: {text}", self.name);
        text
    }

    fn fails(&self, args: &[&str]) -> String {
        let (worked, text) = self.run(args);
        assert!(!worked, "{} {args:?}: {text}", self.name);
        text
    }
}

#[test]
fn three_people_talk_in_a_group() {
    let root = TempDir::new().unwrap();
    let [ana, bob, kim] = ["ana", "bob", "kim"].map(|name| Person {
        name,
        root: root.path(),
    });
    for person in [&ana, &bob, &kim] {
        person.ok(&["init", person.name, "--domain", "mesh.local"]);
        person.ok(&["identity", "publish"]);
        person.ok(&["identity", "refresh-prekeys", "--count", "20"]);
    }
    ana.ok(&["contacts", "add", "bob@mesh.local"]);
    ana.ok(&["contacts", "add", "kim@mesh.local"]);
    bob.ok(&["contacts", "add", "ana@mesh.local"]);

    assert!(ana.ok(&["group", "list"]).contains("no groups"));
    ana.ok(&[
        "group",
        "create",
        "Dinner club",
        "bob@mesh.local",
        "kim@mesh.local",
    ]);

    // Bob knows ana and kim does not.
    assert!(!bob.ok(&["recv"]).contains("invites"));
    let invite = kim.ok(&["recv"]);
    assert!(invite.contains("ana@mesh.local invites you to the group \"Dinner club\""));
    assert!(!kim.ok(&["recv"]).contains("invites"), "said once");
    kim.ok(&["group", "join", "Dinner club"]);
    ana.ok(&["recv"]);
    let shown = ana.ok(&["group", "show", "Dinner club"]);
    assert!(shown.contains("ana@mesh.local  (you, made the group)"));
    assert!(shown.contains("kim@mesh.local\n"), "{shown}");

    let listed = kim.ok(&["group", "list"]);
    let short = listed.split(' ').next().unwrap();
    let sent = kim.ok(&["group", "send", "Dinner club", "--message", "Friday?"]);
    let id = sent.trim();
    for person in [&ana, &bob] {
        let got = person.ok(&["recv"]);
        let from = format!("[\"Dinner club\" {short}] from kim@mesh.local");
        assert!(got.contains(&from), "{got}");
        assert!(got.contains("Friday?"));
    }
    let again = [
        "group",
        "send",
        "Dinner club",
        "--message",
        "Friday?",
        "--retry",
        id,
        "--to",
        "bob@mesh.local",
        "--to",
        "eve@mesh.local",
    ];
    assert!(kim
        .ok(&again)
        .contains("eve@mesh.local is not in the group"));
    assert!(bob.ok(&["recv"]).contains("no new messages"));

    assert!(bob
        .fails(&["group", "rename", "Dinner club", "Mine"])
        .contains("only the person who made the group"));
    assert!(bob.fails(&["group", "show", "Lunch"]).contains("no group"));
    ana.ok(&["group", "rename", "Dinner club", "Lunch"]);
    ana.ok(&["group", "remove", "Lunch", "bob@mesh.local"]);
    bob.ok(&["recv"]);
    assert!(bob.ok(&["group", "list"]).contains("closed"));
    // By id, because the new name may or may not have come before the end.
    let refusal = bob.fails(&["group", "send", short, "--message", "Hey"]);
    assert!(refusal.contains("not in that group"), "{refusal}");

    kim.ok(&["recv"]);
    kim.ok(&["group", "leave", "Lunch"]);
    ana.ok(&["recv"]);
    assert!(!ana.ok(&["group", "show", "Lunch"]).contains("kim"));
    ana.ok(&["group", "close", "Lunch"]);
    assert!(ana.ok(&["group", "list"]).contains("closed"));
}
