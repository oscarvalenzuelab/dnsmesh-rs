//! Embedded sqlite migrations driven by `refinery`.
//!
//! Versioning lives in the filenames inside `migrations/` (`V1__*.sql`,
//! `V2__*.sql`, ...) and is interpreted by `refinery::embed_migrations!`.
//! Each migration is applied exactly once per database file; refinery
//! tracks state in its own `refinery_schema_history` table.
//!
//! Schema changes happen here. The store modules call
//! [`runner`] from [`crate::connection::OpenedDb::open`] to bring a
//! freshly-opened db file up to the current schema version.

refinery::embed_migrations!("src/migrations");

pub use migrations::runner;

#[cfg(test)]
mod tests {
    use refinery::Target;
    use rusqlite::Connection;

    /// Upgrading an existing database must not lose or alter a contact.
    #[test]
    fn v5_keeps_every_existing_contact() {
        let mut conn = Connection::open_in_memory().unwrap();
        super::runner()
            .set_target(Target::Version(4))
            .run(&mut conn)
            .unwrap();
        conn.execute_batch(
            "INSERT INTO contacts \
             (username, x25519_pk, ed25519_spk, first_seen_ts, require_signing_key, domain) \
             VALUES ('ana', x'01', x'02', 111, 1, 'a.zone'), ('bob', x'03', x'04', 222, 0, '');",
        )
        .unwrap();

        super::runner().run(&mut conn).unwrap();

        let rows: Vec<String> = conn
            .prepare(
                "SELECT username || '|' || domain || '|' || hex(x25519_pk) || '|' || \
                 hex(ed25519_spk) || '|' || first_seen_ts || '|' || require_signing_key \
                 FROM contacts ORDER BY username",
            )
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rows, ["ana|a.zone|01|02|111|1", "bob||03|04|222|0"]);
        // The same username in another zone is now a second row.
        conn.execute_batch(
            "INSERT INTO contacts (username, x25519_pk, ed25519_spk, first_seen_ts, domain) \
             VALUES ('ana', x'05', x'06', 333, 'b.zone');",
        )
        .unwrap();
        let anas: i64 = conn
            .query_row(
                "SELECT count(*) FROM contacts WHERE username = 'ana'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(anas, 2);
    }

    #[test]
    fn v6_and_v7_add_empty_group_tables_to_an_existing_database() {
        let mut conn = Connection::open_in_memory().unwrap();
        super::runner()
            .set_target(Target::Version(5))
            .run(&mut conn)
            .unwrap();
        conn.execute_batch(
            "INSERT INTO contacts (username, x25519_pk, ed25519_spk, first_seen_ts, domain) \
             VALUES ('ana', x'01', x'02', 111, 'a.zone');",
        )
        .unwrap();
        super::runner().run(&mut conn).unwrap();
        let counts: (i64, i64, i64) = conn
            .query_row(
                "SELECT (SELECT count(*) FROM contacts), (SELECT count(*) FROM groups), \
                 (SELECT count(*) FROM group_members) + (SELECT count(*) FROM group_messages)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(counts, (1, 0, 0));
    }
}
