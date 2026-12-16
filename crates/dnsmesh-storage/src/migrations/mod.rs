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

        let rows: Vec<(String, String, Vec<u8>, Vec<u8>, i64, i64)> = conn
            .prepare(
                "SELECT username, domain, x25519_pk, ed25519_spk, first_seen_ts, \
                 require_signing_key FROM contacts ORDER BY username",
            )
            .unwrap()
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            rows,
            [
                ("ana".into(), "a.zone".into(), vec![1], vec![2], 111, 1),
                ("bob".into(), String::new(), vec![3], vec![4], 222, 0),
            ]
        );
        // The same username in another zone is now a second row.
        conn.execute_batch(
            "INSERT INTO contacts (username, x25519_pk, ed25519_spk, first_seen_ts, domain) \
             VALUES ('ana', x'05', x'06', 333, 'b.zone');",
        )
        .unwrap();
    }
}
