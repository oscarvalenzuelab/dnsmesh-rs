-- V5: key contacts by full address instead of username.
--
-- Usernames are only unique within a zone, so `ana@a.zone` and
-- `ana@b.zone` are two people. With `username` as the primary key, adding
-- the second one replaced the first one's keys.
--
-- sqlite cannot change a primary key in place, so the table is rebuilt.
-- Every existing row has a distinct username, so none can collide here.
CREATE TABLE contacts_v5 (
    username            TEXT    NOT NULL,
    domain              TEXT    NOT NULL DEFAULT '',
    x25519_pk           BLOB    NOT NULL,
    ed25519_spk         BLOB    NOT NULL,
    first_seen_ts       INTEGER NOT NULL,
    require_signing_key INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (username, domain)
);
INSERT INTO contacts_v5
    (username, domain, x25519_pk, ed25519_spk, first_seen_ts, require_signing_key)
SELECT username, domain, x25519_pk, ed25519_spk, first_seen_ts, require_signing_key
FROM contacts;
DROP TABLE contacts;
ALTER TABLE contacts_v5 RENAME TO contacts;
