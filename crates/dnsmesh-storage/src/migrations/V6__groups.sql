-- V6: group chats and who is in them.
CREATE TABLE groups (
    group_id    BLOB    PRIMARY KEY,
    nonce       BLOB    NOT NULL,
    name        TEXT    NOT NULL,
    owner_spk   BLOB    NOT NULL,
    version     INTEGER NOT NULL,
    state       TEXT    NOT NULL,
    changed_at  INTEGER NOT NULL,
    ack_due     INTEGER NOT NULL DEFAULT 0,
    ask_due     INTEGER NOT NULL DEFAULT 0,
    last_ask_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE group_members (
    group_id      BLOB    NOT NULL REFERENCES groups (group_id) ON DELETE CASCADE,
    ed25519_spk   BLOB    NOT NULL,
    position      INTEGER NOT NULL,
    address       TEXT    NOT NULL,
    x25519_pk     BLOB    NOT NULL,
    since         INTEGER NOT NULL,
    has_left      INTEGER NOT NULL DEFAULT 0,
    removed       INTEGER NOT NULL DEFAULT 0,
    acked_version INTEGER NOT NULL DEFAULT 0,
    added_at      INTEGER NOT NULL,
    notice_due    INTEGER NOT NULL DEFAULT 0,
    last_try_at   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (group_id, ed25519_spk)
);
