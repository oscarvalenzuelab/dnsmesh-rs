-- V7: group messages that arrived. The body is kept only until the message
-- is handed out. The row stays, so that a second copy shows once, and
-- arrived_at is then the time of handing out.
CREATE TABLE group_messages (
    group_id   BLOB    NOT NULL,
    sender_spk BLOB    NOT NULL,
    message_id BLOB    NOT NULL,
    version    INTEGER NOT NULL,
    copy_id    BLOB    NOT NULL,
    sent_at    INTEGER NOT NULL,
    arrived_at INTEGER NOT NULL,
    sender     TEXT,
    body       BLOB,
    PRIMARY KEY (group_id, sender_spk, message_id)
);
CREATE INDEX group_messages_waiting ON group_messages (arrived_at) WHERE body IS NOT NULL;
