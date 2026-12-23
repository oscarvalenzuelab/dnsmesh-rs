-- V8: a prekey can stop being published while it can still open messages.
--
-- When this computer takes over an account that was in use on another
-- computer, every prekey it already holds (including ones copied in by an
-- import) may also be held by that other computer. Those keep opening
-- messages already sent to them, but must never be advertised again, or a
-- sender's message could be opened on both computers. New rows default to
-- publishable.
ALTER TABLE prekeys ADD COLUMN publishable INTEGER NOT NULL DEFAULT 1;
