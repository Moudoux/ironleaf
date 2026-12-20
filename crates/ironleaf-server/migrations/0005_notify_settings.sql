-- Switchboard notifications (docs/PLAN.md §10). Someone without a row has the
-- defaults. A vault reset deletes it.
CREATE TABLE notify_settings (
    user_id          INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    -- The user's own source token, sealed with the server key: it has to work
    -- while their vault is locked.
    token            BLOB,
    waiting          INTEGER NOT NULL DEFAULT 1 CHECK (waiting IN (0, 1)),
    viewed           INTEGER NOT NULL DEFAULT 1 CHECK (viewed IN (0, 1)),
    last_view        INTEGER NOT NULL DEFAULT 1 CHECK (last_view IN (0, 1)),
    wrong_passwords  INTEGER NOT NULL DEFAULT 1 CHECK (wrong_passwords IN (0, 1)),
    expired          INTEGER NOT NULL DEFAULT 0 CHECK (expired IN (0, 1)),
    recovery         INTEGER NOT NULL DEFAULT 1 CHECK (recovery IN (0, 1)),
    -- Whether the secret's label is included.
    label            INTEGER NOT NULL DEFAULT 0 CHECK (label IN (0, 1))
);
