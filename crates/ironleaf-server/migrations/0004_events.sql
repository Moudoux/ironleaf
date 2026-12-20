-- The audit log (docs/PLAN.md §9). An event goes with its secret, 90 days after
-- that was destroyed or at once with a vault reset.
CREATE TABLE events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    secret_id  INTEGER NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    -- When it happened; of repeats merged into one, the first.
    at         INTEGER NOT NULL,
    -- May be dropped when the log is full. Readable, as that has to be decided
    -- while nobody can open the event.
    noise      INTEGER NOT NULL CHECK (noise IN (0, 1)),
    -- `server` only from while the vault is locked until it's next unlocked.
    sealed_by  TEXT NOT NULL CHECK (sealed_by IN ('owner', 'server')),
    -- What happened and who did it, sealed for this row.
    details    BLOB NOT NULL
);
CREATE INDEX events_secret ON events(secret_id, id);
CREATE INDEX events_noise ON events(secret_id, id) WHERE noise = 1;
CREATE INDEX events_server ON events(secret_id) WHERE sealed_by = 'server';
