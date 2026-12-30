-- The clipboard (docs/PLAN.md §17): texts and files that only their owner can
-- get at, from any of their devices. Apart from `secrets`, so that nothing here
-- has a link, a viewer or a log, and no code for links can reach it.
--
-- One row is one text or one file. It is erased, row and all, when its time is
-- up or its owner clears it.

CREATE TABLE clips (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    -- No clip without a vault, whose key seals it.
    owner_id    INTEGER NOT NULL REFERENCES vaults(user_id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('text', 'file')),
    -- Its content key, sealed with the owner's data key.
    cek         BLOB NOT NULL,
    -- The contents are in `data/blobs/<file>`, a random name.
    file        TEXT NOT NULL UNIQUE,
    size        INTEGER NOT NULL CHECK (size >= 0),
    -- A file's name and type, sealed with the content key.
    meta        BLOB,
    -- Seconds, counted from when all of it was there.
    lifetime    INTEGER NOT NULL CHECK (lifetime BETWEEN 1 AND 604800),

    created_at  INTEGER NOT NULL,
    -- Both NULL until all of it is on disk.
    added_at    INTEGER,
    expires_at  INTEGER,

    CHECK ((kind = 'file') = (meta IS NOT NULL)),
    CHECK ((added_at IS NULL) = (expires_at IS NULL)),
    CHECK (expires_at <= added_at + 604800)
);
CREATE INDEX clips_owner ON clips(owner_id, id);
CREATE INDEX clips_expiry ON clips(expires_at);

CREATE TRIGGER clips_never_extended BEFORE UPDATE ON clips
WHEN OLD.added_at IS NOT NULL AND (
    NEW.id != OLD.id
    OR NEW.owner_id != OLD.owner_id
    OR NEW.added_at IS NOT OLD.added_at
    OR NEW.expires_at IS NULL
    OR NEW.expires_at > OLD.expires_at
)
BEGIN
    SELECT RAISE(ABORT, 'a clip never lives longer');
END;
