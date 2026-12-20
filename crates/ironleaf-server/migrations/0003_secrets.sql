-- Secrets (docs/PLAN.md §5 to §8 and §12). Text only so far; `blobs` and the
-- `closing` state are ready for files.
--
-- The rules that matter most are enforced here as well as in the code: every
-- secret dies within 30 days, views never pass their limit, a destroyed secret
-- keeps no keys, and nothing loosens a secret once it is published.

CREATE TABLE secrets (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    -- No secret without a vault, whose key seals it.
    owner_id      INTEGER NOT NULL REFERENCES vaults(user_id) ON DELETE CASCADE,
    -- `closing`: its last view is used, but that view's downloads may finish.
    state         TEXT NOT NULL CHECK (state IN ('draft', 'live', 'closing', 'destroyed')),

    -- Sealed with the owner's data key, except `token_hash`, the SHA-256 that
    -- links are looked up by. A draft has no link yet.
    cek           BLOB,
    token_hash    BLOB UNIQUE,
    token         BLOB,
    password      BLOB,
    label         BLOB,

    access        TEXT NOT NULL CHECK (access IN ('link', 'users', 'chosen')),
    has_password  INTEGER NOT NULL CHECK (has_password IN (0, 1)),
    -- NULL: only time ends it.
    view_limit    INTEGER CHECK (view_limit BETWEEN 1 AND 1000),
    views         INTEGER NOT NULL DEFAULT 0 CHECK (views >= 0),
    -- Plaintext bytes of everything in it.
    size          INTEGER NOT NULL CHECK (size >= 0),
    -- Seconds, counted from publishing.
    lifetime      INTEGER NOT NULL CHECK (lifetime BETWEEN 1 AND 2592000),

    created_at    INTEGER NOT NULL,
    published_at  INTEGER,
    expires_at    INTEGER,
    destroyed_at  INTEGER,
    reason        TEXT CHECK (reason IN ('expired', 'views', 'revoked')),

    CHECK (view_limit IS NULL OR views <= view_limit),
    CHECK ((state = 'draft') = (published_at IS NULL)),
    CHECK ((published_at IS NULL) = (expires_at IS NULL)),
    CHECK (expires_at <= published_at + 2592000),
    CHECK ((state = 'destroyed') = (destroyed_at IS NOT NULL)),
    CHECK ((destroyed_at IS NULL) = (reason IS NULL)),
    CHECK (state NOT IN ('live', 'closing')
           OR (cek IS NOT NULL AND token_hash IS NOT NULL AND token IS NOT NULL
               AND (password IS NOT NULL) = has_password)),
    CHECK (state != 'destroyed'
           OR (cek IS NULL AND token_hash IS NULL AND token IS NULL AND password IS NULL))
);
CREATE INDEX secrets_owner ON secrets(owner_id, id);
CREATE INDEX secrets_expiry ON secrets(expires_at) WHERE state IN ('live', 'closing');

CREATE TRIGGER secrets_never_loosen BEFORE UPDATE ON secrets
WHEN OLD.state != 'draft' AND (
    NEW.id != OLD.id
    OR NEW.owner_id != OLD.owner_id
    OR NEW.state = 'draft'
    OR (OLD.state = 'closing' AND NEW.state = 'live')
    OR (OLD.state = 'destroyed' AND NEW.state != 'destroyed')
    OR NEW.published_at IS NOT OLD.published_at
    OR NEW.expires_at > OLD.expires_at
    OR NEW.access != OLD.access
    OR NEW.has_password != OLD.has_password
    OR NEW.views < OLD.views
    OR (OLD.view_limit IS NOT NULL
        AND (NEW.view_limit IS NULL OR NEW.view_limit > OLD.view_limit))
    OR (NEW.state != 'destroyed'
        AND (NEW.cek IS NOT OLD.cek OR NEW.token_hash IS NOT OLD.token_hash
             OR NEW.password IS NOT OLD.password))
)
BEGIN
    SELECT RAISE(ABORT, 'a published secret can only be tightened');
END;

-- The chosen people, by user ID, for access = 'chosen'.
CREATE TABLE secret_viewers (
    secret_id  INTEGER NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (secret_id, user_id)
) WITHOUT ROWID;
CREATE INDEX secret_viewers_user ON secret_viewers(user_id);

CREATE TRIGGER secret_viewers_never_added BEFORE INSERT ON secret_viewers
WHEN (SELECT state FROM secrets WHERE id = NEW.secret_id) IS NOT 'draft'
BEGIN
    SELECT RAISE(ABORT, 'a published secret can only be tightened');
END;
CREATE TRIGGER secret_viewers_never_changed BEFORE UPDATE ON secret_viewers
BEGIN
    SELECT RAISE(ABORT, 'a published secret can only be tightened');
END;

-- One per text or file. The contents are in `data/blobs/<file>`, sealed in
-- chunks with a key derived from the secret's content key and this row's ID.
CREATE TABLE blobs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    secret_id  INTEGER NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('text', 'file')),
    -- A random name, which says nothing about the contents.
    file       TEXT NOT NULL UNIQUE,
    size       INTEGER NOT NULL CHECK (size >= 0),
    -- A file's name and type, sealed with the content key.
    meta       BLOB,
    -- Set once all of it is on disk: a secret can't be published before.
    stored     INTEGER NOT NULL DEFAULT 0 CHECK (stored IN (0, 1)),
    CHECK ((kind = 'file') = (meta IS NOT NULL))
);
CREATE INDEX blobs_secret ON blobs(secret_id);
CREATE UNIQUE INDEX blobs_one_text ON blobs(secret_id) WHERE kind = 'text';
