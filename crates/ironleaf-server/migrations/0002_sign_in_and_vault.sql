-- Sign-in and the vault (docs/PLAN.md §4 and §11), from Ferrofluid.
--
-- AUTOINCREMENT: an ID is never given out twice, so a new user or session can't
-- inherit what something in memory or a log still says about an old one.

CREATE TABLE users (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    -- Who someone is: the provider and its ID for them, never their email.
    issuer      TEXT NOT NULL,
    sub         TEXT NOT NULL,
    email       TEXT,
    name        TEXT,
    created_at  INTEGER NOT NULL,
    UNIQUE (issuer, sub)
);

-- The cookie's value is stored only as its SHA-256.
CREATE TABLE sessions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash    BLOB NOT NULL UNIQUE,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- "Firefox on Linux", for the list of signed-in devices.
    device_name   TEXT,
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    last_used_at  INTEGER NOT NULL
);
CREATE INDEX sessions_expiry ON sessions(expires_at);
CREATE INDEX sessions_user ON sessions(user_id);

-- Sign-ins under way at the provider: single use, 10 minutes.
CREATE TABLE oidc_pending (
    state          TEXT PRIMARY KEY,
    nonce          TEXT NOT NULL,
    pkce_verifier  TEXT NOT NULL,
    return_to      TEXT NOT NULL,
    created_at     INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE vaults (
    user_id     INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    created_at  INTEGER NOT NULL
);

-- Passkeys that unlock a vault through the WebAuthn PRF extension; they don't
-- sign anyone in. `id` is the credential ID (base64url); `data` is
-- webauthn-rs's Passkey, sealed with the server key.
CREATE TABLE passkeys (
    id            TEXT PRIMARY KEY,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    data          BLOB NOT NULL,
    created_at    INTEGER NOT NULL,
    last_used_at  INTEGER
);
CREATE INDEX passkeys_user ON passkeys(user_id);

-- Each row holds the user's data key, sealed with a key derived from a
-- passkey's PRF output, a passphrase or the recovery code, and sealed again
-- with the server key.
CREATE TABLE unlockers (
    id            TEXT PRIMARY KEY,
    user_id       INTEGER NOT NULL REFERENCES vaults(user_id) ON DELETE CASCADE,
    kind          TEXT NOT NULL CHECK (kind IN ('prf', 'passphrase', 'recovery')),
    passkey_id    TEXT REFERENCES passkeys(id) ON DELETE CASCADE,
    salt          BLOB NOT NULL,
    -- Argon2id parameters, passphrase only.
    params        TEXT,
    wrapped       BLOB NOT NULL,
    created_at    INTEGER NOT NULL,
    last_used_at  INTEGER,
    CHECK ((kind = 'prf') = (passkey_id IS NOT NULL)),
    CHECK ((kind = 'passphrase') = (params IS NOT NULL))
);
CREATE INDEX unlockers_user ON unlockers(user_id);
CREATE UNIQUE INDEX unlockers_passkey ON unlockers(passkey_id) WHERE passkey_id IS NOT NULL;
-- At most one passphrase and one recovery code per user.
CREATE UNIQUE INDEX unlockers_single ON unlockers(user_id, kind)
    WHERE kind IN ('passphrase', 'recovery');
