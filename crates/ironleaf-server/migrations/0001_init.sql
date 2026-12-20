-- Server-wide values. `key_canary` is sealed with the server key, so the
-- server can refuse to start with another key (db::check_server_key).
CREATE TABLE server_meta (
    name   TEXT PRIMARY KEY,
    value  BLOB NOT NULL
) WITHOUT ROWID;
