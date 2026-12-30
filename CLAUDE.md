# Ironleaf

A web app for sharing secrets (text and files) that destroy themselves, for a Raspberry Pi 4
(arm64) on a LAN and tailnet. `docs/PLAN.md` is the design source of truth: read it before
changing anything, and update it when a decision changes. Its §14 says what is built.

## Layout

- `crates/ironleaf-server`: the axum binary. `main.rs` (commands, startup, `AppState`),
  `config.rs` (`IRONLEAF_*`), `http.rs` (router, headers, web app), `auth/` (OIDC, sessions, CSRF
  header), `vault/` (data keys, unlocking), `secrets/` (`routes.rs` for owners, `links.rs` for
  visitors, `files.rs` for streaming files in and out, `grants.rs` for who may download, sealing and the
  sweeper, `audit.rs` for each secret's log), `clips.rs` (the clipboard, PLAN.md §17; its files go through
  `secrets/files.rs`), `blobs.rs` (sealed contents on disk), `notify.rs` (Switchboard:
  client, settings, what is said; `notify/fake.rs` is a Switchboard for tests), `throttle.rs` (request and
  guess limits, client address), `db.rs`, `db/secrets.rs`, `db/clips.rs`, `db/events.rs` and `db/notify.rs` (SQLite, migrations, all queries),
  `crypto.rs` (sealing, key derivation), `sql_limit.rs` (time
  limit per statement). `tests.rs` has the harness for tests through the API.
- `scripts/e2e/`: tests in a real Chrome. `cdp.mjs` drives it with real mouse events; `run.sh` gives any
  script a fresh server.
- `web/`: Vite, React, TypeScript and Tailwind v4. Colours are tokens in `src/index.css`.
  `src/lib/types.ts` mirrors the server's JSON by hand.

## Commands

- `just check`: what CI runs (fmt, clippy with `-D warnings`, tests, lint, UI build).
- `just e2e`: the link through a full sign-in, files and photos there and back, and the clipboard, in Chrome. Not in
  CI, so run it after changing `/s`, `/clipboard`, sign-in, files or `lib/link.ts`.
- `just audit`: `cargo audit -D warnings`. It must stay clean.
- `just dev`: server on :8080 and Vite on :5173. Open `http://localhost:5173`, not 127.0.0.1.
  "Dev sign-in" needs no provider (`IRONLEAF_DEV=1`).
- `just image-arm64`: the Pi's image, on the `rootless` builder.
- New SQL goes in `migrations/NNNN_*.sql`, registered in `db::MIGRATIONS`. Append only.

## Invariants

The full list is in `docs/PLAN.md` §2. The ones easiest to break by accident:

- **Nothing opens a secret without its owner's data key**, which is only ever in memory.
- **No plaintext on disk**: not in the database, blobs, temporary files or logs.
- **Link tokens, passwords and keys never reach a URL the server sees, a log or an error.**
- **Expiry and view limits are checked in the transaction that counts the view**, never only by
  the sweeper.
- **A view is counted under the owner's transition lock**, so locking can't race a reveal.
- **A change and its event are one transaction**, through `Audit::record`, which picks the key inside it.
- **Nothing sealed with the server key stays on disk after an unlock.**
- **A last view with files goes to `closing`**, and the sweeper waits for its grant.
- **Uploads and downloads never hold the transition lock**: they ask for the key again at every chunk.
- **`Notifier::tell` comes after the commit** and is never awaited for Switchboard. Nothing private goes in a
  notification; the label only by choice, and only while the vault is open.
- **Write transactions start with `BEGIN IMMEDIATE`.**
- **Nothing extends a secret's life** past 30 days or loosens its rules. A clip's is at most 7 days.
- **The clipboard can't be shared**, in any way. Every query for it names the owner.
- **Every blob file is named by a row that `rows::blob_files` finds**, or the sweeper deletes it.

## Working rules

- Add a crate or package only when it's first used, and only from PLAN.md §12's set. Ask about
  anything else. Default features off. No OpenSSL and no ring.
- Use releases at least 7 days old, unless one fixes a security advisory. Cargo doesn't enforce
  this, so check after `cargo update`. pnpm does.
- `version` in `Cargo.toml` and `web/package.json` change together. CI tags the release.
- `pnpm@` is pinned in both `web/package.json` and the `Dockerfile`.
- A push to main that passes CI deploys its image to the Pi, through system-config's `bump-image.yml`.
  Other changes for the Pi go on PLAN.md's hand-off list.
