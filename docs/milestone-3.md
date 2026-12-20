# Handoff: milestone 3, text secrets

Written 2026-12-20, after milestone 2. [PLAN.md](PLAN.md) is the design; this is only what the code
taught us. Delete this file when the milestone is done.

## State

Milestones 1 and 2 are built and committed. `just check` (72 server tests) and `just audit` pass,
and the arm64 image builds. The debug server idles at about 19 MB. Not tried yet: the real Pocket ID.

## Scope

Create, view, expiry, view limits, passwords and revoking, for text only (PLAN §5 to §8, §14).
Not files (4), the audit log (5) or Switchboard (6), but leave room for them.

Suggested order: migration and constraints, sealing, create and publish, open and reveal, the
sweeper, then the screens (create, list, details, viewer page).

## What to build on

- `vault::require(&st, uid)` gives the owner's data key, or a 423. For a visitor, use
  `st.vaults.get(owner_id)`: the 423 messages speak to the owner.
- `crypto.rs`: `seal_with`, `open_with`, `hkdf_key`, `random_secret`, `argon2id`, `KdfParams`.
  Name the row in the associated data, as `dek_aad` does.
- `auth::hash` is the SHA-256 for tokens. `auth::CurrentUser` needs a session, so links anyone can
  open need an extractor that accepts having none.
- `tests.rs`: `harness`, `sign_in_unlocked`, `post_json`. `/auth/dev-login?user=NAME` gives a
  second user in dev mode.

## Easy to get wrong

- **Locking during a reveal.** `vaults.get` returns an `Arc`, which outlives a lock. Check again
  that the vault is unlocked just before answering.
- **`db::reset_vault`** must also destroy the user's secrets and blobs. Deleting or destroying keys
  ends with `empty_wal` (private in `db.rs`).
- **Password guesses** are counted before Argon2 runs, under one lock, as `Vaults::begin_attempt`
  does. Link passwords need their own queue of one, apart from `Vaults::argon2id`.
- **`App.tsx` shows Login or Unlock before any route.** `/s` must come before both: it works
  without a session, and a visitor's own locked vault doesn't matter there.
- **A failed sign-in goes to `/?sign_in=…`**, not back to `/s`. The token is still in
  `sessionStorage` then, so decide how the visitor gets back to the link.
- **The fragment** has to be moved to `sessionStorage` and off the address before anything else
  runs. `loginUrl()` sends only the path and query, so it doesn't leak it. Keep it so.
- **Link endpoints need their own rate limit** (`throttle::RateLimiter`); only sign-in has one.
- One-time values are held in `App`, above what a refetch can swap out.

## To settle with Alex

- Text is a blob too (PLAN §12). Seal it in one piece, or with STREAM from the start, so that files
  in milestone 4 share the format? STREAM brings `aead-stream` forward, which is agreed already.
- Picking "chosen people" shows every user the names of everyone who has signed in. Is that fine,
  and is the email shown too?

## Tests that must exist

From PLAN §14, each shown to fail without its protection: 50 simultaneous reveals of the last view,
simultaneous password guesses, expiry with the sweeper stopped, locking stops reveals, a second
user, identical answers for every dead link, a marker that appears nowhere in `data/` or the logs,
and the link surviving a full sign-in through a mock provider in a real browser.

For the browser: start the server in dev mode on the built `web/dist`, and
`google-chrome-stable --headless=new --remote-debugging-port=…` separately, since the sandboxed node
can't start it. Drive it over CDP from a script in the gitignored `scratch/`, with real mouse events
and, for passkeys, `WebAuthn.addVirtualAuthenticator` with `hasPrf: true`. Check 1280 and 390 px in
both themes.
