# Handoff: milestone 4, files

Written 2026-12-20, after milestone 3. [PLAN.md](PLAN.md) is the design; this is only what the code
taught us. Delete this file when the milestone is done.

## State

Milestones 1 to 3 are built and committed. `just check` (98 server tests), `just audit` and `just e2e`
pass. Not tried yet: the real Pocket ID. The arm64 image hasn't been built since milestone 2.

## Scope

Streaming upload and download, download grants, quotas and the free space limit (PLAN §5 to §8, §14).
Not the audit log (5) or Switchboard (6).

Suggested order: configuration and quotas, upload, grants and download, closing and sweeping, then the
screens (create, details, viewer page).

## What to build on

- `crypto::BlobSealer` and `BlobOpener` seal and open one 64 KiB chunk at a time. `seal_blob` and
  `open_blob` are the same format for a whole text. `blob_key` and `blob_aad` name the row.
- The `blobs` table is ready: `kind = 'file'` needs `meta` (the name and type, sealed with the CEK),
  and `stored` says all of it is on disk. `publish` refuses a draft with a blob that isn't stored.
- `secrets.state` has `closing`. Nothing sets it yet, but `destroy`, `sweep` and the trigger know it.
- `secrets::create` makes the draft. `secrets.size` is what to reserve against the quota, and
  `rows::count_open` shows where, inside the transaction.
- `Blobs` reads and writes whole files. Streaming has to be added.
- `secrets/tests.rs`: `share`, `age` (moves every secret into the past), `everything_stored`,
  `capture_log`. `scripts/e2e/run.sh SCRIPT` gives a browser script a fresh server.

## Easy to get wrong

- **`count_view` destroys a secret on its last view.** With files it must go to `closing` instead, with
  the link dead at once and the files kept until the grant ends.
- **`sweep` destroys everything `closing`**, every minute and at startup. It has to wait for the grant,
  except at startup, when no grant survives.
- **`create` holds the owner's transition lock while it writes the text.** An upload can't: it would
  block locking for minutes. Check the vault per chunk, and make sure a vault reset during an upload
  leaves neither a row nor a file.
- **Locking must cut off running downloads** at the next chunk. `vaults.get` returns an `Arc`, which
  outlives a lock, so ask again for each chunk.
- **A blob is only whole once `BlobOpener::last` succeeds.** A download that fails halfway must break
  the connection, not end as if complete.
- **The sweeper deletes files that no row names.** Insert the row before creating the file.
- **Drafts older than an hour are swept**, also while one of their files is still uploading.
- **The 200-secret cap is the only storage limit now.** The quota has to count drafts, in the
  transaction that makes them.
- **The file's name in `Content-Disposition`** comes from the uploader: encode it.
- **muzzle clears the environment** for node, so browser scripts take fixed values, in `cdp.mjs`.
- `tracing` caches log events another thread reached first: capture logs for the whole process.

## To settle with Alex

- `IRONLEAF_MAX_SECRET_MB` and the others: megabytes of 1000² or 1024² bytes? nginx's
  `client_max_body_size 101m` in the hand-off counts in 1024².
- May a secret hold files and no text? PLAN §7 doesn't say; the code now requires text.

## Tests that must exist

From PLAN §14, each shown to fail without its protection: locking cuts off a running download, files with
chunks swapped, dropped or cut short are refused through the API too, and the marker test extended to a
file's contents and name. Also: uploads at once can't pass the quota, a grant opens only its own view's
files and only for 15 minutes, and a last view's files go when its grant ends.

Known gap: no test reaches the 404 (instead of a 500) for a text whose file disappears between reading
its row and the file itself, in `links::reveal`.
