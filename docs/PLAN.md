# Ironleaf: plan

Status: **agreed 2026-12-20**, milestones 1 to 10 built. This file is the source of truth for the design;
update it when a decision changes.

Ironleaf is a small web app for sharing secrets (text and files) that destroy themselves. It runs
on a Raspberry Pi 4, reachable over the LAN and the tailnet only, and is signed in to with
Pocket ID. It also has a clipboard, for moving things between one's own devices (section 17).

## 1. Decisions

All made on 2026-12-20.

| Topic | Decision |
|---|---|
| Links and the vault | A link works only while its owner's vault is unlocked |
| Backups | None. Nothing of Ironleaf's goes into the Pi's backup |
| Who may create | Everyone who can sign in. Pocket ID controls who that is |
| Limits | 100 MB per secret, 1 GB per user, 24 hours as the default lifetime |
| Repo | Public, `Moudoux/ironleaf`, MIT |
| Look | Autumn |
| Switchboard | Yes. The server URL is deployment config and can't be changed in the web app |

Section 15 lists what differs from the original handoff.

## 2. Invariants (never break these)

1. **No unlocked owner, no contents.** Every path to a secret's contents goes through the owner's
   data key, which is only in memory. The disk, the server key and the link together can't open a
   secret.
2. **Every secret dies.** At most 30 days after it is published, enforced by a database
   constraint. Nothing can extend a secret's life or loosen its rules.
3. **Expiry and view limits are checked on access**, in the transaction that counts the view. The
   background sweeper only cleans up.
4. **No plaintext on disk**: not in the database, blobs, temporary files, logs or nginx's buffers.
5. **No link tokens or passwords in URLs the server sees, or in logs.**
6. **Uploaded files are never rendered** on the app's origin, only downloaded.
7. **Users are separate.** There is no admin, and nobody can list or open another user's secrets.

## 3. What it protects, and what it doesn't

Protects against:

- a stolen disk or copied database, even with the server key file and the link;
- someone who finds a link after the secret is gone;
- someone with a link but without the sign-in or password it asks for.

Does not protect against:

- **someone who controls the running server while an owner is unlocked.** The server decrypts
  secrets to serve them. This is not end-to-end encryption, and the README must say so;
- a recipient who copies what they were shown;
- someone who recovers deleted blocks from the SSD **and** can unlock the owner's vault.
  Destruction deletes the secret's key and files, but an SSD can keep old blocks for a while.

## 4. Vault

Ported from Ferrofluid (`crates/ferrofluid-server/src/vault/`), without its search index and sync
workers.

- One random 32-byte data key (DEK) per user, wrapped by each way to unlock: passkey (PRF),
  passphrase or recovery code. Each wrapped copy is sealed again with the server key.
- Signing in and unlocking are separate. An unlocked vault stays unlocked after the owner signs
  out or closes the browser, until "Lock now" or a server restart.
- **No auto-lock when idle**, unlike Ferrofluid: it would take the owner's links offline.
- **Locking takes effect at once**: new reveals are refused, download grants are dropped, and
  downloads in progress stop at the next chunk.
- **A replaced or removed way to unlock is gone from the disk too:** the WAL is emptied after each,
  so an old recovery code can't open an old copy of the key.
- Resetting a vault destroys all of that user's secrets, audit logs and clipboard, and forgets their Switchboard token
  and choice of notifications.
- Someone who signs in only to view a secret is never sent through vault setup. Setup starts when
  they first create a secret or save the settings that need it.

**After every restart or update, all links stop working until each owner unlocks.** The app says
so when someone creates their first secret, and the dashboard shows whether links are online.

## 5. Encryption

XChaCha20-Poly1305 throughout, in the format the other apps use: `[version][nonce][ciphertext+tag]`,
with associated data naming the row. The Pi 4 has no AES instructions, so ChaCha20 is the fast
choice.

| Item | Sealed with |
|---|---|
| The secret's content key (CEK, 32 random bytes) | Owner's DEK |
| Text and files | CEK, through a separate HKDF key per blob |
| File names and types | CEK, through a separate HKDF key per file |
| Label (the owner's private name for the secret) | Owner's DEK |
| Link token, so the owner can copy the link again | Owner's DEK |
| Password verifier (Argon2id) | Owner's DEK |
| Audit events | Owner's DEK (server key while locked, see section 9) |
| The clipboard's content keys, one per entry | Owner's DEK. The contents, names and types are sealed as a secret's are |
| Switchboard token | Server key (see section 10) |

- **The link is not a key.** Contents always need the DEK, so wrapping the CEK with the link and
  password as well would add no protection. The link token only proves the right to ask, and the
  password is a check by the server. Sealing the password verifier means a stolen disk can't be
  used to guess it.
- **Files are sealed in 64 KiB chunks** with the STREAM construction: the chunk number and a
  last-chunk marker are part of each nonce, so chunks can't be reordered, dropped or cut short.
  Files stream through without being held in memory.
- **Text uses the same chunks**, so text and files share one format (agreed 2026-12-20).
- STREAM is RustCrypto's `aead-stream` (agreed 2026-12-20): `EncryptorBE32` and `DecryptorBE32`
  with a 19-byte nonce prefix. Checked in the source of 0.6.0: it depends only on `aead` 0.6, which
  `chacha20poly1305` 0.11 already uses, so it adds one crate.

Readable on disk without any key: who owns a secret, the times it was created, published, expires
and was destroyed, view counts and limits, who may view it, whether it has a password, the number
and sizes of its files, and when audit events happened, which of them may be dropped (section 9) and
which were recorded while the vault was locked. Events are padded, so their length doesn't tell what they
are. Also who has a Switchboard token, and which notifications they want. Of the clipboard: whose an entry is, whether it's a text or a file, its size, and when
it was added and expires. The README carries this list.

## 6. Links and viewing

A link is `https://ironleaf.devops.lan/s#<token>`, with 32 random bytes as the token.

- Browsers don't send the part after `#`. The page sends it in a POST body, so it stays out of
  URLs, access logs and `Referer`.
- The database holds the token's SHA-256 and looks secrets up by it. A wrong link, an expired
  secret and a destroyed one all give the same "not found".
- **Sign-in would lose the fragment.** The page first moves the token into `sessionStorage` and
  clears it from the address bar, then reads it back after Pocket ID returns to `/s`. A sign-in that
  fails returns to `/`; if it began at a link, the page goes back to `/s` and explains it there.

What a visitor goes through:

1. **Open.** The page sends the token and learns what is needed: sign-in, a password, or waiting
   for the owner. It shows when the secret expires, and warns if this would be the last view. Someone
   who still has to sign in, or isn't one of the chosen people, learns nothing more than that.
   Nothing is counted, so link previews and reloads are harmless.
2. **Owner locked.** The page says "This secret is locked right now. Ask the person who sent it to
   unlock Ironleaf", and checks again every 30 seconds while it's visible.
3. **Reveal**, a deliberate click. The server checks, in order: the secret is live, the visitor
   may view it, the vault is unlocked, the password is right. It decrypts the text, then counts
   the view in a `BEGIN IMMEDIATE` transaction that checks expiry and views left again, and
   only then answers. Counting holds the owner's transition lock and checks the vault once more, so
   a lock either refuses the reveal, without using a view, or waits for it.
4. **Download.** Revealing a secret with files also makes a 15-minute download grant: an `HttpOnly`
   cookie limited to that view's path, `/api/link/views/{view}`. Files can be fetched, and retried,
   without using another view. Grants are only in memory.
   A download asks at every chunk whether the vault is still open and the secret still there. One that
   is cut off breaks the connection, so it never passes for a whole file.

Other rules:

- **Who can view:** anyone with the link, anyone signed in, or chosen people. Chosen people can
  only be picked from those who have signed in to Ironleaf before, and are stored by user ID,
  never by email.
- **Every user sees the name and email of everyone who has signed in** when choosing people, so that
  two people with one name can be told apart.
- The owner counts as one of the chosen people. Through the link, their view counts like any other,
  and the page says so.
- The owner can open their own secret from the dashboard. It's logged but doesn't count as a view.
- Text is shown as plain text with a copy button, with nothing rendered or turned into links.
- Files are always sent as `application/octet-stream` attachments with `nosniff`. Their names lose
  control characters, slashes and marks that reverse text, which can disguise what a file is.
- Pictures and text files can also be copied to the device's own clipboard, by the viewer and by the owner, as
  section 17 describes. To the server that is a download: it needs the grant and is logged as one.
- Before revealing, the page also says how many files there are and the size of everything.
- A grant runs at most 20 downloads at once.

**Password guesses** are counted per secret before the check runs: 5 free, then one every 30
seconds. They never destroy the secret, or anyone with the link could do that on purpose. Link
passwords have at least 8 characters and use a smaller Argon2id setting (19 MiB, 2 passes) and their own queue of one, so
guessing can't hold up someone unlocking their vault.

## 7. Creating a secret

A secret holds text, files or both (agreed 2026-12-20).

Options: private label, text, files, lifetime (1 hour, 1 day, 7 days, 30 days or custom, from 5
minutes), who can view, password, view limit (1 to 1000, or none).

1. `POST /api/secrets` with the options, text and the files' names and sizes. This makes a draft
   and reserves its space against the quota, in one transaction.
2. `PUT /api/secrets/{id}/files/{n}`, counted from 0, with each file as the raw body. It is sealed as it
   arrives, and refused if it isn't as long as declared. Nothing of it stays if it ends early: if it's
   cancelled, sends nothing for a minute, or the vault is locked or reset meanwhile.
3. `POST /api/secrets/{id}/publish` starts the lifetime and returns the link.

**Photos** (agreed 2026-12-30): on a touch screen the list and the form have a button that opens the camera
in the page. Each photo becomes one of the secret's files, and the server sees no difference.

- The page reads the camera itself (`getUserMedia`). `<input capture>` would hand over to the phone's camera app,
  which writes the photo to a file: Chrome on Android makes one for it (`SelectFileDialog.getFileForImageCapture`)
  and deletes it only later, and a camera app may keep its own copy.
- A photo is only in the page's memory until it's sent, and gone if the page is closed. The browser may move that
  memory to its own private storage when the phone runs short (Chrome does, `blob_memory_controller.cc`), but never
  to the gallery or the phone's files.
- It is drawn anew as a JPEG, so it has no Exif: no place, time or phone model. Its name is only a number.
- The camera is off whenever its screen is closed or the page is hidden.

Drafts that aren't published within an hour are deleted, as are all drafts at startup.

| Limit | Value |
|---|---|
| Text | 1 MiB |
| Files per secret | 20 |
| Total per secret | 100 MB |
| Stored per user, drafts included | 1 GB |
| Live secrets per user | 200 |
| Free disk space that must remain | 20 GB |

The Pi had 433 GB free on 2026-12-20. The limits per secret, per user and for free space are environment
variables, in units of 1024 (agreed 2026-12-20), as nginx counts. Drafts reserve their space in the
transaction that makes them, against both the quota and the free space, so uploads at once can't pass
either together. `GET /api/limits` tells the web app what fits.

After publishing, an owner can revoke a secret, shorten its life or lower its view limit. They
can't extend or loosen anything, which a database trigger enforces too.

## 8. Destruction

A secret is destroyed by time, its last view, its owner, or a vault reset.

- **Destroying** clears the sealed CEK, link token and its hash, password verifier and file names,
  deletes the blobs, and records the reason. SQLite runs with `secure_delete`, and the WAL is
  truncated afterwards.
- **Last view:** a secret with only text is destroyed in the transaction that counts it. With files,
  the link is dead and the text deleted at once (`closing`), but the files stay until the grants end, so
  downloads can finish. The sweeper then destroys it. A running download gets at most one hour, also if
  whoever asked for it stops reading. Locking the vault ends the grants, and so the secret.
- **Time and revoking** destroy at once and cut off any downloads.
- **At startup** the server destroys everything expired or on its last view, and deletes blobs
  that no live secret owns.
- The sweeper runs every minute. It also empties the WAL, deletes blobs that no row names, and removes
  what is left of a secret 90 days after it was destroyed.
- **What expired was destroyed when its time was up**, however late the sweeper is: that is the time its
  owner sees, in the log as well.
- If a blob can't be deleted, the key is cleared anyway and the sweeper tries again.

## 9. Audit log

Each secret has a log that only its owner can read: created, opened, revealed, file downloaded,
wrong password, refused (not one of the chosen people), tried while locked, settings changed,
opened by the owner, revoked, and destroyed with the reason.

Each event has the time, the visitor's name if signed in, their address and their browser.

- **Views happen only while the vault is unlocked**, so events can be sealed with the DEK directly.
  The handoff's post-quantum key pair isn't needed.
- **Events while locked** (expiry, or someone trying the link) are sealed with the server key and
  resealed with the DEK at the next unlock. Until then, someone with the disk and the server key
  could read them.
- **Which key seals an event is decided inside the write transaction that stores it**, and an unlock puts
  the key in memory before the transactions that reseal. So no event slips past an unlock, and revoking
  and sweeping need neither the owner's key nor their lock. Afterwards the WAL is emptied. The sweeper
  reseals what an unlock didn't get to, and an event that no key opens never stops an unlock.
- **What changes a secret and its event are one transaction:** creating, revealing, changing, revoking
  and destroying happen with their event or not at all. A download and the owner's own look are recorded
  before anything is sent.
- Events are only recorded for a valid link, and none after the secret's end.
- **Noise is merged:** openings, refusals, wrong passwords and tries while locked from one visitor are one
  event for 10 minutes from the first, with a count. A visitor is their account, address and browser.
- **At 500 events a log drops its oldest noise**, except the newest event. Nothing else is ever dropped, so
  reveals, downloads and the owner's own actions can pass 500.
- "File downloaded" means that a download started, and holds the file's number. Its name is erased with
  the secret; the page shows it until then.
- A link opened by someone who has yet to sign in counts as opened.
- All tailnet devices reach the Pi from one address, set as `IRONLEAF_TAILNET_ADDRESS`. The log shows
  "Tailnet" for it, and never suggests that two anonymous visitors are the same person or different people.
- The server's own log never says who visited a link, not even when it slows them down.
- The log, with the label, is kept for 90 days after the secret is destroyed.

## 10. Switchboard

`IRONLEAF_SWITCHBOARD_URL` sets the server and turns the feature on. The web app shows it but can't
change it. Each user saves their own source token under Settings, where they can send a test and
see how the last notification went. The client is ported from Ferrofluid's `notify.rs`: `POST
/api/v1/notify`, no redirects, retries after 2 and 8 seconds, and the LAN CA in `IRONLEAF_OIDC_CA_FILE`
trusted. Only a 202 counts as sent. None of it needs an open vault, or any vault.

| Notification | Default |
|---|---|
| **Someone is waiting**: a link was tried while your vault is locked (at most hourly per secret) | On |
| A secret was viewed | On |
| A secret was destroyed by its last view (instead of "viewed") | On |
| Repeated wrong passwords: 5 since the last right one, then at most hourly per secret | On |
| A secret expired | Off |
| Your vault was opened with the recovery code | On |

- **`Notifier::tell` is called only after the commit**, and only starts a task, so nobody waits for Switchboard
  and nothing fails with it. At most 128 are on their way at once; more are dropped.
- **A last view is one notification**, at the view, also if files stay until their downloads end. With its
  switch off it is an ordinary view.
- **Owners aren't told of what they do themselves** through a link: viewing, waiting or guessing.
- Someone who may not view a secret, or has yet to sign in, isn't waiting.
- What expired at once, as after a restart, is one notification per owner.
- If a notification that is sent at most hourly fails, the next try may come after 5 minutes. After a timeout
  Switchboard may have it already, and then gets it twice.
- Notifications never hold contents, file names, links to share, passwords or visitors, not even their names:
  Switchboard keeps them for 30 days and passes them on. They link to the owner's own page of the secret.
- Including the label is a setting, off by default. It can't be included while the vault is locked, not
  even in a retry of one composed before.
- How the last one went is only in memory, for the token it was sent with.
- What fails is logged without Switchboard's answer, the label or the token.
- **The token is sealed with the server key, not the DEK as in Ferrofluid.** Otherwise the most
  useful notification, "someone is waiting", could never be sent. Someone with the disk and server
  key could then send you fake Ironleaf notifications, but read nothing.

## 11. Sign-in

OIDC only, ported from Ferrofluid and Switchboard: authorisation code with PKCE, `state`, `nonce`,
identity by `(issuer, sub)`. Anyone Pocket ID lets in gets an account on first sign-in.

- Sessions last **7 days** rather than the usual 30. Removing someone in Pocket ID stops new
  sign-ins, but a session they already have lasts until it ends.
- The cookie is `__Host-` prefixed, `HttpOnly`, `SameSite=Lax`. Every request that changes
  something needs a custom header, including those from visitors without a session.
- A sign-in that fails returns to the app with `?sign_in=denied`, `expired` or `failed`, which the
  sign-in screen explains.
- Users can see their signed-in devices and sign them out, also while the vault is locked.
- Signing in without a provider exists only with `IRONLEAF_DEV=1`, which the server refuses unless
  the public URL is on localhost.
- `GET /api/attention` (off unless `IRONLEAF_ATTENTION_AUDIENCE` and `_ORIGIN` are set) tells the
  devops.lan landing page whether the user's vault is locked, with the same contract as Tidemark,
  Ferrofluid and CashPulse (system-config `pi/notes/ATTENTION.md`). Only a Bearer access token from the
  provider (`at+jwt`, that audience alone, scope `attention.read`) works there, checked with the ID
  token's keys and algorithms; cookies are ignored, nothing is touched or created, CORS is for that
  origin and route only, and no other route reads `Authorization`.
- Link and sign-in endpoints are rate limited per address. The limit is generous, as all tailnet
  devices share one.

## 12. Server and data

One Rust binary (axum, sqlx and SQLite) serves the API and the React app, in the kickstart layout
with `crates/ironleaf-server` and `web/`. Commands: `serve`, `healthcheck`, `gen-key`, `version`.
There are no `snapshot` or `check-backup` commands, as there are no backups.

Budget: under 30 MB idle, 150 MB peak, `mem_limit` 256 MB.

| Table | Holds |
|---|---|
| `users`, `sessions`, `oidc_pending` | As in Ferrofluid |
| `vaults`, `unlockers`, `passkeys` | As in Ferrofluid |
| `secrets` | Owner, state, token hash, sealed fields, access mode, view count and limit, times, size, reason for destruction |
| `secret_viewers` | The chosen people for a secret |
| `blobs` | One per text or file: random file name in `data/blobs/`, size, whether it is all there, sealed name and type |
| `clips` | The clipboard: one text or file each, with its owner, sealed key, size and times (section 17) |
| `events` | Secret, time, whether it may be dropped, which key sealed it, sealed details |
| `notify_settings` | Sealed Switchboard token and switches |
| `meta` | Schema version, server key check |

- `secrets.state` is `draft`, `live`, `closing` (last view used) or `destroyed`.
- `CHECK (expires_at <= published_at + 2592000)` enforces the 30 days, and one in `clips` its 7.
- IDs use `AUTOINCREMENT`, so a new row never inherits an old one's log.
- Every SQL statement has the 15-second limit from Ferrofluid's `sql_limit.rs`.

Configuration, all `IRONLEAF_*`: `PUBLIC_URL`, `LISTEN`, `DATA_DIR`, `WEB_DIR`, `MASTER_KEY_FILE`,
`OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET_FILE`, `OIDC_CA_FILE`, `TRUSTED_PROXIES`,
`TAILNET_ADDRESS`, `SWITCHBOARD_URL`, `MAX_SECRET_MB`, `MAX_USER_MB`, `MIN_FREE_GB`, `DEV`.

**Dependencies:** only crates Ferrofluid already uses (without its mail crates) and kickstart's
frontend set, plus `aead-stream`. Each is added when first used, so `Cargo.toml` is shorter until
then.

## 13. Look: autumn

- Warm neutral greys instead of the usual cool ones, in light and dark.
- A burnt-orange accent, around `oklch(0.58 0.15 48)`. It sits between the red used for errors and
  Switchboard's amber; the warning colour moves towards yellow to stay distinct. Final values
  come from a contrast check in both themes.
- **Signature: every secret is a leaf.** It starts green and turns gold, russet and brown as its
  time or views run out, whichever is closer. On its last view it falls, and once its contents are destroyed it
  crumbles: seen on the screen it happens on, or up to 35 seconds later on the others. The time and
  views left are always written out too, so colour is never the only sign.
- Long waits show a few drifting leaves: a locked link at once, loading and uploading after 2.5 seconds.
  Reduced motion gets still ones.

- **One word for one thing on screen:** an owner *destroys* a secret. "Revoke" is only the API's and the log's name
  for it.
- On a touch screen controls are 36 to 44 px high and fields have 16 px text, as iOS zooms in on less. Explanations
  are never under 13 px, and text has a contrast of at least 4.5 in both themes.
- A button that can't be used says why next to it, or isn't there, unless the empty field beside it already does.

Screens: secrets list, create, secret details with its log, the viewer page, the clipboard, vault setup and
unlock, settings. The viewer page must work well on a phone, where most links will be opened.

## 14. Building it

1. **Skeleton: built 2026-12-20.** Config, database, server key, health check, security headers, a
   placeholder page, image and CI. It idles at about 12 MB in a debug build.
2. **Sign-in and vault: built 2026-12-20**, with the setup and unlock screens, and settings for the
   ways to unlock and the signed-in devices. Not yet tried against the real Pocket ID.
3. **Text secrets: built 2026-12-20.** Create, view, expiry, view limits, passwords and revoking, with
   the list, details and viewer screens.
4. **Files: built 2026-12-20.** Streaming upload and download, grants, quotas and the free space limit,
   on the screens for creating, details and viewing. Version 0.2.0.
5. **Audit log: built 2026-12-20**, including events while locked, under the details on a secret's page.
   Version 0.3.0.
6. **Switchboard: built 2026-12-20**, with its section in Settings. Not yet tried against the real one.
   Version 0.4.0.
7. **Polish: built 2026-12-20.** Falling, crumbling and drifting leaves, the phone layout down to 320 px,
   README and hand-off. The arm64 image runs, so far only emulated. Version 0.5.0.

8. **Attention for devops.lan: built 2026-12-20.** `GET /api/attention` (§11). Not yet tried against the
   real Pocket ID. Hand-off: `IRONLEAF_ATTENTION_AUDIENCE: https://devops.lan/attention` and
   `IRONLEAF_ATTENTION_ORIGIN: https://devops.lan` in the stack, with the image that has it.
9. **Photos: built 2026-12-30** (§7), only in the web app. Tried with Chrome's made-up camera, not yet on a
   real phone.
10. **Clipboard: built 2026-12-30** (§17). Nothing changes on the Pi but the image. Not yet tried on a real phone.
    Version 0.6.0.

Tests that matter most, each shown to fail without the protection it tests:

- 50 simultaneous reveals of a secret with one view left: exactly one succeeds.
- Simultaneous password guesses can't pass the limit.
- Expiry holds with the sweeper stopped.
- Locking stops reveals and cuts off a running download.
- A second user can't see, open, change or read the log of someone else's secret.
- Every kind of dead link gives an identical answer.
- A known marker in the text, file, file name, label and password appears nowhere in `data/`, in
  memory-backed or temporary files, or in the logs.
- Simultaneous reveals give exactly as many events as views counted, and neither happens without the other.
- After an unlock, nothing that the server key opens is left of the events, the WAL included.
- Files with chunks swapped, dropped or cut short are refused.
- Uploads at once can't pass the quota, and one that ends early leaves neither a row nor a file.
- A grant opens only its own view's files, for 15 minutes, and a last view's files go when it ends.
- Nothing is sent to Switchboard for what wasn't committed, and a Switchboard that hangs, fails or redirects
  delays nothing and gets the token at no other address. The marker test covers all that it is sent.
- Nobody else can list, open, add to or delete what's on a user's clipboard, its expiry holds with the sweeper
  stopped, and the sweeper never takes its files for leftovers.
- The link survives a full sign-in through a mock provider, and files and photos arrive whole, in a real browser
  (`just e2e`, which needs Chrome and so isn't part of CI).

### Hand-off for system-config

CI has system-config pin and deploy each new image from main. Everything else is changed there:

1. **Image** pinned in `pi/versions.yaml`, by hand the first time and then by CI.
2. **Secrets** in `secrets/services.yaml`: `master_key`, `oidc_client_id` and
   `oidc_client_secret`, with matching cases in `extract-secrets.sh`.
3. **Pocket ID client** with the callback `https://ironleaf.devops.lan/auth/callback` and PKCE.
   Its allowed groups decide who can use Ironleaf.
4. **Stack** `stacks/ironleaf`, modelled on Ferrofluid's: own `ironleaf` network, hardening block,
   `IRONLEAF_SWITCHBOARD_URL: https://notifications.devops.lan` (`IRONLEAF_OIDC_CA_FILE` covers its
   certificate too, and the container has to reach it), and `IRONLEAF_TAILNET_ADDRESS` as the
   address that nginx sees the tailnet's devices come from: the gateway of the Docker network its port
   is published through, because Tailscale masquerades the subnet route.
5. **nginx site** with `client_max_body_size 101m`, `proxy_request_buffering off` and
   `proxy_buffering off`, so nginx never writes plaintext to disk. Plus its `include`, the network
   in the proxy's `compose.yml`, and `X-Forwarded-For` set as for Ferrofluid.
6. **Backup:** add nothing to `backup.sh`, and list Ironleaf among the things left out on purpose.
7. **Landing page and README** entries.
8. **Swap: checked 2026-12-20.** It is zram with a backing file on the SSD, written when idle, so it isn't only
   RAM. `memswap_limit` equal to `mem_limit` keeps the container out of it: the Pi enforces that limit
   (`memory.swap.max` is 0 for Ferrofluid, which has the same setting).

## 15. What changed from the handoff

- The link no longer carries a key, and works only while the owner is unlocked.
- The audit log no longer needs a public key, so ML-KEM and X25519 are gone.
- No backups, so no snapshot commands.
- The title is now a private label that viewers never see.
- Links have no ID in the path, and wrong passwords never destroy a secret.
- Switchboard is in the first version.

## 16. Settled questions

All on 2026-12-20:

1. `aead-stream` may be added for sealing files in chunks.
2. Links go offline after every restart or update until their owner unlocks.
3. Text is sealed in chunks like files, from the start.
4. The list for choosing people shows names and emails.
5. Sizes in the configuration count in units of 1024.
6. A secret may hold files and no text.
7. The tailnet's address is a setting, `IRONLEAF_TAILNET_ADDRESS`.
8. A download is recorded when it starts, with its file's number and not its name.
9. Openings are merged like refusals and wrong passwords.
10. A full log drops its oldest noise, never reveals, downloads or what the owner did.
11. A vault reset forgets the Switchboard token and the choice of notifications.
12. A last view is one notification, sent at the view.
13. Wrong passwords are told from the 5th on, then at most hourly.
14. Owners aren't notified of their own views.
15. Notifications never say who viewed a secret.

## 17. Clipboard

Agreed 2026-12-30. A page, `/clipboard`, where a user puts texts and files to pick up on their other devices.

- **There is no way to share it**, and none may be added, not even "make this a secret". It has its own table,
  `clips`, instead of a flag on `secrets`: an entry has no token, so no code for links can reach it, and every query
  names the owner.
- **One entry is one text or one file.** There is no draft to publish: a text is there at once, and a file once all
  of it has arrived. Several files at once become several entries.
- **Each has a lifetime:** 1 hour, 1 day (the default) or 7 days, chosen for new entries and remembered by the browser.
  The server takes 5 minutes to 7 days. It counts from when all of the entry is there, is checked on every access, and
  can't be extended, which a trigger enforces.
- **Sealed as secrets are** (section 5), with associated data of its own, so it works only while the vault is unlocked.
  That is on the server, so one unlock is enough for all of a user's devices. Deleting works while it's locked.
- Files stream through the same code as a secret's (`secrets/files.rs`), so locking, deleting or expiry cuts off a
  transfer at the next chunk. They are never shown: there are no previews (invariant 6).
- **Pictures and text files can be copied** to the device's own clipboard, with a button beside the download (added
  2026-12-30). Browsers take only PNG, so the page decodes other pictures (JPEG, WebP, GIF, AVIF, BMP) and converts
  them, without ever putting them in the document; an animation becomes its first frame. SVG is left out, as it can hold
  more than a picture. Texts are at most 1 MiB and must be UTF-8. A web page can't put any other file on a clipboard, so
  those have no button. The browser is handed a promise at the click, as it allows no copy later than a few seconds
  after one. Leaving the window meanwhile is an error: Wayland may then ignore the copy, and Chrome wouldn't notice.
- It counts towards the same 1 GB per user and free disk space as secrets. A text is at most 1 MiB, a file 100 MB, and
  there are at most 200 entries.
- **Nothing is kept of what is gone:** no log, no notifications, no 90 days. The row is deleted, and the WAL emptied.
- An open page asks for changes every 4 seconds while it's visible.
- What's pasted is saved at once, unless it goes into text that is being written. When a program copies text together
  with a picture of it, as spreadsheets do, only the text is saved.

| Request | Does |
|---|---|
| `GET /api/clips` | Lists entries, newest first, with files' names but no texts |
| `POST /api/clips` | Adds `text`, or announces a `file` (name, type, size), with its `lifetime` |
| `PUT`, `GET /api/clips/{id}/file` | Uploads it, once; downloads it |
| `GET /api/clips/{id}/text` | The text |
| `DELETE /api/clips/{id}`, `/api/clips` | Deletes one, or all with those on their way |
