# Ironleaf

Share secrets that destroy themselves. Self-hosted, for a home server.

You can share text and files: by link, with people who have an account or with chosen ones,
for 5 minutes to 30 days, with a password and a view limit if you like. On a phone you can take photos right in
the page, which don't end up in its gallery. Each secret has a log of who opened and
viewed it, which only its owner can read. There is also a clipboard, for moving text and files between your own
devices: nobody else can see it, and what's on it is deleted after an hour, a day or a week. [Switchboard](https://github.com/Moudoux/switchboard) can notify you of
what happens to your secrets. The design and the order it is built in are in [docs/PLAN.md](docs/PLAN.md).

## What it protects, and what it doesn't

Each user has a vault, whose key is only in the server's memory while the vault is unlocked. Without it, the disk,
the server key and the link together can't open a secret. So **links work only while their owner's vault is
unlocked**: after every restart or update, each owner has to unlock again.

- **This is not end-to-end encryption.** The server decrypts secrets to show them, so someone who controls the
  running server can read those of every unlocked user.
- A recipient can keep a copy of what they were shown.
- Whoever reveals a secret has 15 minutes to start downloading its files, also after its last view. A download may
  take an hour. Locking the vault or destroying the secret cuts it off.
- Destroying a secret deletes its keys and contents, but an SSD can keep old blocks for a while. Reading those also
  takes unlocking the owner's vault.

Readable on the disk without any key: who owns a secret, when it was created, published, expires and was destroyed,
how often it was viewed and may be, who may view it, whether it has a password, and the
number and sizes of its files. Of your clipboard: how many texts and files are on it, their sizes, and when each was
added and expires. Of a secret's log: when something happened, whether that may be dropped from a full log, and,
until the next unlock, whether the vault was locked then. Also the names and
emails of everyone who has signed in, which every user can see when choosing who may view a secret.

The log says who was signed in, and from which address and browser. What happens while your vault is locked is sealed
with the server key until you next unlock it, so until then someone with the disk and that key could read it.

Your Switchboard token is sealed with the server key as well, as it's needed while your vault is locked. Someone with
the disk and that key could send you false notifications, but read nothing. Which notifications you want is readable.
Notifications never hold a secret's contents, file names, link, password or visitors, and its label only if you turn
that on.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `IRONLEAF_PUBLIC_URL` | required | The exact `https://` address opened in the browser. `http://` works only for localhost. A name, not an IP address, as passkeys need one |
| `IRONLEAF_MASTER_KEY_FILE` | `<data dir>/master.key` | The server key. Must not be readable by group or others |
| `IRONLEAF_DATA_DIR` | `/data` | Where the database and the encrypted contents are kept |
| `IRONLEAF_LISTEN` | `0.0.0.0:8080` | Address and port to listen on |
| `IRONLEAF_WEB_DIR` | `/app/web` | The built web app |
| `IRONLEAF_OIDC_ISSUER` | required | The OpenID Connect provider people sign in with, such as Pocket ID |
| `IRONLEAF_OIDC_CLIENT_ID` | required | The client made for Ironleaf there, with the callback `<public URL>/auth/callback` |
| `IRONLEAF_OIDC_CLIENT_SECRET_FILE` | none | A file with the client's secret. Leave it out for a public client |
| `IRONLEAF_OIDC_CA_FILE` | none | More root certificates (PEM) for the provider and Switchboard, such as a home network's CA |
| `IRONLEAF_SWITCHBOARD_URL` | none | The address of a Switchboard server, which turns on notifications. Every user sees it, and saves their own source token in Settings |
| `IRONLEAF_MAX_SECRET_MB` | `100` | The most one secret may hold, text and files together. All sizes are in units of 1024, as in nginx |
| `IRONLEAF_MAX_USER_MB` | `1024` | The most one user may store |
| `IRONLEAF_MIN_FREE_GB` | `20` | Disk space that must stay free: new secrets are refused below it |
| `IRONLEAF_TRUSTED_PROXIES` | none | Addresses or networks of reverse proxies whose `X-Forwarded-For` is believed, separated by commas |
| `IRONLEAF_TAILNET_ADDRESS` | none | The one address that all devices on your tailnet seem to come from, as Ironleaf or its reverse proxy sees it. The log then shows "Tailnet" for it |
| `IRONLEAF_ATTENTION_AUDIENCE` | none | Turns on `GET /api/attention` together with `IRONLEAF_ATTENTION_ORIGIN`: the exact audience of the provider's access tokens it accepts, such as `https://devops.example.com/attention`. Unset, the route answers 404. Needs `IRONLEAF_OIDC_ISSUER` |
| `IRONLEAF_ATTENTION_ORIGIN` | none | The one web page allowed to read `GET /api/attention` (CORS), as browsers write its origin, such as `https://devops.example.com`. Setting only one of the two stops the server from starting |
| `IRONLEAF_DEV` | `0` | `1` adds a sign-in without a provider, for development. Refused unless the public URL is on localhost |
| `RUST_LOG` | `info` | Log level |

`GET /api/attention` tells a dashboard page whether your vault is locked, so it can remind you to unlock it
(your links are offline until you do). It takes only `Authorization: Bearer` with an access token (RFC 9068,
type `at+jwt`) from the sign-in provider, for the configured audience, with the scope `attention.read`, and
answers `{"actions": [...]}`: one `vault_locked` action while your vault is locked, none otherwise (also without a
vault, or before your first sign-in here). It ignores cookies, changes nothing, and no other route accepts that token.

Create the server key once with `ironleaf-server gen-key PATH`. The server refuses to start with
a key other than the one its database was made with. [compose.yaml](compose.yaml) is an example
deployment.

A reverse proxy must allow bodies a little larger than `IRONLEAF_MAX_SECRET_MB`, and must not buffer them, or it
writes files to its disk unencrypted. For nginx: `client_max_body_size 101m`, `proxy_request_buffering off` and
`proxy_buffering off`.

## Development

Needs Rust, pnpm, `just` and `watchexec`.

- `just dev` runs the server and the web app with live reload. Open `http://localhost:5173`.
- `just check` runs what CI runs.
- `just e2e` tests signing in through a link, and sending files and photos, in a real browser. Needs Chrome.
- `just audit` checks dependencies for known problems.

## Licence

MIT
