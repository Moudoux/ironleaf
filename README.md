# Ironleaf

Share secrets, text and files, that destroy themselves. Self-hosted, for a home server.

**Under construction.** You can sign in and set up your vault, but not share anything yet. The design and the
order it is built in are in [docs/PLAN.md](docs/PLAN.md).

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `IRONLEAF_PUBLIC_URL` | required | The exact `https://` address opened in the browser. `http://` works only for localhost. A name, not an IP address, as passkeys need one |
| `IRONLEAF_MASTER_KEY_FILE` | `<data dir>/master.key` | The server key. Must not be readable by group or others |
| `IRONLEAF_DATA_DIR` | `/data` | Where the database is kept |
| `IRONLEAF_LISTEN` | `0.0.0.0:8080` | Address and port to listen on |
| `IRONLEAF_WEB_DIR` | `/app/web` | The built web app |
| `IRONLEAF_OIDC_ISSUER` | required | The OpenID Connect provider people sign in with, such as Pocket ID |
| `IRONLEAF_OIDC_CLIENT_ID` | required | The client made for Ironleaf there, with the callback `<public URL>/auth/callback` |
| `IRONLEAF_OIDC_CLIENT_SECRET_FILE` | none | A file with the client's secret. Leave it out for a public client |
| `IRONLEAF_OIDC_CA_FILE` | none | More root certificates (PEM) for the provider, such as a home network's CA |
| `IRONLEAF_TRUSTED_PROXIES` | none | Addresses or networks of reverse proxies whose `X-Forwarded-For` is believed, separated by commas |
| `IRONLEAF_DEV` | `0` | `1` adds a sign-in without a provider, for development. Refused unless the public URL is on localhost |
| `RUST_LOG` | `info` | Log level |

Create the server key once with `ironleaf-server gen-key PATH`. The server refuses to start with
a key other than the one its database was made with. [compose.yaml](compose.yaml) is an example
deployment.

## Development

Needs Rust, pnpm, `just` and `watchexec`.

- `just dev` runs the server and the web app with live reload. Open `http://localhost:5173`.
- `just check` runs what CI runs.
- `just audit` checks dependencies for known problems.

## Licence

MIT
