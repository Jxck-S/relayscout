# relayscout

**Keeps your Nostr relay list and Blossom server list up to date, automatically.**

Your Nostr account publishes two lists that tell apps where to find you:

- a **relay list** (where your posts live, [NIP-65](https://github.com/nostr-protocol/nips/blob/master/65.md))
- a **Blossom server list** (where your media lives, [BUD-03](https://github.com/hzrd149/blossom/blob/master/buds/03.md))

Relays go down, get slow, or start charging, and keeping these lists healthy
by hand is a chore. relayscout does it for you: it finds out which relays and
servers people actually use, checks that they work, and republishes your lists
when something should change.

## Features

- **Web dashboard** for one or many Nostr accounts, with multiple users.
- **Automatic or manual.** Let it pick, or give it a fixed list. Pin relays
  you always want, block ones you never want.
- **Your schedule.** Hourly, daily, weekly, or anything in between, per account.
- **Preview first.** New accounts start in dry-run mode and show exactly what
  would change before anything is published.
- **Trusted discovery** counts administrator-owned accounts and their follows.
  An administrator can explicitly select public discovery instead.
- **Key custody** uses encrypted storage and requires a passphrase on first
  initialization unless you supply an external master key or opt out.

## Quick start (Docker)

```sh
umask 077
openssl rand -hex 32 > passphrase
# Back up this secret separately before giving the service UID read access.
sudo chown 10001 passphrase
docker run -d --mount "type=bind,src=$PWD/passphrase,dst=/run/vault,readonly" -e RELAYSCOUT_PASSPHRASE_FILE=/run/vault --name relayscout -p 127.0.0.1:8787:8787 -v relayscout:/data \
  ghcr.io/jxck-s/relayscout:latest
docker logs relayscout   # copy the setup token
```

Open **http://127.0.0.1:8787**, paste the setup token, and create your admin
account. Then:

1. **Add an account.** Paste its private key (nsec).
2. **Check the preview.** It shows the lists relayscout would publish.
3. **Turn on publishing** for that account when you're happy with it.

That's it. relayscout keeps checking on the schedule you set.

## Protect your keys

Use a separate, private secret file readable by the process (UID 10001 in the
Linux image). The [Compose file](deploy/compose.yaml) expects this file beside
the YAML. Back up the passphrase separately from the volume containing
`master.key` and SQLite. Never regenerate the secret when upgrading.

For an existing plain key run `relayscout set-passphrase` before upgrading,
or supply the passphrase file on startup. A previously wrapped vault starts
locked if the passphrase is omitted. An admin can unlock it in the UI.
`RELAYSCOUT_ALLOW_UNPROTECTED_KEY=1` explicitly permits plaintext storage
and should be used only for recovery.

See the [local security issue checklist](docs/security-issues.md) for
migration and behavior changes.

## Running it on a server

Keep the HTTP listener on loopback. For remote access, use an SSH tunnel
or terminate HTTPS at a trusted reverse proxy. Preserve the original Host
including any nonstandard port, overwrite forwarded addresses, and restrict
direct backend access. For HTTPS set the following options.

| Setting | What it does |
|---|---|
| `RELAYSCOUT_ALLOWED_HOSTS=relays.example.com` | the domain names the dashboard answers to |
| `RELAYSCOUT_SECURE_COOKIES=true` | HTTPS-only login cookie |
| `RELAYSCOUT_ALLOW_HTTP=true` | allow plain HTTP from other machines, for a trusted LAN (logins cross the network unencrypted); list the address in `RELAYSCOUT_ALLOWED_HOSTS` too |
| `RELAYSCOUT_TRUST_PROXY=true` | read the visitor's address from your proxy |

Other settings:

| Setting | Default |
|---|---|
| `RELAYSCOUT_DATA_DIR` | `./data` (`/data` in Docker) |
| `RELAYSCOUT_BIND` | `127.0.0.1:8787` (`0.0.0.0:8787` in Docker) |
| `RELAYSCOUT_PASSPHRASE_FILE` | none |
| `RUST_LOG` | `info` |

Commands:

| Command | What it does |
|---|---|
| `relayscout` | run the dashboard and scheduler |
| `relayscout set-passphrase` | add or change the passphrase |
| `relayscout reset-password <user>` | give a user a new temporary password |
| `relayscout check-seeds` | test the indexer relays and exit |

## Other ways to install

- **Ansible:** [deploy/ansible/relayscout.yml](deploy/ansible/relayscout.yml)
  installs or updates it on any host with Docker, listening on loopback with a random passphrase.
- **Binary:** download a Linux build from
  [Releases](https://github.com/Jxck-S/relayscout/releases) and run
  `./relayscout` (the dashboard is built in).

## Updating

`docker compose pull && docker compose up -d`, or re-run the Ansible playbook.

## Build without Docker

Needs Rust 1.95+ and Node 24+.

```sh
(cd web && npm ci && npm run build)
cargo build --release
./target/release/relayscout
```

For development, `npm run dev` in `web/` serves the UI with hot reload and
forwards API calls to a relayscout running on port 8787. `cargo test` runs
the backend tests.

## Learn more

[How it works](docs/how-it-works.md) covers how relays are discovered,
checked and picked, the safety checks, and how keys are stored.
