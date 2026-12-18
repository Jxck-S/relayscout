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
- **Hard to fool.** Popularity is counted among the people your accounts
  follow, so fake accounts can't push junk relays into your lists.
- **Keys stay locked up.** Private keys are encrypted at rest, optionally
  behind a passphrase, and never shown again after you add them.

## Quick start (Docker)

```sh
git clone https://github.com/Jxck-S/relayscout
cd relayscout
docker build -t relayscout .
docker run -d --name relayscout -p 127.0.0.1:8787:8787 -v relayscout:/data relayscout
docker logs relayscout   # copy the setup token
```

Open **http://127.0.0.1:8787**, paste the setup token, and create your admin
account. Then:

1. **Add an account.** Paste its private key (nsec).
2. **Check the preview.** It shows the lists relayscout would publish.
3. **Turn on publishing** for that account when you're happy with it.

That's it. relayscout keeps checking on the schedule you set.

## Protect your keys (recommended)

Stored keys are encrypted with a master key in the data folder. Add a
passphrase so a copied data folder or backup is useless on its own:

```sh
echo 'a long passphrase you will remember' > ./relayscout_pass
docker run -d --name relayscout -p 127.0.0.1:8787:8787 -v relayscout:/data \
  -v ./relayscout_pass:/run/secrets/pass:ro \
  -e RELAYSCOUT_PASSPHRASE_FILE=/run/secrets/pass relayscout
```

If you start without the passphrase, the dashboard asks an admin to unlock it
before anything is published. **Back up the data volume and remember the
passphrase.** Without both, stored keys can't be recovered and have to be
added again.

## Running it on a server

Put relayscout behind HTTPS (Caddy, nginx, Traefik) and set:

| Setting | What it does |
|---|---|
| `RELAYSCOUT_ALLOWED_HOSTS=relays.example.com` | the domain names the dashboard answers to |
| `RELAYSCOUT_SECURE_COOKIES=true` | HTTPS-only login cookie |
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
