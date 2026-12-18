# How relayscout works

relayscout keeps two signed Nostr events current for each account it manages:
the relay list (NIP-65, kind 10002) and the Blossom server list (kind 10063).
Those events on Nostr are the source of truth; relayscout only writes them.

## Discovery, checks and picking

1. **Sample** (every `discovery_hours`, default 24) from the seeds (default:
   purplepag.es, user.kindpag.es, indexer.coracle.social, directory.yabu.me,
   profiles.nostr1.com) and the 3 most used relays found last time:
   - **Public** (the default) pages through recent events from everyone,
     overlaps timestamp boundaries and rejects incomplete samples when
     resource limits are hit. Fake accounts can influence it, which the
     candidate waiting period and health checks below limit.
   - **Trusted** (opt-in) uses accounts owned by administrators and their
     direct follows. If fewer than `min_trusted_authors` relay lists arrive,
     it uses the public sample and logs a warning. If either candidate pool
     comes back empty, the previous sample stays in use.

   Keep each author's newest list and count write relays and Blossom servers
   per person. One-relay lists (bridges, app-generated accounts) don't count.
   A newly seen server waits `candidate_min_age_days` (default 3) before it
   can be picked automatically. A failed discovery retries after an hour.
2. **Probe** (popular ones every `probe_hours`, default 6; an account's own
   entries on each of its runs): relays get NIP-11 (payment, auth, restricted
   writes rule them out) and a timed REQ; Blossom servers get `GET /` and a
   BUD-06 `HEAD /upload` preflight. Automatic candidates need a readable
   NIP-11 policy or a confirmed HTTP 200 upload preflight, respectively. Only
   public internet addresses are contacted (names are resolved and private,
   loopback and link-local answers refused), redirects aren't followed, and
   errors are reported coarsely.
3. **Pick** (auto mode): always-keep entries while reachable, then healthy
   entries already published (if keep existing), then the best by
   `0.5·popularity (log) + 0.3·latency + 0.2·uptime`. Candidates are what
   discovery found plus the account's own entries (never another user's
   pins). Seeds, global
   exclusions, never-use entries and relays that refused your list in the last
   7 days are left out.
4. **Publish** when the list changed; resend the same signed event when it's
   older than `rebroadcast_after_days`. Sent to the new relays, the account's
   current write relays and the seeds. A successful send restarts the timer
   for that signed event. Profile events are read only.

## Per-list options

- **Mode:** automatic (picked as above), manual (publish exactly your
  always-keep list) or off.
- **Always keep:** pinned entries, kept while they're reachable.
- **Never use:** entries (or whole hosts) that are never picked.
- **Starter list:** used until the account has published a list.
- **Size** and **keep existing** (don't swap out healthy entries).
- Per account: schedule, publishing on/off, and how often an unchanged list
  is resent.

## Safety checks

- Never publishes an empty list.
- Require a completed subscription and confirm the observed list versions again before sending.
- If a list seen before now reads as missing or older, that list is skipped
  this run (a bad read, not a real change).
- Indexer (seed) relays are never put in a published relay list.
- Relays that refused one of your lists are left out for 7 days.
- An admin switch pauses publishing for everyone.

## Key storage

Each managed account's private key is sealed with **two ciphers in cascade**,
XChaCha20-Poly1305 inside AES-256-GCM, with independent keys derived from the
master key by HKDF-SHA512 and the account's pubkey as associated data. A break
in either cipher still leaves the other. Keys are never sent back to the
browser or logged; relayscout wipes its own copies after use (copies in
library buffers may linger in memory until reused).

The data dir is made private (0700, files 0600) and deleted rows are
overwritten. The database records the master key's fingerprint and whether
it was passphrase-protected: a different or unprotected `master.key` is
refused, so a swapped key file can't quietly take over newly added keys.

The master key is `master.key` in the data dir. **Protect it with a
passphrase** (Argon2id, 128 MiB, 4 passes), so a stolen volume or backup is
useless:

```sh
relayscout set-passphrase                  # wraps the existing key file (prompts)
# or start with a passphrase: a new or plain key file is wrapped automatically
docker run ... -e RELAYSCOUT_PASSPHRASE_FILE=/run/secrets/relayscout_pass ...
```

On start, the passphrase comes from `RELAYSCOUT_PASSPHRASE` or
`RELAYSCOUT_PASSPHRASE_FILE`. Without it, the server starts **locked**: the UI
works, but nothing is signed or published until an admin unlocks the vault in
the web UI (after every restart). Back up `master.key` and remember the
passphrase: without both, the stored keys can't be recovered and each one has
to be re-entered from the account menu.

On post-quantum: 256-bit symmetric ciphers are already considered safe
against quantum attacks (Grover's algorithm leaves ~128-bit strength), and
TLS to relays uses the hybrid X25519 + ML-KEM-768 key exchange by default.
The quantum weak point is Nostr itself: nsecs are secp256k1 keys, and a large
enough quantum computer could derive one from the public npub, which no
storage scheme can prevent.

Blossom probes sign with a throwaway key, never an account's.

## Web security

- Username and password login (Argon2), HttpOnly SameSite=Strict session
  cookie, a custom header required on every change (blocks cross-site forms).
- The first admin needs a one-time setup token from the server log.
- With secure cookies off only loopback hostnames and addresses are accepted,
  unless `RELAYSCOUT_ALLOW_HTTP=true` opts in to plain HTTP (a trusted LAN).
  An explicit `RELAYSCOUT_ALLOWED_HOSTS` list replaces the default hosts.
  Unsafe browser requests must match the expected origin when supplied.
- Login attempts are rate-limited per client and account; password hashing runs a few at
  a time; request bodies are capped at 64 KB.
- Limits: 50 entries per list, 25 accounts per non-admin user.
- Users only see their own accounts; admins see everything.

## Reading the lists from your own tools

Bots should read the published 10002/10063 from Nostr, cache the last good
copy, and fall back to the seed indexers only when the cache is empty or every
cached relay is dead.

