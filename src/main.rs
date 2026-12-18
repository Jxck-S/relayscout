//! relayscout: finds good Nostr relays and Blossom servers and keeps the
//! published relay lists (NIP-65, kind 10002) and Blossom server lists (kind
//! 10063) of the accounts it manages current. Clients read those lists from
//! Nostr; this service is the one that writes them. Managed through a web UI.

mod crypto;
mod db;
mod guard;
mod keeper;
mod net;
mod select;
mod settings;
mod state;
mod throttle;
mod urls;
mod web;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use clap::{Parser, Subcommand};

/// How often the scheduler looks for due accounts.
const TICK: Duration = Duration::from_secs(30);

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Where the database and master key live.
    #[arg(long, env = "RELAYSCOUT_DATA_DIR", default_value = "./data")]
    data_dir: PathBuf,
    /// Address for the web UI.
    #[arg(long, env = "RELAYSCOUT_BIND", default_value = "127.0.0.1:8787")]
    bind: String,
    /// Mark the session cookie Secure (set when served over https).
    #[arg(long, env = "RELAYSCOUT_SECURE_COOKIES")]
    secure_cookies: bool,
    /// Serve the dashboard over plain HTTP to non-localhost addresses (for
    /// example on a trusted LAN). Passwords and session cookies then cross
    /// the network unencrypted. Off: only localhost works without HTTPS.
    #[arg(long, env = "RELAYSCOUT_ALLOW_HTTP")]
    allow_http: bool,
    /// Behind a reverse proxy: take the client address for rate limiting
    /// from the last X-Forwarded-For entry.
    #[arg(long, env = "RELAYSCOUT_TRUST_PROXY")]
    trust_proxy: bool,
    /// Explicit dashboard host allowlist. Defaults to localhost and IP literals.
    #[arg(long, env = "RELAYSCOUT_ALLOWED_HOSTS", value_delimiter = ',')]
    allowed_hosts: Vec<String>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the web UI and run the scheduler (default).
    Run,
    /// Check the seed relays once and exit (non-zero if none answer).
    CheckSeeds,
    /// Set a new random password for a user and print it.
    ResetPassword { username: String },
    /// Protect master.key with a passphrase, or change it (prompts).
    SetPassphrase,
}

fn main() -> Result<()> {
    // Before any thread exists: read the passphrase and scrub it from the
    // environment.
    let secrets = crypto::take_secrets()?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(secrets))
}

/// Make the data dir private (0700) and keep new files in it private too.
fn private_data_dir(dir: &std::path::Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: umask only affects permissions of files created later.
        unsafe { libc::umask(0o077) };
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        for f in ["relayscout.db", "relayscout.db-wal", "relayscout.db-shm"] {
            let p = dir.join(f);
            if p.exists() {
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))?;
            }
        }
    }
    Ok(())
}

async fn run(secrets: crypto::Secrets) -> Result<()> {
    // reqwest links rustls with aws-lc-rs and the relay websockets link it with
    // ring, so rustls can't pick a provider on its own and panics on first TLS
    // use. Choose one for the whole process (aws-lc-rs: reqwest's default).
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    tracing_subscriber::fmt()
        // nostr-sdk logs every unreachable or refusing relay at ERROR, which is
        // normal while probing dozens of them; probe results are in the UI.
        // RUST_LOG=info,nostr_sdk=warn brings them back.
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,nostr_relay_pool=off,nostr_sdk=off".into()),
        )
        .init();

    let cli = Cli::parse();
    private_data_dir(&cli.data_dir)?;
    let db = Arc::new(db::Db::open(&cli.data_dir.join("relayscout.db"))?);

    match cli.command.unwrap_or(Command::Run) {
        Command::SetPassphrase => {
            let dir = &cli.data_dir;
            if !dir.join("master.key").exists() {
                anyhow::bail!(
                    "no master.key in {} yet: start relayscout once first",
                    dir.display()
                );
            }
            let current = if crypto::key_file_is_wrapped(dir)? {
                Some(zeroize::Zeroizing::new(rpassword::prompt_password(
                    "Current passphrase: ",
                )?))
            } else {
                None
            };
            let new = zeroize::Zeroizing::new(rpassword::prompt_password("New passphrase: ")?);
            let again = zeroize::Zeroizing::new(rpassword::prompt_password("Repeat: ")?);
            if *new != *again {
                anyhow::bail!("the passphrases don't match");
            }
            crypto::set_passphrase(dir, current.as_ref().map(|s| s.as_str()), &new)?;
            println!(
                "master.key is protected. On start, give the passphrase with \
                 RELAYSCOUT_PASSPHRASE or RELAYSCOUT_PASSPHRASE_FILE, or unlock in the web UI."
            );
            Ok(())
        }
        Command::ResetPassword { username } => {
            let Some(u) = db.user_by_name(&username)? else {
                anyhow::bail!("no user named {username}");
            };
            let pw = crypto::random_password();
            db.set_password(&u, &crypto::hash_password(&pw)?, true, None)?;
            println!("new temporary password for {}: {pw}", u.username);
            Ok(())
        }
        Command::CheckSeeds => {
            drop(secrets);
            let vault = Arc::new(crypto::Vault::locked(cli.data_dir.join("master.key")));
            let keeper = keeper::Keeper::new(db.clone(), vault)?;
            keeper.check_seeds(&db.settings()?).await;
            let alive = keeper
                .state
                .read()
                .await
                .seeds
                .values()
                .filter(|h| h.consecutive_failures == 0)
                .count();
            if alive == 0 {
                anyhow::bail!("no seed relay answered");
            }
            Ok(())
        }
        Command::Run => {
            let instance = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(cli.data_dir.join("worker.lock"))?;
            instance
                .try_lock()
                .map_err(|_| anyhow::anyhow!("cannot acquire exclusive worker lock"))?;
            let existing =
                db.kv_get("vault_fingerprint")?.is_some() || !db.accounts(None)?.is_empty();
            let vault = Arc::new(crypto::Vault::load(&cli.data_dir, secrets, existing)?);
            let keeper = Arc::new(keeper::Keeper::new(db.clone(), vault)?);
            keeper.check_vault_fingerprint()?;
            let opts = web::Options {
                secure_cookies: cli.secure_cookies,
                allow_http: cli.allow_http,
                trust_proxy: cli.trust_proxy,
                allowed_hosts: cli
                    .allowed_hosts
                    .iter()
                    .map(|h| h.trim().to_ascii_lowercase())
                    .filter(|h| !h.is_empty())
                    .collect(),
            };
            let app = web::App::new(db.clone(), keeper.clone(), opts);
            if let Some(token) = app.setup_token.lock().unwrap().clone() {
                tracing::warn!(
                    "no users yet: open http://{} and create the admin account with setup token {token}",
                    cli.bind
                );
            }
            let bind = cli.bind.clone();
            let server = tokio::spawn(async move { web::serve(&bind, app).await });

            let scheduler = async {
                let mut tick = tokio::time::interval(TICK);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tick.tick().await;
                    keeper.tick().await;
                }
            };
            tokio::select! {
                _ = scheduler => unreachable!(),
                r = server => match r {
                    Ok(Ok(())) => anyhow::bail!("web server stopped"),
                    Ok(Err(e)) => Err(e),
                    Err(e) => anyhow::bail!("web server crashed: {e}"),
                },
                _ = shutdown_signal() => {
                    tracing::info!("shutting down");
                    Ok(())
                }
            }
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("installing SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = term.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
