//! Secrets: nsec encryption at rest, the master key, password hashing,
//! session tokens.
//!
//! Account keys are sealed with two independent AEADs in cascade:
//! XChaCha20-Poly1305 inside AES-256-GCM, each with its own key derived from
//! the master key by HKDF-SHA512, and the account's pubkey as associated data.
//! Breaking one cipher still leaves the other. (Both are 256-bit symmetric
//! ciphers, which quantum attacks only weaken to ~128-bit strength.)
//!
//! The master key lives in `master.key`. Plain, or wrapped under a passphrase
//! with Argon2id (memory-hard), in which case the vault starts locked unless
//! the passphrase is supplied (env or secret file) and an admin unlocks it in
//! the web UI.

use std::path::{Path, PathBuf};
use std::sync::RwLock;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use anyhow::{Context, Result, anyhow, bail};
use argon2::Argon2;
use argon2::password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

const GCM_NONCE: usize = 12;
const X_NONCE: usize = 24;
/// Format byte of cascade-sealed blobs.
const V2: u8 = 2;
const KEY_FILE: &str = "master.key";
const WRAP_AAD: &[u8] = b"relayscout master key v2";

/// Argon2id cost for the passphrase: 128 MiB, 4 passes.
const KDF_M_KIB: u32 = 128 * 1024;
const KDF_T: u32 = 4;
const KDF_P: u32 = 1;

/// The two ciphers derived from one 32-byte key.
struct Cascade {
    inner: XChaCha20Poly1305,
    outer: Aes256Gcm,
}

impl Cascade {
    fn new(key: &[u8; 32], context: &[u8]) -> Self {
        let hk = Hkdf::<Sha512>::new(Some(b"relayscout"), key);
        let mut a = Zeroizing::new([0u8; 32]);
        let mut b = Zeroizing::new([0u8; 32]);
        hk.expand(&[context, b"/xchacha20poly1305"].concat(), &mut *a)
            .expect("32 bytes is a valid HKDF length");
        hk.expand(&[context, b"/aes256gcm"].concat(), &mut *b)
            .expect("32 bytes is a valid HKDF length");
        Self {
            inner: XChaCha20Poly1305::new(&(*a).into()),
            outer: Aes256Gcm::new(&Key::<Aes256Gcm>::from(*b)),
        }
    }

    fn seal(&self, msg: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let xn: [u8; X_NONCE] = random_bytes();
        let gn: [u8; GCM_NONCE] = random_bytes();
        let mid = self
            .inner
            .encrypt(&XNonce::from(xn), Payload { msg, aad })
            .map_err(|_| anyhow!("encryption failed"))?;
        let ct = self
            .outer
            .encrypt(&Nonce::from(gn), Payload { msg: &mid, aad })
            .map_err(|_| anyhow!("encryption failed"))?;
        let mut out = Vec::with_capacity(1 + X_NONCE + GCM_NONCE + ct.len());
        out.push(V2);
        out.extend_from_slice(&xn);
        out.extend_from_slice(&gn);
        out.extend(ct);
        Ok(out)
    }

    fn open(&self, blob: &[u8], aad: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        if blob.len() <= 1 + X_NONCE + GCM_NONCE || blob[0] != V2 {
            return None;
        }
        let (xn, rest) = blob[1..].split_at(X_NONCE);
        let (gn, ct) = rest.split_at(GCM_NONCE);
        let mid = Zeroizing::new(
            self.outer
                .decrypt(&Nonce::try_from(gn).ok()?, Payload { msg: ct, aad })
                .ok()?,
        );
        let pt = self
            .inner
            .decrypt(&XNonce::try_from(xn).ok()?, Payload { msg: &mid, aad })
            .ok()?;
        Some(Zeroizing::new(pt))
    }
}

/// Ciphers for account keys, derived from the master key.
struct Unlocked {
    cascade: Cascade,
    /// Identifies the master key without revealing it (stored in the db, so a
    /// swapped key file is noticed).
    fingerprint: String,
    /// Single AES-256-GCM keyed by the master key directly: the format before
    /// the cascade, read only so old blobs can be migrated.
    legacy: Aes256Gcm,
}

impl Unlocked {
    fn new(master: &[u8; 32]) -> Self {
        let hk = Hkdf::<Sha512>::new(Some(b"relayscout"), master);
        let mut fp = [0u8; 16];
        hk.expand(b"relayscout key fingerprint", &mut fp)
            .expect("16 bytes is a valid HKDF length");
        Self {
            fingerprint: hex::encode(fp),
            cascade: Cascade::new(master, b"relayscout account keys"),
            legacy: Aes256Gcm::new(&Key::<Aes256Gcm>::from(*master)),
        }
    }
}

/// `master.key` wrapped under a passphrase.
#[derive(Serialize, Deserialize)]
struct WrappedKey {
    format: String,
    kdf: String,
    m_kib: u32,
    t: u32,
    p: u32,
    salt: String,
    blob: String,
}

fn kdf(passphrase: &str, salt: &[u8], m: u32, t: u32, p: u32) -> Result<Zeroizing<[u8; 32]>> {
    let params =
        argon2::Params::new(m, t, p, Some(32)).map_err(|e| anyhow!("argon2 params: {e}"))?;
    let a = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    a.hash_password_into(passphrase.as_bytes(), salt, &mut *out)
        .map_err(|e| anyhow!("argon2: {e}"))?;
    Ok(out)
}

fn wrap(master: &[u8; 32], passphrase: &str) -> Result<String> {
    let salt: [u8; 16] = random_bytes();
    let k = kdf(passphrase, &salt, KDF_M_KIB, KDF_T, KDF_P)?;
    let blob = Cascade::new(&k, b"relayscout key wrap").seal(master, WRAP_AAD)?;
    Ok(serde_json::to_string_pretty(&WrappedKey {
        format: "relayscout-wrapped-key-v2".into(),
        kdf: "argon2id".into(),
        m_kib: KDF_M_KIB,
        t: KDF_T,
        p: KDF_P,
        salt: hex::encode(salt),
        blob: hex::encode(blob),
    })? + "\n")
}

fn unwrap_key(w: &WrappedKey, passphrase: &str) -> Result<Zeroizing<[u8; 32]>> {
    if w.format != "relayscout-wrapped-key-v2"
        || w.kdf != "argon2id"
        || w.m_kib != KDF_M_KIB
        || w.t != KDF_T
        || w.p != KDF_P
        || w.salt.len() != 32
        || w.blob.len() != 2 * (1 + X_NONCE + GCM_NONCE + 32 + 32)
    {
        bail!("unsupported master.key format or parameters");
    }
    let k = kdf(passphrase, &hex::decode(&w.salt)?, w.m_kib, w.t, w.p)?;
    let pt = Cascade::new(&k, b"relayscout key wrap")
        .open(&hex::decode(&w.blob)?, WRAP_AAD)
        .ok_or_else(|| anyhow!("wrong passphrase"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    if pt.len() != 32 {
        bail!("wrapped key has the wrong length");
    }
    key.copy_from_slice(&pt);
    Ok(key)
}

enum KeyFile {
    Plain(Zeroizing<[u8; 32]>),
    Wrapped(WrappedKey),
}

fn read_key_file(p: &Path) -> Result<KeyFile> {
    anyhow::ensure!(p.metadata()?.len() <= 4096, "oversized master.key");
    let text = Zeroizing::new(std::fs::read_to_string(p)?);
    let t = text.trim();
    if t.starts_with('{') {
        let w: WrappedKey = serde_json::from_str(t)
            .with_context(|| format!("{} is not a key file", p.display()))?;
        Ok(KeyFile::Wrapped(w))
    } else {
        Ok(KeyFile::Plain(decode_key(t).with_context(|| {
            format!("{} is not a valid key", p.display())
        })?))
    }
}

pub struct Secrets {
    pass: Option<Zeroizing<String>>,
    master: Option<Zeroizing<String>>,
}

pub fn take_secrets() -> Result<Secrets> {
    let pass = read_passphrase_env().map_err(|e| anyhow!(e))?;
    let master = std::env::var("RELAYSCOUT_MASTER_KEY")
        .ok()
        .map(Zeroizing::new);
    // SAFETY: called before starting any threads.
    unsafe {
        std::env::remove_var("RELAYSCOUT_PASSPHRASE");
        std::env::remove_var("RELAYSCOUT_MASTER_KEY");
    }
    Ok(Secrets { pass, master })
}

fn allow_plain() -> bool {
    std::env::var("RELAYSCOUT_ALLOW_UNPROTECTED_KEY").as_deref() == Ok("1")
}

fn read_passphrase_env() -> std::result::Result<Option<Zeroizing<String>>, String> {
    if let Some(v) = std::env::var_os("RELAYSCOUT_PASSPHRASE")
        && !v.is_empty()
    {
        let v = Zeroizing::new(
            v.into_string()
                .map_err(|_| "RELAYSCOUT_PASSPHRASE is not UTF-8")?,
        );
        return Ok(Some(v));
    }
    if let Ok(path) = std::env::var("RELAYSCOUT_PASSPHRASE_FILE")
        && !path.is_empty()
    {
        let raw = Zeroizing::new(
            std::fs::read_to_string(&path)
                .map_err(|e| format!("reading RELAYSCOUT_PASSPHRASE_FILE {path}: {e}"))?,
        );
        let v = Zeroizing::new(raw.trim_end_matches(['\n', '\r']).to_string());
        if !v.is_empty() {
            return Ok(Some(v));
        }
    }
    Ok(None)
}

pub fn check_passphrase(p: &str) -> Result<()> {
    if p.chars().count() < 12 {
        bail!("the passphrase must be at least 12 characters");
    }
    Ok(())
}

/// Encrypts account keys. May be locked until the passphrase is given.
pub struct Vault {
    path: PathBuf,
    /// The key file is wrapped under a passphrase.
    protected: bool,
    unlocked: RwLock<Option<Unlocked>>,
}

impl Vault {
    /// Open the vault: `RELAYSCOUT_MASTER_KEY` (64 hex chars) if set, else
    /// `master.key` in the data dir, created on first run (wrapped when a
    /// passphrase is given). A plain key file is wrapped as soon as a
    /// passphrase is supplied.
    pub fn load(data_dir: &Path, secrets: Secrets, existing: bool) -> Result<Self> {
        let path = data_dir.join(KEY_FILE);
        if let Some(v) = secrets.master
            && !v.trim().is_empty()
        {
            let k =
                decode_key(v.trim()).context("RELAYSCOUT_MASTER_KEY must be 64 hex characters")?;
            return Ok(Self::open_with(path, false, &k));
        }
        let pass = secrets.pass;
        if let Some(p) = &pass {
            check_passphrase(p)?;
        }
        if !path.exists() {
            anyhow::ensure!(
                !existing,
                "missing master.key for existing vault, restore it from backup"
            );
            let k: Zeroizing<[u8; 32]> = Zeroizing::new(random_bytes());
            return match &pass {
                Some(p) => {
                    write_private(&path, &wrap(&k, p)?, false)?;
                    tracing::warn!(
                        "created {} protected by your passphrase: back up the file and remember the passphrase",
                        path.display()
                    );
                    Ok(Self::open_with(path, true, &k))
                }
                None => {
                    anyhow::ensure!(
                        allow_plain(),
                        "set RELAYSCOUT_PASSPHRASE_FILE to initialize a protected vault"
                    );
                    write_private(&path, &Zeroizing::new(hex::encode(*k)), false)?;
                    tracing::warn!(
                        "created {} unprotected: anyone with this file can decrypt the stored keys. \
                         Set RELAYSCOUT_PASSPHRASE (or run `relayscout set-passphrase`) to protect it",
                        path.display()
                    );
                    Ok(Self::open_with(path, false, &k))
                }
            };
        }
        match read_key_file(&path)? {
            KeyFile::Plain(k) => match &pass {
                Some(p) => {
                    write_private(&path, &wrap(&k, p)?, true)?;
                    tracing::warn!("{} is now protected by your passphrase", path.display());
                    Ok(Self::open_with(path, true, &k))
                }
                None => {
                    anyhow::ensure!(
                        allow_plain(),
                        "protect existing master.key with set-passphrase"
                    );
                    tracing::warn!(
                        "{} is not passphrase-protected (see `relayscout set-passphrase`)",
                        path.display()
                    );
                    Ok(Self::open_with(path, false, &k))
                }
            },
            KeyFile::Wrapped(w) => match &pass {
                Some(p) => {
                    let k = unwrap_key(&w, p).context("unlocking master.key")?;
                    Ok(Self::open_with(path, true, &k))
                }
                None => {
                    tracing::warn!(
                        "master.key is passphrase-protected and no passphrase was given: \
                         the vault is locked until an admin unlocks it in the web UI"
                    );
                    Ok(Self {
                        path,
                        protected: true,
                        unlocked: RwLock::new(None),
                    })
                }
            },
        }
    }

    fn open_with(path: PathBuf, protected: bool, k: &[u8; 32]) -> Self {
        Self {
            path,
            protected,
            unlocked: RwLock::new(Some(Unlocked::new(k))),
        }
    }

    #[cfg(test)]
    pub fn from_key(key: &[u8; 32]) -> Self {
        Self::open_with(PathBuf::new(), false, key)
    }

    pub fn locked(path: PathBuf) -> Self {
        Self {
            path,
            protected: true,
            unlocked: RwLock::new(None),
        }
    }

    pub fn is_locked(&self) -> bool {
        self.unlocked.read().map(|u| u.is_none()).unwrap_or(true)
    }

    pub fn is_protected(&self) -> bool {
        self.protected
    }

    /// The master key's fingerprint, when unlocked.
    pub fn fingerprint(&self) -> Option<String> {
        self.unlocked
            .read()
            .ok()?
            .as_ref()
            .map(|u| u.fingerprint.clone())
    }

    /// Unlock with the passphrase. Slow on purpose (Argon2id): run it off the
    /// async threads.
    pub fn unlock(&self, passphrase: &str, verify: impl FnOnce(&Self) -> Result<()>) -> Result<()> {
        if !self.is_locked() {
            return Ok(());
        }
        let KeyFile::Wrapped(w) = read_key_file(&self.path)? else {
            bail!("master.key is not passphrase-protected");
        };
        let k = unwrap_key(&w, passphrase)?;
        let candidate = Self::open_with(self.path.clone(), true, &k);
        verify(&candidate)?;
        *self
            .unlocked
            .write()
            .map_err(|_| anyhow!("lock poisoned"))? = candidate
            .unlocked
            .into_inner()
            .map_err(|_| anyhow!("lock poisoned"))?;
        Ok(())
    }

    /// Seal an account key, bound to `aad` (its pubkey) so a blob can't be
    /// moved to another row.
    pub fn seal(&self, plaintext: &str, aad: &str) -> Result<Vec<u8>> {
        let g = self.unlocked.read().map_err(|_| anyhow!("lock poisoned"))?;
        let u = g
            .as_ref()
            .ok_or_else(|| anyhow!("the key vault is locked"))?;
        u.cascade.seal(plaintext.as_bytes(), aad.as_bytes())
    }

    /// Open an account key. The flag is true when the blob is in the old
    /// single-cipher format and should be resealed.
    pub fn open(&self, blob: &[u8], aad: &str) -> Result<(Zeroizing<String>, bool)> {
        let g = self.unlocked.read().map_err(|_| anyhow!("lock poisoned"))?;
        let u = g
            .as_ref()
            .ok_or_else(|| anyhow!("the key vault is locked"))?;
        if let Some(pt) = u.cascade.open(blob, aad.as_bytes()) {
            let s = std::str::from_utf8(&pt)
                .context("stored key is not text")?
                .to_owned();
            return Ok((Zeroizing::new(s), false));
        }
        if blob.len() > GCM_NONCE {
            let (nonce, ct) = blob.split_at(GCM_NONCE);
            if let Ok(n) = Nonce::try_from(nonce)
                && let Ok(pt) = u.legacy.decrypt(
                    &n,
                    Payload {
                        msg: ct,
                        aad: aad.as_bytes(),
                    },
                )
            {
                let pt = Zeroizing::new(pt);
                let s = std::str::from_utf8(&pt)
                    .context("stored key is not text")?
                    .to_owned();
                return Ok((Zeroizing::new(s), true));
            }
        }
        bail!("cannot decrypt stored key (wrong master key?)")
    }
}

/// Wrap, rewrap or create the key file under a new passphrase (CLI).
pub fn set_passphrase(data_dir: &Path, current: Option<&str>, new: &str) -> Result<()> {
    check_passphrase(new)?;
    let path = data_dir.join(KEY_FILE);
    let key = match read_key_file(&path)? {
        KeyFile::Plain(k) => k,
        KeyFile::Wrapped(w) => unwrap_key(
            &w,
            current.ok_or_else(|| anyhow!("the current passphrase is needed"))?,
        )?,
    };
    write_private(&path, &wrap(&key, new)?, true)
}

pub fn key_file_is_wrapped(data_dir: &Path) -> Result<bool> {
    Ok(matches!(
        read_key_file(&data_dir.join(KEY_FILE))?,
        KeyFile::Wrapped(_)
    ))
}

fn decode_key(s: &str) -> Result<Zeroizing<[u8; 32]>> {
    let mut v = hex::decode(s)?;
    let mut k = Zeroizing::new([0u8; 32]);
    if v.len() != 32 {
        v.zeroize();
        bail!("key must be 32 bytes");
    }
    k.copy_from_slice(&v);
    v.zeroize();
    Ok(k)
}

/// Write a 0600 file. With `replace`, atomically via a temp file + rename.
fn write_private(path: &Path, contents: &str, replace: bool) -> Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let target = if replace {
        path.with_extension("key.tmp")
    } else {
        path.to_path_buf()
    };
    if replace {
        let _ = std::fs::remove_file(&target);
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&target)?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    std::fs::write(&target, contents)?;
    if replace {
        std::fs::rename(&target, path)?;
    }
    Ok(())
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    rand::random()
}

/// A new session token (sent to the browser) and its hash (stored).
pub fn new_token() -> (String, String) {
    let t = hex::encode(random_bytes::<32>());
    let h = token_hash(&t);
    (t, h)
}

pub fn token_hash(token: &str) -> String {
    hex::encode(sha2::Sha256::digest(token.as_bytes()))
}

/// A readable random password for resets and new users.
pub fn random_password() -> String {
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    random_bytes::<16>()
        .iter()
        .map(|b| ALPHABET[*b as usize % ALPHABET.len()] as char)
        .collect()
}

pub fn hash_password(pw: &str) -> Result<String> {
    Ok(Argon2::default()
        .hash_password(pw.as_bytes())
        .map_err(|e| anyhow!("hashing password: {e}"))?
        .to_string())
}

pub fn verify_password(pw: &str, hash: &str) -> bool {
    PasswordHash::new(hash)
        .map(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open() {
        let v = Vault::from_key(&random_bytes());
        let blob = v.seal("nsec1secret", "pk1").unwrap();
        assert_eq!(blob[0], V2);
        let (pt, legacy) = v.open(&blob, "pk1").unwrap();
        assert_eq!(pt.as_str(), "nsec1secret");
        assert!(!legacy);
        assert!(v.open(&blob, "pk2").is_err(), "bound to its pubkey");
        assert!(Vault::from_key(&random_bytes()).open(&blob, "pk1").is_err());
        let mut bad = blob.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(v.open(&bad, "pk1").is_err(), "tampering is detected");
    }

    #[test]
    fn legacy_blobs_open_and_are_flagged() {
        let master: [u8; 32] = random_bytes();
        let old = Aes256Gcm::new(&Key::<Aes256Gcm>::from(master));
        let n: [u8; GCM_NONCE] = random_bytes();
        let mut blob = n.to_vec();
        blob.extend(
            old.encrypt(
                &Nonce::from(n),
                Payload {
                    msg: b"nsec1old",
                    aad: b"pk",
                },
            )
            .unwrap(),
        );
        let (pt, legacy) = Vault::from_key(&master).open(&blob, "pk").unwrap();
        assert_eq!(pt.as_str(), "nsec1old");
        assert!(legacy);
    }

    #[test]
    fn passphrase_wrap_round_trip() {
        let dir = std::env::temp_dir().join(format!("rs-vault-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(KEY_FILE);
        let master: [u8; 32] = random_bytes();
        write_private(&path, &hex::encode(master), false).unwrap();
        let sealed = Vault::from_key(&master).seal("nsec1x", "pk").unwrap();

        set_passphrase(&dir, None, "correct horse battery").unwrap();
        assert!(key_file_is_wrapped(&dir).unwrap());
        assert!(
            !std::fs::read_to_string(&path)
                .unwrap()
                .contains(&hex::encode(master))
        );

        let v = Vault {
            path: path.clone(),
            protected: true,
            unlocked: RwLock::new(None),
        };
        assert!(v.is_locked());
        assert!(v.seal("x", "pk").is_err());
        assert!(v.unlock("wrong passphrase!", |_| Ok(())).is_err());
        assert!(
            v.unlock("correct horse battery", |_| bail!(
                "fingerprint unavailable"
            ))
            .is_err()
        );
        assert!(v.is_locked());
        v.unlock("correct horse battery", |_| Ok(())).unwrap();
        assert_eq!(v.open(&sealed, "pk").unwrap().0.as_str(), "nsec1x");

        assert!(set_passphrase(&dir, Some("nope nope nope"), "another passphrase").is_err());
        set_passphrase(&dir, Some("correct horse battery"), "another passphrase").unwrap();
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn passwords() {
        let h = hash_password("correct horse").unwrap();
        assert!(verify_password("correct horse", &h));
        assert!(!verify_password("wrong", &h));
        assert_eq!(random_password().len(), 16);
    }
}
