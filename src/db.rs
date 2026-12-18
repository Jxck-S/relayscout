//! SQLite storage: users, sessions, managed accounts, activity, settings.
//! Queries are tiny and local, so a mutex around one connection is enough.

use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;

use crate::settings::{AccountSettings, Settings};
use crate::state::{AccountState, State, now};

pub struct Db {
    conn: Mutex<Connection>,
}

#[derive(Debug, Clone, Serialize)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub is_admin: bool,
    pub created_at: u64,
    #[serde(skip)]
    pub password_hash: String,
    pub must_change_password: bool,
}

#[derive(Debug, Clone)]
pub struct Account {
    pub revision: i64,
    pub id: i64,
    pub user_id: i64,
    pub label: String,
    /// Hex public key.
    pub pubkey: String,
    pub nsec_enc: Vec<u8>,
    pub settings: AccountSettings,
    pub state: AccountState,
    pub next_run_at: u64,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Activity {
    pub id: i64,
    pub account_id: Option<i64>,
    pub ts: u64,
    pub level: String,
    pub message: String,
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label TEXT NOT NULL,
    pubkey TEXT NOT NULL UNIQUE,
    nsec_enc BLOB NOT NULL,
    settings TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT '{}',
    next_run_at INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS activity (
    id INTEGER PRIMARY KEY,
    account_id INTEGER REFERENCES accounts(id) ON DELETE CASCADE,
    ts INTEGER NOT NULL,
    level TEXT NOT NULL,
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS activity_account ON activity(account_id, id);
CREATE TABLE IF NOT EXISTS kv (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"#;

/// Sessions kept per user; older ones are signed out.
pub const MAX_SESSIONS: usize = 10;
/// Session lifetime.
pub const SESSION_SECS: u64 = 30 * 24 * 3600;
/// Activity rows kept per account (and for global entries).
const ACTIVITY_KEEP: i64 = 500;

fn user_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<User> {
    Ok(User {
        id: r.get(0)?,
        username: r.get(1)?,
        password_hash: r.get(2)?,
        is_admin: r.get(3)?,
        must_change_password: r.get(4)?,
        created_at: r.get::<_, i64>(5)? as u64,
    })
}
const USER_COLS: &str = "id, username, password_hash, is_admin, must_change_password, created_at";

fn account_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Account> {
    let settings: String = r.get(5)?;
    let state: String = r.get(6)?;
    Ok(Account {
        revision: r.get(9)?,
        id: r.get(0)?,
        user_id: r.get(1)?,
        label: r.get(2)?,
        pubkey: r.get(3)?,
        nsec_enc: r.get(4)?,
        settings: serde_json::from_str(&settings).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, Box::new(e))
        })?,
        state: serde_json::from_str(&state).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(6, rusqlite::types::Type::Text, Box::new(e))
        })?,
        next_run_at: r.get::<_, i64>(7)? as u64,
        created_at: r.get::<_, i64>(8)? as u64,
    })
}
const ACCOUNT_COLS: &str =
    "id, user_id, label, pubkey, nsec_enc, settings, state, next_run_at, created_at, revision";

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        Self::init(conn)
    }

    #[cfg(test)]
    pub fn memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        // Overwrite deleted content, so removed or resealed keys do not
        // linger in free pages.
        conn.pragma_update(None, "secure_delete", "ON")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.execute_batch(SCHEMA)?;
        // Persistent high-water marks also cover databases created before this migration.
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS identities (name TEXT PRIMARY KEY, last INTEGER NOT NULL);
        INSERT OR IGNORE INTO identities SELECT 'users',coalesce(max(id),0) FROM users;
        INSERT OR IGNORE INTO identities SELECT 'accounts',coalesce(max(id),0) FROM accounts;
        CREATE TRIGGER IF NOT EXISTS new_user_id AFTER INSERT ON users BEGIN UPDATE identities SET last=max(last,new.id) WHERE name='users'; END;
        CREATE TRIGGER IF NOT EXISTS new_account_id AFTER INSERT ON accounts BEGIN UPDATE identities SET last=max(last,new.id) WHERE name='accounts'; END;")?;
        if !tx
            .prepare("SELECT * FROM accounts")?
            .column_names()
            .any(|n| n == "revision")
        {
            tx.execute_batch(
                "ALTER TABLE accounts ADD COLUMN revision INTEGER NOT NULL DEFAULT 0",
            )?;
        }
        tx.commit()?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn c(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    // ---- key/value: settings and global discovery state ----

    pub fn kv_get(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .c()
            .query_row("SELECT value FROM kv WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    pub fn kv_set(&self, key: &str, value: &str) -> Result<()> {
        self.c().execute(
            "INSERT INTO kv(key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn settings(&self) -> Result<Settings> {
        Ok(match self.kv_get("settings")? {
            Some(s) => serde_json::from_str(&s)?,
            None => Settings::default(),
        })
    }

    pub fn save_settings(&self, s: &Settings) -> Result<()> {
        self.kv_set("settings", &serde_json::to_string(s)?)
    }

    pub fn load_state(&self) -> Result<State> {
        Ok(match self.kv_get("state")? {
            Some(s) => serde_json::from_str(&s).unwrap_or_else(|e| {
                tracing::warn!("stored state unreadable ({e}), starting fresh");
                State::default()
            }),
            None => State::default(),
        })
    }

    pub fn save_state(&self, s: &State) -> Result<()> {
        self.kv_set("state", &serde_json::to_string(s)?)
    }

    // ---- users ----

    pub fn user_count(&self) -> Result<i64> {
        Ok(self
            .c()
            .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?)
    }

    /// Create a user. With `only_if_first`, fails unless there are no users
    /// yet, checked in the same statement so two setup requests can't both win.
    pub fn create_user(
        &self,
        username: &str,
        password_hash: &str,
        is_admin: bool,
        must_change: bool,
        only_if_first: bool,
    ) -> Result<Option<i64>> {
        let c = self.c();
        let sql = if only_if_first {
            "INSERT INTO users(id,username, password_hash, is_admin, must_change_password, created_at)
             SELECT (SELECT last+1 FROM identities WHERE name='users'),?1, ?2, ?3, ?4, ?5 WHERE NOT EXISTS (SELECT 1 FROM users)"
        } else {
            "INSERT INTO users(id,username, password_hash, is_admin, must_change_password, created_at)
             VALUES ((SELECT last+1 FROM identities WHERE name='users'),?1, ?2, ?3, ?4, ?5)"
        };
        let n = c.execute(
            sql,
            params![username, password_hash, is_admin, must_change, now() as i64],
        )?;
        Ok((n == 1).then(|| c.last_insert_rowid()))
    }

    pub fn user_by_name(&self, username: &str) -> Result<Option<User>> {
        Ok(self
            .c()
            .query_row(
                &format!("SELECT {USER_COLS} FROM users WHERE username = ?1"),
                [username],
                user_row,
            )
            .optional()?)
    }

    pub fn user(&self, id: i64) -> Result<Option<User>> {
        Ok(self
            .c()
            .query_row(
                &format!("SELECT {USER_COLS} FROM users WHERE id = ?1"),
                [id],
                user_row,
            )
            .optional()?)
    }

    pub fn users(&self) -> Result<Vec<User>> {
        let c = self.c();
        let mut st = c.prepare(&format!("SELECT {USER_COLS} FROM users ORDER BY id"))?;
        let rows = st.query_map([], user_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn set_password(
        &self,
        user: &User,
        hash: &str,
        must_change: bool,
        keep: Option<&str>,
    ) -> Result<()> {
        let c = self.c();
        let tx = c.unchecked_transaction()?;
        let changed = tx.execute(
            "UPDATE users SET password_hash=?2,must_change_password=?3
             WHERE id=?1 AND password_hash=?4",
            params![user.id, hash, must_change, user.password_hash],
        )?;
        anyhow::ensure!(changed == 1, "credentials changed");
        tx.execute(
            "DELETE FROM sessions WHERE user_id=?1 AND token_hash IS NOT ?2",
            params![user.id, keep],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn set_admin(&self, id: i64, is_admin: bool) -> Result<()> {
        let changed = self.c().execute(
            "UPDATE users SET is_admin=?2
             WHERE id=?1 AND (?2 OR NOT is_admin OR EXISTS(SELECT 1 FROM users
             WHERE is_admin AND id<>?1))",
            params![id, is_admin],
        )?;
        anyhow::ensure!(changed == 1, "missing user or last admin");
        Ok(())
    }

    pub fn admin_count(&self) -> Result<i64> {
        Ok(self
            .c()
            .query_row("SELECT COUNT(*) FROM users WHERE is_admin = 1", [], |r| {
                r.get(0)
            })?)
    }

    pub fn delete_user(&self, id: i64) -> Result<()> {
        let changed = self.c().execute(
            "DELETE FROM users
             WHERE id=?1 AND (NOT is_admin OR EXISTS(SELECT 1 FROM users
             WHERE is_admin AND id<>?1))",
            [id],
        )?;
        anyhow::ensure!(changed == 1, "missing user or last admin");
        Ok(())
    }

    // ---- sessions ----

    pub fn create_session(&self, token_hash: &str, user_id: i64, verified: &str) -> Result<()> {
        let t = now();
        let c = self.c();
        c.execute("DELETE FROM sessions WHERE expires_at < ?1", [t as i64])?;
        anyhow::ensure!(c.execute(
            "INSERT INTO sessions(token_hash, user_id, created_at, expires_at) SELECT ?1,?2,?3,?4 FROM users WHERE id=?2 AND password_hash=?5",
            params![token_hash, user_id, t as i64, (t + SESSION_SECS) as i64,verified],
        )?==1,"credentials changed");
        // Keep the newest few sessions per user.
        c.execute(
            "DELETE FROM sessions WHERE user_id = ?1 AND token_hash NOT IN \
             (SELECT token_hash FROM sessions WHERE user_id = ?1 ORDER BY created_at DESC LIMIT ?2)",
            params![user_id, MAX_SESSIONS as i64],
        )?;
        Ok(())
    }

    pub fn session_user(&self, token_hash: &str) -> Result<Option<User>> {
        Ok(self
            .c()
            .query_row(
                &format!(
                    "SELECT {} FROM sessions s JOIN users u ON u.id = s.user_id
                     WHERE s.token_hash = ?1 AND s.expires_at > ?2",
                    USER_COLS
                        .split(", ")
                        .map(|c| format!("u.{c}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                params![token_hash, now() as i64],
                user_row,
            )
            .optional()?)
    }

    pub fn delete_session(&self, token_hash: &str) -> Result<()> {
        self.c()
            .execute("DELETE FROM sessions WHERE token_hash = ?1", [token_hash])?;
        Ok(())
    }

    // ---- managed accounts ----
    pub fn create_account(
        &self,
        user_id: i64,
        label: &str,
        pubkey: &str,
        nsec_enc: &[u8],
        settings: &AccountSettings,
    ) -> Result<i64> {
        let c = self.c();
        c.execute(
            "INSERT INTO accounts(id,user_id, label, pubkey, nsec_enc, settings, created_at, next_run_at)
             VALUES ((SELECT last+1 FROM identities WHERE name='accounts'),?1, ?2, ?3, ?4, ?5, ?6, 0)",
            params![
                user_id,
                label,
                pubkey,
                nsec_enc,
                serde_json::to_string(settings)?,
                now() as i64
            ],
        )?;
        Ok(c.last_insert_rowid())
    }

    pub fn account(&self, id: i64) -> Result<Option<Account>> {
        Ok(self
            .c()
            .query_row(
                &format!("SELECT {ACCOUNT_COLS} FROM accounts WHERE id = ?1"),
                [id],
                account_row,
            )
            .optional()?)
    }

    pub fn account_by_pubkey(&self, pubkey: &str) -> Result<Option<Account>> {
        Ok(self
            .c()
            .query_row(
                &format!("SELECT {ACCOUNT_COLS} FROM accounts WHERE pubkey = ?1"),
                [pubkey],
                account_row,
            )
            .optional()?)
    }

    /// All accounts, or one user's.
    pub fn accounts(&self, user_id: Option<i64>) -> Result<Vec<Account>> {
        let c = self.c();
        let mut st = c.prepare(&format!(
            "SELECT {ACCOUNT_COLS} FROM accounts WHERE ?1 IS NULL OR user_id = ?1 ORDER BY id"
        ))?;
        let rows = st.query_map([user_id], account_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn due_accounts(&self, at: u64) -> Result<Vec<i64>> {
        let c = self.c();
        let mut st = c.prepare("SELECT id FROM accounts WHERE next_run_at <= ?1 ORDER BY id")?;
        let rows = st.query_map([at as i64], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn update_account_settings(
        &self,
        a: &Account,
        label: &str,
        settings: &AccountSettings,
        next: u64,
    ) -> Result<()> {
        let changed = self.c().execute(
            "UPDATE accounts SET label=?4,settings=?5,next_run_at=?6,revision=revision+1
             WHERE id=?1 AND user_id=?2 AND revision=?3",
            params![
                a.id,
                a.user_id,
                a.revision,
                label,
                serde_json::to_string(settings)?,
                next as i64
            ],
        )?;
        anyhow::ensure!(changed == 1, "account changed");
        Ok(())
    }

    pub fn update_account_state(
        &self,
        a: &Account,
        state: &AccountState,
        next: Option<u64>,
    ) -> Result<()> {
        let changed = self.c().execute(
            "UPDATE accounts SET state=?4,next_run_at=coalesce(?5,next_run_at),revision=revision+1
             WHERE id=?1 AND user_id=?2 AND revision=?3",
            params![
                a.id,
                a.user_id,
                a.revision,
                serde_json::to_string(state)?,
                next.map(|v| v as i64)
            ],
        )?;
        anyhow::ensure!(changed == 1, "account changed");
        Ok(())
    }

    // Re-encryption preserves the signer identity and the policy revision.
    pub fn reseal(&self, a: &Account, blob: &[u8]) -> Result<()> {
        self.c().execute(
            "UPDATE accounts SET nsec_enc=?1 WHERE id=?2 AND revision=?3 AND nsec_enc=?4",
            params![blob, a.id, a.revision, a.nsec_enc],
        )?;
        Ok(())
    }

    pub fn replace_account_key(&self, a: &Account, blob: &[u8]) -> Result<()> {
        let changed = self.c().execute(
            "UPDATE accounts SET nsec_enc=?4,revision=revision+1
             WHERE id=?1 AND user_id=?2 AND revision=?3 AND pubkey=?5",
            params![a.id, a.user_id, a.revision, blob, a.pubkey],
        )?;
        anyhow::ensure!(changed == 1, "account changed");
        Ok(())
    }

    pub fn delete_account(&self, a: &Account) -> Result<()> {
        anyhow::ensure!(
            self.c().execute(
                "DELETE FROM accounts WHERE id=?1 AND user_id=?2 AND revision=?3",
                params![a.id, a.user_id, a.revision]
            )? == 1,
            "account changed"
        );
        Ok(())
    }

    pub fn verify_vault(&self, fp: &str, protected: bool, allow_plain: bool) -> Result<()> {
        let c = self.c();
        let tx = c.unchecked_transaction()?;
        let stored: Option<String> = tx
            .query_row(
                "SELECT value FROM kv WHERE key='vault_fingerprint'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        anyhow::ensure!(
            stored.as_deref().is_none_or(|v| v == fp),
            "master.key does not match database"
        );
        let was_protected: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM kv WHERE key='vault_protected' AND value='1')",
            [],
            |r| r.get(0),
        )?;
        anyhow::ensure!(
            protected || !was_protected || allow_plain,
            "master.key protection downgrade refused"
        );
        tx.execute(
            "INSERT OR REPLACE INTO kv(key,value) VALUES ('vault_fingerprint',?1),('vault_protected',?2)",
            params![fp,if protected{"1"}else{"0"}],
        )?;
        tx.commit()?;
        Ok(())
    }

    // ---- activity ----

    pub fn log(&self, account_id: Option<i64>, level: &str, message: &str) {
        let c = self.c();
        let res = c
            .execute(
                "INSERT INTO activity(account_id, ts, level, message) VALUES (?1, ?2, ?3, ?4)",
                params![account_id, now() as i64, level, message],
            )
            .and_then(|_| {
                c.execute(
                    "DELETE FROM activity WHERE account_id IS ?1 AND id <= (
                        SELECT id FROM activity WHERE account_id IS ?1
                        ORDER BY id DESC LIMIT 1 OFFSET ?2)",
                    params![account_id, ACTIVITY_KEEP],
                )
            });
        if let Err(e) = res {
            tracing::error!("writing activity: {e}");
        }
    }

    /// Newest first. `account_ids = None` means global entries only.
    pub fn activity(&self, account_ids: Option<&[i64]>, limit: i64) -> Result<Vec<Activity>> {
        let c = self.c();
        let map = |r: &rusqlite::Row<'_>| {
            Ok(Activity {
                id: r.get(0)?,
                account_id: r.get(1)?,
                ts: r.get::<_, i64>(2)? as u64,
                level: r.get(3)?,
                message: r.get(4)?,
            })
        };
        let out = match account_ids {
            None => {
                let mut st = c.prepare(
                    "SELECT id, account_id, ts, level, message FROM activity
                     WHERE account_id IS NULL ORDER BY id DESC LIMIT ?1",
                )?;
                st.query_map([limit], map)?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            }
            Some(ids) => {
                let ids = serde_json::to_string(ids)?;
                let mut st = c.prepare(
                    "SELECT id, account_id, ts, level, message FROM activity
                     WHERE account_id IN (SELECT value FROM json_each(?1))
                     ORDER BY id DESC LIMIT ?2",
                )?;
                st.query_map(params![ids, limit], map)?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            }
        };
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_user_only_once() {
        let db = Db::memory().unwrap();
        assert!(
            db.create_user("a", "h", true, false, true)
                .unwrap()
                .is_some()
        );
        assert!(
            db.create_user("b", "h", true, false, true)
                .unwrap()
                .is_none()
        );
        assert_eq!(db.user_count().unwrap(), 1);
        assert!(db.user_by_name("A").unwrap().is_some(), "case-insensitive");
    }

    #[test]
    fn sessions_and_accounts() {
        let db = Db::memory().unwrap();
        let uid = db
            .create_user("a", "h", true, false, true)
            .unwrap()
            .unwrap();
        db.create_session("tok", uid, "h").unwrap();
        assert_eq!(db.session_user("tok").unwrap().unwrap().id, uid);
        let id = db
            .create_account(uid, "me", "ab", b"x", &AccountSettings::default())
            .unwrap();
        assert_eq!(db.due_accounts(now()).unwrap(), vec![id]);
        db.log(Some(id), "info", "hello");
        assert_eq!(db.activity(Some(&[id]), 10).unwrap().len(), 1);
        assert!(db.delete_user(uid).is_err());
        db.create_user("b", "h", true, false, false).unwrap();
        db.delete_user(uid).unwrap();
        assert!(db.session_user("tok").unwrap().is_none());
        assert!(db.account(id).unwrap().is_none(), "cascade");
    }

    #[test]
    fn activity_is_trimmed() {
        let db = Db::memory().unwrap();
        for i in 0..(ACTIVITY_KEEP + 20) {
            db.log(None, "info", &format!("{i}"));
        }
        assert_eq!(
            db.activity(None, 10_000).unwrap().len() as i64,
            ACTIVITY_KEEP
        );
    }

    #[test]
    fn migrate_existing_ids_and_reject_stale_writes() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(SCHEMA).unwrap();
        c.execute_batch("INSERT INTO users VALUES(7,'alice','h',1,0,0);INSERT INTO accounts VALUES(42,7,'a','pk',X'01','{}','{}',0,0);").unwrap();
        let db = Db::init(c).unwrap();
        let a = db.account(42).unwrap().unwrap();
        assert_eq!(a.revision, 0);
        db.update_account_settings(&a, "edited", &a.settings, 1)
            .unwrap();
        assert!(db.update_account_state(&a, &a.state, None).is_err());
        assert!(db.delete_account(&a).is_err());
        let a = db.account(42).unwrap().unwrap();
        db.delete_account(&a).unwrap();
        let id = db
            .create_account(7, "new", "pk2", b"key", &a.settings)
            .unwrap();
        assert!(id > 42);
        assert!(db.replace_account_key(&a, b"bad").is_err());
        assert!(db.set_admin(7, false).is_err());
        let user = db
            .create_user("bob", "h", false, false, false)
            .unwrap()
            .unwrap();
        db.delete_user(user).unwrap();
        assert!(
            db.create_user("charlie", "h", false, false, false)
                .unwrap()
                .unwrap()
                > user
        );
    }

    #[test]
    fn stale_credentials_cannot_create_sessions_or_reset_passwords() {
        let db = Db::memory().unwrap();
        let id = db
            .create_user("alice", "old", true, false, true)
            .unwrap()
            .unwrap();
        let old = db.user(id).unwrap().unwrap();
        db.create_session("session", id, "old").unwrap();
        db.set_password(&old, "new", true, None).unwrap();
        assert!(db.session_user("session").unwrap().is_none());
        assert!(db.create_session("stale", id, "old").is_err());
        assert!(db.set_password(&old, "stale", false, None).is_err());
    }

    #[test]
    fn mismatched_key_cannot_change_protection() {
        let db = Db::memory().unwrap();
        db.verify_vault("a", false, false).unwrap();
        assert!(db.verify_vault("b", true, false).is_err());
        assert_eq!(db.kv_get("vault_protected").unwrap().as_deref(), Some("0"));
        db.verify_vault("a", true, false).unwrap();
        assert!(db.verify_vault("a", false, false).is_err());
    }
}
