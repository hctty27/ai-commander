//! Private single-process SQLite store for issued OAuth grants. The database
//! stores only token digests, family IDs and expiration; no plaintext tokens.
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    fs::{self, File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::Path,
};
use uuid::Uuid;

pub(crate) struct SavedToken {
    pub kind: u8, // 0 access, 1 refresh, 2 spent refresh
    pub hash: [u8; 32],
    pub family: Uuid,
    pub expires: i64,
    pub client_id: Option<String>,
    pub redirect: Option<String>,
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct RegisteredClient {
    pub id: String,
    pub name: String,
    pub redirects: Vec<String>,
    pub application_type: String,
    pub issued: i64,
}
pub(crate) struct AuthDb {
    conn: Connection,
    _lock: File,
}
impl AuthDb {
    pub fn open(path: &Path, identity: &[u8; 32]) -> Result<Self> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let meta = fs::symlink_metadata(parent)?;
        ensure!(
            meta.is_dir()
                && meta.uid() == unsafe { libc::geteuid() }
                && meta.permissions().mode() & 0o077 == 0,
            "OAuth database requires private owner-controlled directory"
        );
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file()
                && meta.uid() == unsafe { libc::geteuid() }
                && meta.permissions().mode() & 0o077 == 0
                && meta.nlink() == 1,
            "OAuth database must be a private regular file"
        );
        ensure!(
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
            "OAuth database already used by another issuer"
        );
        let conn = Connection::open(path)?;
        conn.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS auth_identity(id INTEGER PRIMARY KEY CHECK(id=1), identity BLOB NOT NULL CHECK(length(identity)=32)); CREATE TABLE IF NOT EXISTS auth_tokens(kind INTEGER NOT NULL CHECK(kind BETWEEN 0 AND 2), hash BLOB PRIMARY KEY CHECK(length(hash)=32), family TEXT NOT NULL, expires INTEGER NOT NULL);")?;
        let current = conn
            .query_row("SELECT identity FROM auth_identity WHERE id=1", [], |row| {
                row.get::<_, Vec<u8>>(0)
            })
            .optional()?;
        match current {
            Some(stored) => ensure!(
                stored.as_slice() == identity,
                "OAuth database bound to a different issuer/client/resource/owner"
            ),
            None => {
                ensure!(
                    conn.query_row("SELECT count(*) FROM auth_tokens", [], |row| row
                        .get::<_, usize>(0))?
                        == 0,
                    "OAuth database identity missing"
                );
                conn.execute(
                    "INSERT INTO auth_identity(id,identity) VALUES(1,?1)",
                    [identity.as_slice()],
                )?;
            }
        }
        // Add per-client bindings to legacy single-client snapshots without
        // discarding old grants; NULL denotes the original configured client.
        let mut columns = Vec::new();
        {
            let mut q = conn.prepare("PRAGMA table_info(auth_tokens)")?;
            for row in q.query_map([], |r| r.get::<_, String>(1))? {
                columns.push(row?);
            }
        }
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        if !columns.iter().any(|c| c == "client_id") {
            conn.execute_batch("ALTER TABLE auth_tokens ADD COLUMN client_id TEXT;")?;
        }
        if !columns.iter().any(|c| c == "redirect_uri") {
            conn.execute_batch("ALTER TABLE auth_tokens ADD COLUMN redirect_uri TEXT;")?;
        }
        conn.execute_batch("CREATE TABLE IF NOT EXISTS auth_clients(id TEXT PRIMARY KEY, record_json TEXT NOT NULL); COMMIT;")?;
        Ok(Self { conn, _lock: file })
    }
    pub fn load(&self, max: usize) -> Result<Vec<SavedToken>> {
        let n = self
            .conn
            .query_row("SELECT count(*) FROM auth_tokens", [], |r| {
                r.get::<_, usize>(0)
            })?;
        ensure!(n <= max, "OAuth database exceeds grant capacity");
        let mut q = self
            .conn
            .prepare("SELECT kind,hash,family,expires,client_id,redirect_uri FROM auth_tokens")?;
        let rows = q.query_map([], |r| {
            Ok((
                r.get::<_, u8>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
            ))
        })?;
        let mut out = Vec::with_capacity(n);
        for row in rows {
            let (kind, hash, family, expires, client_id, redirect) = row?;
            out.push(SavedToken {
                kind,
                hash: hash
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid OAuth digest"))?,
                family: family.parse().context("invalid OAuth family ID")?,
                expires,
                client_id,
                redirect,
            });
        }
        Ok(out)
    }
    pub fn save(&mut self, rows: &[SavedToken]) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM auth_tokens", [])?;
        {
            let mut stmt = tx
                .prepare("INSERT INTO auth_tokens(kind,hash,family,expires,client_id,redirect_uri) VALUES(?1,?2,?3,?4,?5,?6)")?;
            for row in rows {
                stmt.execute(params![
                    row.kind,
                    row.hash.as_slice(),
                    row.family.to_string(),
                    row.expires,
                    row.client_id,
                    row.redirect
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }
    pub fn load_clients(&self, max: usize) -> Result<Vec<RegisteredClient>> {
        let count = self
            .conn
            .query_row("SELECT count(*) FROM auth_clients", [], |r| {
                r.get::<_, usize>(0)
            })?;
        ensure!(count <= max, "OAuth registered client capacity exceeded");
        let mut q = self
            .conn
            .prepare("SELECT id,record_json FROM auth_clients")?;
        let mut out = Vec::new();
        for row in q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (id, json) = row?;
            let client: RegisteredClient = serde_json::from_str(&json)?;
            ensure!(client.id == id, "OAuth registered client ID mismatch");
            out.push(client);
        }
        Ok(out)
    }
    pub fn save_client(&self, client: &RegisteredClient) -> Result<()> {
        let json = serde_json::to_string(client)?;
        ensure!(json.len() <= 16384, "OAuth client metadata too large");
        self.conn.execute(
            "INSERT INTO auth_clients(id,record_json) VALUES(?1,?2)",
            params![client.id, json],
        )?;
        Ok(())
    }
}
