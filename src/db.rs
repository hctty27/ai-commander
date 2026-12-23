use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, params};
use std::{
    fs::{self, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};
use uuid::Uuid;

pub struct SavedDevice {
    pub id: Uuid,
    pub name: String,
    pub hash: [u8; 32],
    pub revoked: bool,
}
pub struct Db {
    conn: Connection,
}
impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let pm = fs::symlink_metadata(parent)?;
        ensure!(
            pm.is_dir()
                && pm.uid() == unsafe { libc::geteuid() }
                && pm.permissions().mode() & 0o077 == 0,
            "database requires a private 0700 directory owned by server user"
        );
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
        {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        };
        let m = fs::symlink_metadata(path)?;
        ensure!(
            m.is_file()
                && m.uid() == unsafe { libc::geteuid() }
                && m.permissions().mode() & 0o077 == 0,
            "database must be a private regular file"
        );
        let conn = Connection::open(path)?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, name TEXT NOT NULL, token_hash BLOB NOT NULL CHECK(length(token_hash)=32), revoked INTEGER NOT NULL CHECK(revoked IN (0,1))); CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, event_json TEXT NOT NULL);")?;
        Ok(Self { conn })
    }
    pub fn devices(&self) -> Result<Vec<SavedDevice>> {
        let mut q = self
            .conn
            .prepare("SELECT id, name, token_hash, revoked FROM devices")?;
        let rows = q.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, bool>(3)?,
            ))
        })?;
        let mut out = vec![];
        for row in rows {
            let (id, name, h, revoked) = row?;
            out.push(SavedDevice {
                id: id.parse()?,
                name,
                hash: h
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid token hash"))?,
                revoked,
            });
        }
        Ok(out)
    }
    pub fn upsert(&self, id: Uuid, name: &str, hash: &[u8; 32], revoked: bool) -> Result<()> {
        self.conn.execute("INSERT INTO devices(id,name,token_hash,revoked) VALUES(?1,?2,?3,?4) ON CONFLICT(id) DO UPDATE SET name=excluded.name, token_hash=excluded.token_hash, revoked=excluded.revoked",params![id.to_string(),name,hash.as_slice(),revoked])?;
        Ok(())
    }
    pub fn append_audit(&self, event: &str) -> Result<()> {
        self.conn
            .execute("INSERT INTO audit(event_json) VALUES(?1)", [event])?;
        Ok(())
    }
    pub fn recent_audit(&self) -> Result<Vec<String>> {
        let mut q = self
            .conn
            .prepare("SELECT event_json FROM audit ORDER BY id DESC LIMIT 2048")?;
        let mut rows = q
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("load audit")?;
        rows.reverse();
        Ok(rows)
    }
}
