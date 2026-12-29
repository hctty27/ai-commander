//! Typed database operations shared by Cloud's SQLite and PostgreSQL stores.
//! PostgreSQL uses an owned connection thread: the sync postgres driver must
//! never enter its private Tokio runtime on Cloud's existing runtime thread.
mod dialect;
pub mod migrate;
mod pg;
use anyhow::{Context, Result, ensure};
use rusqlite::types::{FromSql, ToSqlOutput, Value};
use std::path::Path;

pub(crate) use pg::{PostgresConfig, Schema};
pub(crate) use rusqlite::{TransactionBehavior, params};

pub(crate) trait Params {
    fn values(self) -> Result<Vec<Value>>;
}
fn value(v: &dyn rusqlite::ToSql) -> Result<Value> {
    match v.to_sql()? {
        ToSqlOutput::Borrowed(v) => Ok(v.into()),
        ToSqlOutput::Owned(v) => Ok(v),
        _ => anyhow::bail!("unsupported database parameter"),
    }
}
impl Params for &[&dyn rusqlite::ToSql] {
    fn values(self) -> Result<Vec<Value>> {
        self.iter().map(|v| value(*v)).collect()
    }
}
impl Params for [&dyn rusqlite::ToSql; 0] {
    fn values(self) -> Result<Vec<Value>> {
        Ok(Vec::new())
    }
}
macro_rules! array_params {
    ($($n:literal),+) => {$(
        impl<T: rusqlite::ToSql> Params for [T; $n] {
            fn values(self) -> Result<Vec<Value>> {
                self.iter().map(|v| value(v)).collect()
            }
        }
    )+}
}
array_params!(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12);

pub(crate) enum Connection {
    Sqlite(rusqlite::Connection),
    Postgres(pg::Connection),
}
impl Connection {
    pub fn open(path: &Path) -> Result<Self> {
        Ok(Self::Sqlite(rusqlite::Connection::open(path)?))
    }
    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self> {
        Ok(Self::Sqlite(rusqlite::Connection::open_in_memory()?))
    }
    pub(crate) fn postgres(config: &PostgresConfig, schema: Schema) -> Result<Self> {
        Ok(Self::Postgres(pg::Connection::open(config, schema)?))
    }
    pub(crate) fn is_postgres(&self) -> bool {
        matches!(self, Self::Postgres(_))
    }
    pub(crate) fn execute_batch(&self, sql: &str) -> Result<()> {
        match self {
            Self::Sqlite(c) => Ok(c.execute_batch(sql)?),
            Self::Postgres(c) => c.batch(sql),
        }
    }
    pub(crate) fn execute_schema(&self, sqlite: &str, postgres: &str) -> Result<()> {
        self.execute_batch(if self.is_postgres() { postgres } else { sqlite })
    }
    pub(crate) fn columns(&self, table: &str) -> Result<Vec<String>> {
        ensure!(
            matches!(table, "device_bindings" | "auth_tokens"),
            "unknown schema table"
        );
        if self.is_postgres() {
            self.prepare("SELECT column_name::text FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=?1 ORDER BY ordinal_position")?
                .query_map([table],|r|r.get::<_,String>(0))?.collect()
        } else {
            self.prepare(&format!("PRAGMA table_info({table})"))?
                .query_map([], |r| r.get::<_, String>(1))?
                .collect()
        }
    }
    pub(crate) fn enable_foreign_keys(&self) -> Result<()> {
        if !self.is_postgres() {
            self.execute_batch("PRAGMA foreign_keys=ON;")?;
            ensure!(
                self.query_row("PRAGMA foreign_keys", [], |r| r.get::<_, i64>(0))? == 1,
                "foreign keys required"
            );
        }
        Ok(())
    }
    pub(crate) fn execute<P: Params>(&self, sql: &str, params: P) -> Result<usize> {
        let values = params.values()?;
        match self {
            Self::Sqlite(c) => Ok(c.execute(sql, rusqlite::params_from_iter(values.iter()))?),
            Self::Postgres(c) => c.execute(&dialect::query(sql)?, values),
        }
    }
    pub(crate) fn prepare<'a>(&'a self, sql: &str) -> Result<Statement<'a>> {
        // SQLite retains statement preparation checks; PostgreSQL validates
        // the same SQL when it is prepared on the owning database thread.
        let sqlite = if let Self::Sqlite(c) = self {
            Some(c.prepare(sql)?)
        } else {
            None
        };
        Ok(Statement {
            conn: self,
            sql: sql.to_owned(),
            sqlite,
        })
    }
    pub(crate) fn query_row<P: Params, T>(
        &self,
        sql: &str,
        params: P,
        f: impl FnOnce(&Row<'_>) -> Result<T>,
    ) -> Result<T> {
        let values = params.values()?;
        match self {
            Self::Sqlite(c) => {
                let mut s = c.prepare(sql)?;
                let mut rows = s.query(rusqlite::params_from_iter(values.iter()))?;
                let r = rows.next()?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
                f(&Row::Sqlite(r))
            }
            Self::Postgres(c) => {
                let rows = c.query(&dialect::query(sql)?, values)?;
                let row = rows.first().ok_or(rusqlite::Error::QueryReturnedNoRows)?;
                f(&Row::Postgres(row))
            }
        }
    }
    pub(crate) fn transaction(&mut self) -> Result<Transaction<'_>> {
        self.unchecked_transaction()
    }
    pub(crate) fn transaction_with_behavior(
        &mut self,
        b: TransactionBehavior,
    ) -> Result<Transaction<'_>> {
        match b {
            TransactionBehavior::Deferred => self.begin(false),
            TransactionBehavior::Immediate | TransactionBehavior::Exclusive => self.begin(true),
            _ => anyhow::bail!("unsupported transaction behavior"),
        }
    }
    pub(crate) fn unchecked_transaction(&self) -> Result<Transaction<'_>> {
        self.begin(false)
    }
    pub(crate) fn unchecked_immediate_transaction(&self) -> Result<Transaction<'_>> {
        self.begin(true)
    }
    fn begin(&self, immediate: bool) -> Result<Transaction<'_>> {
        match self {
            Self::Sqlite(c) => c.execute_batch(if immediate {
                "BEGIN IMMEDIATE"
            } else {
                "BEGIN DEFERRED"
            })?,
            Self::Postgres(c) => c.batch("BEGIN ISOLATION LEVEL SERIALIZABLE")?,
        }
        Ok(Transaction {
            conn: self,
            finished: false,
        })
    }
}
pub(crate) struct Transaction<'a> {
    conn: &'a Connection,
    finished: bool,
}
impl std::ops::Deref for Transaction<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        self.conn
    }
}
impl Transaction<'_> {
    pub(crate) fn commit(mut self) -> Result<()> {
        self.conn.execute_batch("COMMIT")?;
        self.finished = true;
        Ok(())
    }
}
impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.conn.execute_batch("ROLLBACK");
        }
    }
}

pub(crate) enum Row<'a> {
    Sqlite(&'a rusqlite::Row<'a>),
    Postgres(&'a Vec<Value>),
}
impl Row<'_> {
    pub(crate) fn get<I: RowIndex, T: FromSql>(&self, index: I) -> Result<T> {
        let index = index.index();
        match self {
            Self::Sqlite(r) => Ok(r.get(index)?),
            Self::Postgres(r) => {
                let v = r
                    .get(index)
                    .context("database column index out of bounds")?;
                T::column_result(v.into())
                    .map_err(|e| anyhow::anyhow!("database result conversion: {e}"))
            }
        }
    }
}
pub(crate) struct Statement<'a> {
    conn: &'a Connection,
    sql: String,
    sqlite: Option<rusqlite::Statement<'a>>,
}
impl Statement<'_> {
    pub(crate) fn execute<P: Params>(&mut self, params: P) -> Result<usize> {
        match &mut self.sqlite {
            Some(stmt) => Ok(stmt.execute(rusqlite::params_from_iter(params.values()?.iter()))?),
            None => self.conn.execute(&self.sql, params),
        }
    }
    pub(crate) fn query_map<P: Params, T>(
        &mut self,
        params: P,
        mut f: impl FnMut(&Row<'_>) -> Result<T>,
    ) -> Result<std::vec::IntoIter<Result<T>>> {
        let values = params.values()?;
        let mut output = Vec::new();
        match self.conn {
            Connection::Sqlite(_) => {
                let stmt = self.sqlite.as_mut().context("SQLite statement missing")?;
                let mut rows = stmt.query(rusqlite::params_from_iter(values.iter()))?;
                while let Some(row) = rows.next()? {
                    output.push(f(&Row::Sqlite(row)));
                }
            }
            Connection::Postgres(c) => {
                let rows = c.query(&dialect::query(&self.sql)?, values)?;
                for row in &rows {
                    output.push(f(&Row::Postgres(row)));
                }
            }
        }
        Ok(output.into_iter())
    }
}
pub(crate) trait OptionalExtension<T> {
    fn optional(self) -> Result<Option<T>>;
}
impl<T> OptionalExtension<T> for Result<T> {
    fn optional(self) -> Result<Option<T>> {
        match self {
            Ok(v) => Ok(Some(v)),
            Err(e)
                if matches!(
                    e.downcast_ref::<rusqlite::Error>(),
                    Some(rusqlite::Error::QueryReturnedNoRows)
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }
}
pub(crate) trait RowIndex {
    fn index(self) -> usize;
}
impl RowIndex for usize {
    fn index(self) -> usize {
        self
    }
}

#[cfg(test)]
mod postgres_tests {
    use super::*;
    use crate::{
        account_auth::AccountId, db::Db, oauth_db::AuthDb, tenant_migration::LegacyConfig,
    };
    use uuid::Uuid;

    #[test]
    #[ignore = "requires a fresh, disposable PostgreSQL database"]
    fn fresh_postgres_tenant_device_persistence_and_scope() -> Result<()> {
        let cfg = PostgresConfig::from_env()?;
        let legacy = LegacyConfig {
            auth_identity: &[1; 32],
            relay_identity: &[2; 32],
            session_binding: &[3; 32],
            oidc_issuer: "https://oidc.example.invalid",
            oidc_subject: "owner",
            oauth_subject: "owner",
            static_client: "fixture-client",
            static_redirect: "http://127.0.0.1:7777/callback",
        };
        let no_sqlite = Path::new("");
        let (mut auth, prepared) =
            AuthDb::open_tenant_prepare_backend(no_sqlite, &legacy, 1000, Some(&cfg))?;
        let (mut relay, marker) =
            Db::open_tenant_prepare_backend(no_sqlite, &prepared, &legacy, Some(&cfg))?;
        let ready = auth.finish_tenant(&relay, &prepared, &marker, &legacy)?;
        relay.set_tenant_ready(&ready)?;
        let owner = ready.legacy_account();
        let other = AccountId::new();
        let device = Uuid::new_v4();
        let token = [9; 32];
        relay.ensure_tenant_account(other)?;
        relay.tenant_insert_device(owner, device, "original-name", &token, "{}")?;
        assert!(relay.save_device_alias(Some(owner), device, Some("研发中台_测试"))?);
        assert!(!relay.save_device_alias(Some(other), device, Some("foreign"))?);
        assert_eq!(
            relay.tenant_device_revoked(owner, device, &token)?,
            Some(false)
        );
        assert_eq!(relay.tenant_device_revoked(other, device, &token)?, None);
        assert!(!relay.tenant_revoke_owner(other, device, "{}")?);
        // A second runtime cannot claim the same persistent store.
        assert!(Connection::postgres(&cfg, Schema::Relay).is_err());
        let saved = relay.tenant_devices()?;
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].1.alias.as_deref(), Some("研发中台_测试"));
        assert_eq!(saved[0].0, owner);
        drop(relay);
        drop(auth);
        let (mut auth, prepared) =
            AuthDb::open_tenant_prepare_backend(no_sqlite, &legacy, 1010, Some(&cfg))?;
        let (mut relay, marker) =
            Db::open_tenant_prepare_backend(no_sqlite, &prepared, &legacy, Some(&cfg))?;
        let ready = auth.finish_tenant(&relay, &prepared, &marker, &legacy)?;
        relay.set_tenant_ready(&ready)?;
        assert_eq!(ready.legacy_account(), owner);
        assert_eq!(
            relay.tenant_devices()?[0].1.alias.as_deref(),
            Some("研发中台_测试")
        );
        assert!(relay.tenant_revoke_owner(owner, device, "{}")?);
        assert_eq!(
            relay.tenant_device_revoked(owner, device, &token)?,
            Some(true)
        );
        assert_eq!(relay.tenant_device_revoked(other, device, &token)?, None);
        drop(relay);
        drop(auth);
        // Direct database constraints must also reject reparenting and
        // unowned rows; an application-level check alone is not sufficient.
        let c = Connection::postgres(&cfg, Schema::Relay)?;
        assert!(
            c.execute(
                "UPDATE devices SET account_id=?1 WHERE id=?2",
                params![other.db(), device.to_string()]
            )
            .is_err()
        );
        assert!(
            c.execute(
                "INSERT INTO audit(event_json,account_id) VALUES(?1,?2)",
                params!["{}", AccountId::new().db()]
            )
            .is_err()
        );
        assert!(c.execute("INSERT INTO remote_calls(id,created,status,record_json,account_id,device_id) VALUES(?1,?2,?3,?4,?5,?6)",params![Uuid::new_v4().to_string(),1000,"fixture","{}",owner.db(),device.to_string()]).is_err());
        Ok(())
    }
    #[test]
    #[ignore = "requires a fresh, disposable PostgreSQL database"]
    fn populated_sqlite_device_migration() -> Result<()> {
        use crate::{db::DevicePlatform, device_binding::DeviceBinding};
        use std::os::unix::fs::DirBuilderExt;
        let cfg = PostgresConfig::from_env()?;
        let dir = std::env::temp_dir().join(format!("aic-db-migrate-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir.clone());
        let rp = dir.join("relay.sqlite");
        let ap = dir.join("oauth.sqlite");
        let legacy = LegacyConfig {
            auth_identity: &[11; 32],
            relay_identity: &[12; 32],
            session_binding: &[13; 32],
            oidc_issuer: "https://oidc.example.invalid",
            oidc_subject: "owner",
            oauth_subject: "owner",
            static_client: "fixture-client",
            static_redirect: "http://127.0.0.1:7777/callback",
        };
        let (mut auth, prep) = AuthDb::open_tenant_prepare(&ap, &legacy, 1000)?;
        let (mut relay, marker) = Db::open_tenant_prepare(&rp, &prep, &legacy)?;
        let ready = auth.finish_tenant(&relay, &prep, &marker, &legacy)?;
        relay.set_tenant_ready(&ready)?;
        let owner = ready.legacy_account();
        let id = Uuid::new_v4();
        let grant = Uuid::new_v4();
        let hash = [23; 32];
        let mut binding = DeviceBinding::new("fixture-client".into(), grant, 1)?;
        relay.tenant_insert_full_pending(owner, id, "original", &hash, &binding, "{}")?;
        binding.mark_runtime_activated();
        relay.tenant_activate_full_runtime(owner, id, &hash, &binding, "{}")?;
        relay.tenant_save_device_platform(owner, id, &hash, DevicePlatform::Windows)?;
        relay.save_device_alias(Some(owner), id, Some("工作电脑"))?;
        assert!(
            super::migrate::run(&rp, &ap).is_err(),
            "live SQLite store must not be migrated"
        );
        drop(relay);
        drop(auth);
        let source_relay = std::fs::read(&rp)?;
        let source_auth = std::fs::read(&ap)?;
        super::migrate::run(&rp, &ap)?;
        assert_eq!(source_relay, std::fs::read(&rp)?);
        assert_eq!(source_auth, std::fs::read(&ap)?);
        assert!(
            super::migrate::run(&rp, &ap).is_err(),
            "target must never be overwritten"
        );
        let (mut auth, prep) =
            AuthDb::open_tenant_prepare_backend(Path::new(""), &legacy, 1010, Some(&cfg))?;
        let (mut relay, marker) =
            Db::open_tenant_prepare_backend(Path::new(""), &prep, &legacy, Some(&cfg))?;
        let ready = auth.finish_tenant(&relay, &prep, &marker, &legacy)?;
        relay.set_tenant_ready(&ready)?;
        assert_eq!(ready.legacy_account(), owner);
        let rows = relay.tenant_devices()?;
        assert_eq!(rows.len(), 1);
        let saved = &rows[0].1;
        assert_eq!(rows[0].0, owner);
        assert_eq!(saved.id, id);
        assert_eq!(saved.hash, hash);
        assert_eq!(saved.alias.as_deref(), Some("工作电脑"));
        assert_eq!(saved.platform, Some(DevicePlatform::Windows));
        let binding = saved.binding.as_ref().context("binding lost")?;
        assert_eq!(binding.grant_id(), grant);
        assert!(binding.runtime_activated());
        assert_eq!(relay.tenant_recent_audit(owner)?.len(), 2);
        relay.tenant_append_audit(owner, r#"{"after":true}"#)?;
        assert_eq!(relay.tenant_recent_audit(owner)?.len(), 3);
        Ok(())
    }
}
