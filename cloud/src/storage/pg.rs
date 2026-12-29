//! One native PostgreSQL connection per logical store. All calls are serialized
//! on its owning thread; the single-instance lock lasts for the connection.
use anyhow::{Context, Result, ensure};
use bytes::BytesMut;
use postgres::{
    Client, Config, NoTls,
    config::SslMode,
    types::{IsNull, ToSql, Type, to_sql_checked},
};
use rusqlite::types::Value;
use std::{
    sync::{Arc, mpsc},
    thread,
    time::Duration,
};

#[derive(Clone, Copy)]
pub(crate) enum Schema {
    Relay,
    Auth,
}
impl Schema {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Relay => "aic_relay",
            Self::Auth => "aic_auth",
        }
    }
    pub(super) fn lock(self) -> i64 {
        match self {
            Self::Relay => 0x4149435f52454c41,
            Self::Auth => 0x4149435f41555448,
        }
    }
}
#[derive(Clone)]
pub(crate) struct PostgresConfig {
    // Never derive Debug or include the connection string in diagnostics.
    dsn: String,
    plain: bool,
    ca_file: Option<std::path::PathBuf>,
}
impl PostgresConfig {
    pub(crate) fn from_env() -> Result<Self> {
        let dsn = std::env::var("AIC_POSTGRES_URL").context("missing AIC_POSTGRES_URL")?;
        ensure!(
            !dsn.is_empty() && dsn.len() <= 8192,
            "invalid AIC_POSTGRES_URL"
        );
        let plain = match std::env::var("AIC_POSTGRES_TLS").as_deref() {
            Ok("disable") => true,
            Ok("require") | Err(std::env::VarError::NotPresent) => false,
            _ => anyhow::bail!("AIC_POSTGRES_TLS must be require or disable"),
        };
        let ca_file = std::env::var_os("AIC_POSTGRES_CA_FILE").map(Into::into);
        ensure!(!plain || ca_file.is_none(), "CA file requires TLS");
        Ok(Self {
            dsn,
            plain,
            ca_file,
        })
    }
    pub(super) fn connect(&self) -> Result<Client> {
        let mut cfg: Config = self
            .dsn
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid PostgreSQL connection configuration"))?;
        cfg.connect_timeout(Duration::from_secs(10));
        // Explicit operator selection controls TLS, not a URL's permissive
        // sslmode. The safe default verifies the certificate and hostname.
        if self.plain {
            cfg.ssl_mode(SslMode::Disable);
            return cfg
                .connect(NoTls)
                .map_err(|_| anyhow::anyhow!("PostgreSQL connection failed"));
        }
        cfg.ssl_mode(SslMode::Require);
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(path) = &self.ca_file {
            let file = std::fs::File::open(path).context("unable to open PostgreSQL CA file")?;
            let certs = rustls_pemfile::certs(&mut std::io::BufReader::new(file))
                .collect::<std::io::Result<Vec<_>>>()?;
            ensure!(
                !certs.is_empty(),
                "PostgreSQL CA file contains no certificates"
            );
            for cert in certs {
                roots.add(cert)?;
            }
        }
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        cfg.connect(tokio_postgres_rustls::MakeRustlsConnect::new(tls))
            .map_err(|_| anyhow::anyhow!("PostgreSQL TLS connection failed"))
    }
}
pub(super) fn redact_error(e: anyhow::Error) -> anyhow::Error {
    if let Some(pg) = e.downcast_ref::<postgres::Error>() {
        let state = pg.code().map(|v| v.code()).unwrap_or("connection");
        anyhow::anyhow!("PostgreSQL operation failed ({state})")
    } else {
        e
    }
}
type Job = Box<dyn FnOnce(&mut Client) + Send>;
pub(crate) struct Connection {
    tasks: Option<mpsc::Sender<Job>>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Connection {
    pub(super) fn open(config: &PostgresConfig, schema: Schema) -> Result<Self> {
        let config = config.clone();
        let (tasks, rx) = mpsc::channel::<Job>();
        let (init, ready) = mpsc::sync_channel(1);
        let worker=thread::Builder::new().name(format!("postgres-{}",schema.name())).spawn(move||{
            let result=(||->Result<Client>{
                let mut c=config.connect()?;
                // Lock before inspecting or creating any schema; other
                // instances trying this same logical database fail closed.
                ensure!(c.query_one("SELECT pg_try_advisory_lock($1)", &[&schema.lock()])?.try_get::<_,bool>(0)?,"PostgreSQL store already in use");
                c.batch_execute(&format!("CREATE SCHEMA IF NOT EXISTS {0}; SET search_path TO {0}, pg_catalog; SET statement_timeout='15s'; SET lock_timeout='5s'; SET idle_in_transaction_session_timeout='60s';",schema.name()))?;
                Ok(c)
            })();
            match result{
                Ok(mut c)=>{if init.send(Ok(())).is_ok(){for job in rx {job(&mut c);}}},
                Err(e)=>{let _=init.send(Err(redact_error(e)));}
            }
        })?;
        ready
            .recv()
            .context("PostgreSQL connector stopped before readiness")??;
        Ok(Self {
            tasks: Some(tasks),
            worker: Some(worker),
        })
    }
    fn call<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Client) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.tasks
            .as_ref()
            .context("PostgreSQL connection closed")?
            .send(Box::new(move |c| {
                let _ = tx.send(job(c).map_err(redact_error));
            }))
            .map_err(|_| anyhow::anyhow!("PostgreSQL connection stopped"))?;
        rx.recv()
            .context("PostgreSQL connection stopped before reply")?
    }
    pub(super) fn batch(&self, sql: &str) -> Result<()> {
        let sql = sql.to_owned();
        self.call(move |c| Ok(c.batch_execute(&sql)?))
    }
    pub(super) fn execute(&self, sql: &str, values: Vec<Value>) -> Result<usize> {
        let sql = sql.to_owned();
        self.call(move |c| {
            let params: Vec<_> = values.into_iter().map(Param).collect();
            let params: Vec<&(dyn ToSql + Sync)> = params.iter().map(|v| v as _).collect();
            Ok(c.execute(&sql, &params)?.try_into()?)
        })
    }
    pub(super) fn query(&self, sql: &str, values: Vec<Value>) -> Result<Vec<Vec<Value>>> {
        let sql = sql.to_owned();
        self.call(move |c| {
            let params: Vec<_> = values.into_iter().map(Param).collect();
            let params: Vec<&(dyn ToSql + Sync)> = params.iter().map(|v| v as _).collect();
            c.query(&sql, &params)?.iter().map(row_values).collect()
        })
    }
}
impl Drop for Connection {
    fn drop(&mut self) {
        self.tasks.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
pub(super) struct Param(pub(super) Value);
// Do not leak credentials/token digests through parameter debug formatting.
impl std::fmt::Debug for Param {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Param(<redacted>)")
    }
}
impl ToSql for Param {
    fn to_sql(
        &self,
        t: &Type,
        b: &mut BytesMut,
    ) -> std::result::Result<IsNull, Box<dyn std::error::Error + Send + Sync>> {
        match &self.0 {
            Value::Null => Ok(IsNull::Yes),
            Value::Integer(v) => match *t {
                Type::INT8 => v.to_sql(t, b),
                Type::INT4 => i32::try_from(*v)?.to_sql(t, b),
                Type::INT2 => i16::try_from(*v)?.to_sql(t, b),
                Type::BOOL if *v == 0 || *v == 1 => (*v == 1).to_sql(t, b),
                _ => Err("unexpected integer parameter type".into()),
            },
            Value::Text(v)
                if matches!(*t, Type::TEXT | Type::VARCHAR | Type::NAME | Type::BPCHAR) =>
            {
                v.to_sql(t, b)
            }
            Value::Blob(v) if *t == Type::BYTEA => v.to_sql(t, b),
            Value::Real(v) if *t == Type::FLOAT8 => v.to_sql(t, b),
            _ => Err("unexpected SQL parameter type".into()),
        }
    }
    fn accepts(_: &Type) -> bool {
        true
    }
    to_sql_checked!();
}

pub(super) fn row_values(r: &postgres::Row) -> Result<Vec<Value>> {
    r.columns()
        .iter()
        .enumerate()
        .map(|(i, col)| {
            macro_rules! optional {
                ($t:ty,$convert:expr) => {
                    r.try_get::<_, Option<$t>>(i)?
                        .map($convert)
                        .unwrap_or(Value::Null)
                };
            }
            Ok(match *col.type_() {
                Type::BOOL => optional!(bool, |v| Value::Integer(i64::from(v))),
                Type::INT2 => optional!(i16, |v| Value::Integer(v.into())),
                Type::INT4 => optional!(i32, |v| Value::Integer(v.into())),
                Type::INT8 => optional!(i64, Value::Integer),
                Type::TEXT | Type::VARCHAR | Type::NAME | Type::BPCHAR => {
                    optional!(String, Value::Text)
                }
                Type::BYTEA => optional!(Vec<u8>, Value::Blob),
                Type::FLOAT8 => optional!(f64, Value::Real),
                _ => anyhow::bail!("unsupported PostgreSQL result type {}", col.type_()),
            })
        })
        .collect()
}
