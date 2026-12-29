//! Offline-only transport of the two existing SQLite stores into an empty,
//! dedicated PostgreSQL database. Both schemas commit together or not at all.
//! No plaintext credential/token material is printed or exported to disk.
use super::pg::{Param, PostgresConfig, Schema, row_values};
use anyhow::{Context, Result, ensure};
use postgres::{Transaction, types::ToSql};
use rusqlite::{Connection, OpenFlags, types::Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::Path,
};

const AUTH: &[(&str, &[&str])] = &[
    ("auth_identity", &["id", "identity"]),
    ("account_credential_schema", &["id", "version"]),
    ("local_accounts", &["id", "created", "auth_version"]),
    ("auth_clients", &["id", "record_json"]),
    (
        "tenant_oidc_identities",
        &["issuer", "subject", "account_id"],
    ),
    ("tenant_oauth_subjects", &["subject", "account_id"]),
    (
        "tenant_auth_migration",
        &[
            "id",
            "version",
            "phase",
            "legacy_account",
            "config_digest",
            "old_identity",
            "legacy_session_binding",
            "legacy_oauth_subject",
            "static_client",
            "static_redirect",
        ],
    ),
    (
        "auth_tokens",
        &[
            "kind",
            "hash",
            "family",
            "expires",
            "client_id",
            "redirect_uri",
            "account_id",
            "oauth_subject",
        ],
    ),
    (
        "browser_sessions",
        &["hash", "binding", "csrf", "expires", "account_id"],
    ),
    (
        "local_account_mail",
        &["email", "account_id", "verified", "password_phc"],
    ),
    (
        "local_account_challenges",
        &[
            "id",
            "token_hash",
            "purpose",
            "email",
            "account_id",
            "auth_version",
            "created",
            "expires",
        ],
    ),
    (
        "local_account_sessions",
        &[
            "token_hash",
            "account_id",
            "auth_version",
            "csrf",
            "created",
            "expires",
        ],
    ),
    (
        "local_account_limits",
        &["bucket", "subject", "window", "n", "expires"],
    ),
];
const RELAY: &[(&str, &[&str])] = &[
    ("relay_identity", &["id", "identity"]),
    ("tenant_owners", &["account_id"]),
    (
        "tenant_relay_migration",
        &[
            "id",
            "version",
            "legacy_account",
            "config_digest",
            "old_identity",
        ],
    ),
    (
        "devices",
        &["id", "name", "token_hash", "revoked", "account_id"],
    ),
    (
        "device_bindings",
        &[
            "device_id",
            "client_id",
            "grant_id",
            "epoch",
            "wire_pending",
            "runtime_contract",
            "access_mode",
        ],
    ),
    ("device_platforms", &["device_id", "platform"]),
    ("device_aliases", &["device_id", "alias"]),
    (
        "remote_calls",
        &[
            "id",
            "created",
            "status",
            "record_json",
            "account_id",
            "device_id",
        ],
    ),
    ("audit", &["id", "event_json", "account_id"]),
    ("support_cases", &["id", "record_json", "account_id"]),
    ("tenant_system_audit", &["id", "event_json"]),
];
fn locked_source(path: &Path) -> Result<(File, Connection)> {
    let parent = path.parent().context("SQLite source parent missing")?;
    let pm = std::fs::symlink_metadata(parent)?;
    ensure!(
        path.is_absolute()
            && parent.canonicalize()? == parent
            && pm.is_dir()
            && pm.uid() == unsafe { libc::geteuid() }
            && pm.permissions().mode() & 0o077 == 0,
        "SQLite source requires an exact private owner directory"
    );
    let before = std::fs::symlink_metadata(path)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.permissions().mode() & 0o077 == 0
            && meta.nlink() == 1
            && meta.dev() == before.dev()
            && meta.ino() == before.ino(),
        "SQLite source must be an exact private regular file"
    );
    ensure!(
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "SQLite store still in use; stop Cloud before migration"
    );
    let c = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    c.execute_batch("PRAGMA query_only=ON; BEGIN;")?;
    ensure!(
        c.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))? == "ok",
        "SQLite integrity check failed"
    );
    ensure!(
        !c.prepare("PRAGMA foreign_key_check")?.exists([])?,
        "SQLite foreign key check failed"
    );
    Ok((file, c))
}
fn marker(c: &Connection, auth: bool) -> Result<(String, Vec<u8>)> {
    let sql = if auth {
        "SELECT legacy_account,config_digest FROM tenant_auth_migration WHERE id=1 AND version=2 AND phase='ready'"
    } else {
        "SELECT legacy_account,config_digest FROM tenant_relay_migration WHERE id=1 AND version=2"
    };
    Ok(c.query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?)))?)
}
fn table_set(c: &Connection, tables: &[(&str, &[&str])], relay: bool) -> Result<()> {
    let mut actual=c.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")?.query_map([],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
    actual.sort();
    let mut expected: Vec<_> = tables.iter().map(|t| t.0.to_owned()).collect();
    expected.sort();
    ensure!(actual == expected, "unsupported/missing SQLite tables");
    if relay {
        let invalid:i64=c.query_row("SELECT count(*) FROM sqlite_sequence WHERE name NOT IN ('audit','tenant_system_audit')",[],|r|r.get(0))?;
        ensure!(invalid == 0, "unrecognized SQLite sequences");
    }
    Ok(())
}
fn owned_rows(c: &Connection, auth: bool) -> Result<()> {
    let checks: &[&str] = if auth {
        &[
            "SELECT count(*) FROM auth_tokens t LEFT JOIN tenant_oauth_subjects s ON t.oauth_subject=s.subject AND t.account_id=s.account_id WHERE t.account_id IS NULL OR s.subject IS NULL",
            "SELECT count(*) FROM browser_sessions b LEFT JOIN local_accounts a ON b.account_id=a.id WHERE a.id IS NULL",
        ]
    } else {
        &[
            "SELECT count(*) FROM devices d LEFT JOIN tenant_owners o ON d.account_id=o.account_id WHERE o.account_id IS NULL",
            "SELECT count(*) FROM remote_calls c LEFT JOIN devices d ON d.id=c.device_id AND d.account_id=c.account_id WHERE d.id IS NULL OR json_extract(c.record_json,'$.device') IS NOT c.device_id",
            "SELECT count(*) FROM audit a LEFT JOIN tenant_owners o ON a.account_id=o.account_id WHERE o.account_id IS NULL",
            "SELECT count(*) FROM support_cases c LEFT JOIN tenant_owners o ON c.account_id=o.account_id WHERE o.account_id IS NULL",
        ]
    };
    for q in checks {
        ensure!(
            c.query_row(q, [], |r| r.get::<_, i64>(0))? == 0,
            "unowned SQLite record"
        );
    }
    Ok(())
}
fn row_hash(values: &[Value]) -> [u8; 32] {
    let mut h = Sha256::new();
    for v in values {
        match v {
            Value::Null => h.update([0]),
            Value::Integer(x) => {
                h.update([1]);
                h.update(x.to_be_bytes());
            }
            Value::Real(x) => {
                h.update([2]);
                h.update(x.to_bits().to_be_bytes());
            }
            Value::Text(x) => {
                h.update([3]);
                h.update((x.len() as u64).to_be_bytes());
                h.update(x.as_bytes());
            }
            Value::Blob(x) => {
                h.update([4]);
                h.update((x.len() as u64).to_be_bytes());
                h.update(x);
            }
        }
    }
    h.finalize().into()
}
fn transfer(
    tx: &mut Transaction<'_>,
    source: &Connection,
    table: &str,
    cols: &[&str],
) -> Result<usize> {
    let names = source
        .prepare(&format!("PRAGMA table_info(\"{table}\")"))?
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    ensure!(
        names.len() == cols.len() && cols.iter().all(|x| names.iter().any(|n| n == x)),
        "unexpected columns in {table}"
    );
    let list = cols
        .iter()
        .map(|x| format!("\"{x}\""))
        .collect::<Vec<_>>()
        .join(",");
    let query = format!("SELECT {list} FROM \"{table}\"");
    let bind = (1..=cols.len())
        .map(|i| format!("${i}"))
        .collect::<Vec<_>>()
        .join(",");
    let insert = tx.prepare(&format!("INSERT INTO \"{table}\"({list}) VALUES({bind})"))?;
    let mut hashes = Vec::new();
    let mut st = source.prepare(&query)?;
    let mut rows = st.query([])?;
    while let Some(row) = rows.next()? {
        let values = (0..cols.len())
            .map(|i| row.get::<_, Value>(i))
            .collect::<rusqlite::Result<Vec<_>>>()?;
        hashes.push(row_hash(&values));
        let values: Vec<_> = values.into_iter().map(Param).collect();
        let args: Vec<&(dyn ToSql + Sync)> = values.iter().map(|v| v as _).collect();
        ensure!(
            tx.execute(&insert, &args)? == 1,
            "insert count mismatch in {table}"
        );
    }
    let mut actual: Vec<_> = tx
        .query(&query, &[])?
        .iter()
        .map(|r| row_values(r).map(|v| row_hash(&v)))
        .collect::<Result<_>>()?;
    hashes.sort_unstable();
    actual.sort_unstable();
    ensure!(
        actual == hashes,
        "row content verification failed in {table}"
    );
    Ok(hashes.len())
}
fn schema(tx: &mut Transaction<'_>, s: Schema, source: &Connection) -> Result<()> {
    tx.batch_execute(&format!(
        "CREATE SCHEMA {}; SET LOCAL search_path TO {}, pg_catalog;",
        s.name(),
        s.name()
    ))?;
    let (tables, ddl, triggers) = match s {
        Schema::Auth => (
            AUTH,
            vec![
                include_str!("sql/auth_base.sql"),
                include_str!("sql/auth_client_column.sql"),
                include_str!("sql/auth_redirect_column.sql"),
                include_str!("sql/auth_clients_sessions.sql"),
                include_str!("sql/tenant_account_base.sql"),
                include_str!("sql/tenant_auth_tables.sql"),
                include_str!("sql/account_schema.sql"),
                "DELETE FROM account_credential_schema;",
            ],
            include_str!("sql/tenant_auth_constraints.sql"),
        ),
        Schema::Relay => (
            RELAY,
            vec![
                include_str!("sql/relay_base.sql"),
                include_str!("sql/relay_identity.sql"),
                include_str!("sql/relay_bindings.sql"),
                include_str!("sql/device_platforms.sql"),
                include_str!("sql/device_aliases.sql"),
                include_str!("sql/tenant_relay_tables.sql"),
            ],
            include_str!("sql/tenant_relay_constraints.sql"),
        ),
    };
    for sql in ddl {
        tx.batch_execute(sql)?;
    }
    for (table, cols) in tables {
        let n = transfer(tx, source, table, cols)?;
        println!("Verified {}.{}: {} rows", s.name(), table, n);
    }
    if matches!(s, Schema::Relay) {
        for table in ["audit", "tenant_system_audit"] {
            let seq: Option<i64> = source.query_row(
                "SELECT max(seq) FROM sqlite_sequence WHERE name=?1",
                [table],
                |r| r.get(0),
            )?;
            let max: i64 = source.query_row(
                &format!("SELECT coalesce(max(id),0) FROM {table}"),
                [],
                |r| r.get(0),
            )?;
            let seq = seq.unwrap_or(0);
            ensure!(seq >= max && seq >= 0, "invalid SQLite sequence in {table}");
            tx.query_one(
                "SELECT setval(pg_get_serial_sequence($1,'id'),$2,$3)",
                &[&table, &seq.max(1), &(seq > 0)],
            )?;
        }
    }
    // Install guards only after transfer. Historical legacy client fields may
    // validly be NULL; future inserts/ownership changes are never exempt.
    tx.batch_execute(triggers)?;
    Ok(())
}
/// The command must be run on a stopped Cloud deployment, under its own
/// service account, with a fresh dedicated target database and exact paths.
pub fn run(relay_path: &Path, auth_path: &Path) -> Result<()> {
    run_inner(relay_path, auth_path).map_err(super::pg::redact_error)
}
fn run_inner(relay_path: &Path, auth_path: &Path) -> Result<()> {
    let config = PostgresConfig::from_env()?;
    let (relay_lock, relay) = locked_source(relay_path)?;
    let (auth_lock, auth) = locked_source(auth_path)?;
    ensure!(
        relay_lock.metadata()?.ino() != auth_lock.metadata()?.ino()
            || relay_lock.metadata()?.dev() != auth_lock.metadata()?.dev(),
        "source stores must be distinct"
    );
    ensure!(
        marker(&auth, true)? == marker(&relay, false)?,
        "source migration markers do not match"
    );
    owned_rows(&auth, true)?;
    owned_rows(&relay, false)?;
    table_set(&auth, AUTH, false)?;
    table_set(&relay, RELAY, true)?;
    let mut pg = config.connect()?;
    for s in [Schema::Auth, Schema::Relay] {
        ensure!(
            pg.query_one("SELECT pg_try_advisory_lock($1)", &[&s.lock()])?
                .try_get::<_, bool>(0)?,
            "target store already in use"
        );
        ensure!(
            !pg.query_one(
                "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)",
                &[&s.name()]
            )?
            .try_get::<_, bool>(0)?,
            "target schema already exists; refusing to overwrite"
        );
    }
    let mut tx = pg.transaction()?;
    schema(&mut tx, Schema::Auth, &auth)?;
    schema(&mut tx, Schema::Relay, &relay)?;
    tx.commit()?;
    println!("Both PostgreSQL schemas committed and verified; SQLite sources unchanged.");
    Ok(())
}
