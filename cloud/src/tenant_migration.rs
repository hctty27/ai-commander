//! Offline/dormant migration prototype. No listener or account route invokes
//! this code. Production integration must retain the existing private file
//! validation and process locks while passing both SQLite connections here.
use crate::storage::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use crate::{account_auth::AccountId, calls::RecordedCall, support::Case};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use uuid::Uuid;

const VERSION: i64 = 2;
#[derive(Clone, Copy)]
pub(crate) struct LegacyConfig<'a> {
    pub auth_identity: &'a [u8; 32],
    pub relay_identity: &'a [u8; 32],
    pub session_binding: &'a [u8; 32],
    pub oidc_issuer: &'a str,
    pub oidc_subject: &'a str,
    pub oauth_subject: &'a str,
    pub static_client: &'a str,
    pub static_redirect: &'a str,
}
impl LegacyConfig<'_> {
    fn fingerprint(&self) -> Result<[u8; 32]> {
        for text in [
            self.oidc_issuer,
            self.oidc_subject,
            self.oauth_subject,
            self.static_client,
            self.static_redirect,
        ] {
            ensure!(
                !text.is_empty() && text.len() <= 4096 && !text.chars().any(char::is_control),
                "invalid legacy identity"
            );
        }
        ensure!(
            self.oidc_subject == self.oauth_subject,
            "legacy subject mismatch"
        );
        let mut h = Sha256::new();
        h.update(b"AI Commander tenant migration v2\0");
        for bytes in [
            self.auth_identity.as_slice(),
            self.relay_identity.as_slice(),
            self.session_binding.as_slice(),
            self.oidc_issuer.as_bytes(),
            self.oidc_subject.as_bytes(),
            self.oauth_subject.as_bytes(),
            self.static_client.as_bytes(),
            self.static_redirect.as_bytes(),
        ] {
            h.update((bytes.len() as u64).to_be_bytes());
            h.update(bytes);
        }
        Ok(h.finalize().into())
    }
}
fn v2_identity(domain: &str, old: &[u8; 32], account: AccountId) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"AI Commander tenant DB v2\0");
    h.update(domain.as_bytes());
    h.update(b"\0");
    h.update(old);
    h.update(account.as_uuid().as_bytes());
    h.finalize().into()
}
fn tx(conn: &mut Connection) -> Result<Transaction<'_>> {
    conn.enable_foreign_keys()?;
    Ok(conn.transaction_with_behavior(TransactionBehavior::Immediate)?)
}
fn table(conn: &Connection, name: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [name],
        |r| r.get(0),
    )?)
}
fn read_identity(conn: &Connection, auth: bool) -> Result<[u8; 32]> {
    let query = if auth {
        "SELECT identity FROM auth_identity WHERE id=1"
    } else {
        "SELECT identity FROM relay_identity WHERE id=1"
    };
    let raw: Vec<u8> = conn.query_row(query, [], |r| r.get(0))?;
    raw.try_into()
        .map_err(|_| anyhow::anyhow!("invalid legacy database binding"))
}
fn canonical_uuid(raw: &str) -> Result<Uuid> {
    let id = Uuid::parse_str(raw)?;
    ensure!(
        !id.is_nil() && raw == id.to_string(),
        "invalid canonical legacy ID"
    );
    Ok(id)
}
fn count(conn: &Connection, sql: &str) -> Result<i64> {
    Ok(conn.query_row(sql, [], |r| r.get(0))?)
}
pub(crate) fn canonical_subject(account: AccountId) -> String {
    format!("aic-account:{}", account.db())
}

pub(crate) struct PreparedTenant {
    legacy: AccountId,
    fingerprint: [u8; 32],
}
pub(crate) struct RelayMarker {
    legacy: AccountId,
    fingerprint: [u8; 32],
}
#[derive(Clone)]
pub(crate) struct TenantReady {
    legacy: AccountId,
    fingerprint: [u8; 32],
}
impl TenantReady {
    pub(crate) fn legacy_account(&self) -> AccountId {
        self.legacy
    }
    pub(crate) fn verify_auth(&self, conn: &Connection) -> Result<()> {
        let (id,config,phase,version,old):(String,Vec<u8>,String,i64,Vec<u8>)=conn.query_row("SELECT legacy_account,config_digest,phase,version,old_identity FROM tenant_auth_migration WHERE id=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
        let old: [u8; 32] = old
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid auth marker"))?;
        ensure!(
            AccountId::from_db(&id)? == self.legacy
                && config.as_slice() == self.fingerprint
                && phase == "ready"
                && version == VERSION
                && read_identity(conn, true)? == v2_identity("auth", &old, self.legacy),
            "tenant auth not ready"
        );
        Ok(())
    }
    pub(crate) fn verify_relay(&self, conn: &Connection) -> Result<()> {
        let (id,config,version,old):(String,Vec<u8>,i64,Vec<u8>)=conn.query_row("SELECT legacy_account,config_digest,version,old_identity FROM tenant_relay_migration WHERE id=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
        let old: [u8; 32] = old
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid relay marker"))?;
        ensure!(
            AccountId::from_db(&id)? == self.legacy
                && config.as_slice() == self.fingerprint
                && version == VERSION
                && read_identity(conn, false)? == v2_identity("relay", &old, self.legacy),
            "tenant relay not ready"
        );
        Ok(())
    }
}
fn check_auth_marker(conn: &Connection, cfg: &LegacyConfig<'_>) -> Result<PreparedTenant> {
    let (id,fp,phase,version,old):(String,Vec<u8>,String,i64,Vec<u8>)=conn.query_row("SELECT legacy_account,config_digest,phase,version,old_identity FROM tenant_auth_migration WHERE id=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
    let legacy = AccountId::from_db(&id)?;
    let fingerprint = cfg.fingerprint()?;
    ensure!(
        fp.as_slice() == fingerprint
            && old.as_slice() == cfg.auth_identity
            && version == VERSION
            && matches!(phase.as_str(), "prepared" | "ready")
            && read_identity(conn, true)? == v2_identity("auth", cfg.auth_identity, legacy),
        "auth migration identity changed"
    );
    ensure!(conn.query_row("SELECT EXISTS(SELECT 1 FROM tenant_auth_migration WHERE legacy_session_binding=?1 AND legacy_oauth_subject=?2 AND static_client=?3 AND static_redirect=?4)",params![cfg.session_binding.as_slice(),cfg.oauth_subject,cfg.static_client,cfg.static_redirect],|r|r.get::<_,bool>(0))?,"legacy marker metadata changed");
    ensure!(
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM local_accounts WHERE id=?1)",
            [legacy.db()],
            |r| r.get::<_, bool>(0)
        )?,
        "legacy account missing"
    );
    ensure!(conn.query_row("SELECT EXISTS(SELECT 1 FROM tenant_oidc_identities WHERE issuer=?1 AND subject=?2 AND account_id=?3)",params![cfg.oidc_issuer,cfg.oidc_subject,legacy.db()],|r|r.get::<_,bool>(0))?,"legacy OIDC identity changed");
    ensure!(
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM tenant_oauth_subjects WHERE subject=?1 AND account_id=?2)",
            params![cfg.oauth_subject, legacy.db()],
            |r| r.get::<_, bool>(0)
        )?,
        "legacy OAuth identity changed"
    );
    ensure!(
        count(
            conn,
            "SELECT count(*) FROM auth_tokens t LEFT JOIN tenant_oauth_subjects s ON t.oauth_subject=s.subject AND t.account_id=s.account_id WHERE t.account_id IS NULL OR s.subject IS NULL"
        )? == 0,
        "unowned OAuth token"
    );
    ensure!(
        count(
            conn,
            "SELECT count(*) FROM browser_sessions b LEFT JOIN local_accounts a ON b.account_id=a.id WHERE a.id IS NULL"
        )? == 0,
        "unowned browser session"
    );
    Ok(PreparedTenant {
        legacy,
        fingerprint,
    })
}
pub(crate) fn prepare_auth(
    conn: &mut Connection,
    cfg: &LegacyConfig<'_>,
    now: i64,
) -> Result<PreparedTenant> {
    let fp = cfg.fingerprint()?;
    let tx = tx(conn)?;
    if table(&tx, "tenant_auth_migration")? {
        let prepared = check_auth_marker(&tx, cfg)?;
        tx.commit()?;
        return Ok(prepared);
    }
    ensure!(
        now >= 0 && read_identity(&tx, true)? == *cfg.auth_identity,
        "not the exact configured legacy auth DB"
    );
    tx.execute_schema("
      CREATE TABLE IF NOT EXISTS account_credential_schema(id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER NOT NULL);
      INSERT OR IGNORE INTO account_credential_schema(id,version) VALUES(1,1);
      CREATE TABLE IF NOT EXISTS local_accounts(id TEXT PRIMARY KEY,created INTEGER NOT NULL,auth_version INTEGER NOT NULL CHECK(auth_version>0));
    ", include_str!("storage/sql/tenant_account_base.sql"))?;
    ensure!(
        count(&tx, "SELECT count(*) FROM local_accounts")? == 0
            && count(
                &tx,
                "SELECT version FROM account_credential_schema WHERE id=1"
            )? == 1,
        "unexpected pre-migration account records"
    );
    // Every preexisting token's exact redirect/client binding must still be
    // valid. NULL/NULL is the historical configured-client representation,
    // not an invitation to assign any other user's client.
    {
        let mut known = std::collections::HashMap::<String, Vec<String>>::new();
        known.insert(
            cfg.static_client.to_owned(),
            vec![cfg.static_redirect.to_owned()],
        );
        let mut statement = tx.prepare("SELECT id,record_json FROM auth_clients")?;
        for row in
            statement.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        {
            let (id, json) = row?;
            let client: crate::oauth_db::RegisteredClient = serde_json::from_str(&json)?;
            ensure!(
                id == client.id
                    && crate::device_binding::valid_client_id(&id)
                    && !client.redirects.is_empty(),
                "invalid stored client"
            );
            ensure!(
                known.insert(id, client.redirects).is_none(),
                "duplicate registered client"
            );
        }
        let mut statement =
            tx.prepare("SELECT kind,hash,family,expires,client_id,redirect_uri FROM auth_tokens")?;
        for row in statement.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
            ))
        })? {
            let (kind, hash, family, _expires, client, redirect) = row?;
            canonical_uuid(&family)?;
            ensure!(
                (0..=2).contains(&kind) && hash.len() == 32,
                "invalid stored token"
            );
            match (client, redirect) {
                (None, None) => {}
                (Some(c), Some(r)) => ensure!(
                    known.get(&c).is_some_and(|rs| rs.contains(&r)),
                    "legacy token client mismatch"
                ),
                _ => anyhow::bail!("incomplete legacy token client"),
            }
        }
    }
    let legacy = AccountId::new();
    tx.execute(
        "INSERT INTO local_accounts(id,created,auth_version) VALUES(?1,?2,1)",
        params![legacy.db(), now],
    )?;
    tx.execute_schema("
      CREATE TABLE tenant_oidc_identities(issuer TEXT NOT NULL, subject TEXT NOT NULL, account_id TEXT NOT NULL REFERENCES local_accounts(id), PRIMARY KEY(issuer,subject));
      CREATE TABLE tenant_oauth_subjects(subject TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES local_accounts(id));
      CREATE TABLE tenant_auth_migration(id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER NOT NULL CHECK(version=2),phase TEXT NOT NULL CHECK(phase IN ('prepared','ready')),legacy_account TEXT NOT NULL REFERENCES local_accounts(id),config_digest BLOB NOT NULL CHECK(length(config_digest)=32),old_identity BLOB NOT NULL CHECK(length(old_identity)=32),legacy_session_binding BLOB NOT NULL CHECK(length(legacy_session_binding)=32),legacy_oauth_subject TEXT NOT NULL,static_client TEXT NOT NULL,static_redirect TEXT NOT NULL);
      ALTER TABLE auth_tokens ADD COLUMN account_id TEXT REFERENCES local_accounts(id);
      ALTER TABLE auth_tokens ADD COLUMN oauth_subject TEXT REFERENCES tenant_oauth_subjects(subject);
      ALTER TABLE browser_sessions ADD COLUMN account_id TEXT REFERENCES local_accounts(id);
    ", include_str!("storage/sql/tenant_auth_tables.sql"))?;
    tx.execute(
        "INSERT INTO tenant_oidc_identities(issuer,subject,account_id) VALUES(?1,?2,?3)",
        params![cfg.oidc_issuer, cfg.oidc_subject, legacy.db()],
    )?;
    tx.execute(
        "INSERT INTO tenant_oauth_subjects(subject,account_id) VALUES(?1,?2)",
        params![cfg.oauth_subject, legacy.db()],
    )?;
    let canonical = canonical_subject(legacy);
    if canonical != cfg.oauth_subject {
        tx.execute(
            "INSERT INTO tenant_oauth_subjects(subject,account_id) VALUES(?1,?2)",
            params![canonical, legacy.db()],
        )?;
    }
    tx.execute(
        "UPDATE auth_tokens SET account_id=?1,oauth_subject=?2",
        params![legacy.db(), cfg.oauth_subject],
    )?;
    // A stale session with a different original binding remains preserved
    // but will never authorize; the scoped lookup compares the exact binding.
    tx.execute("UPDATE browser_sessions SET account_id=?1", [legacy.db()])?;
    tx.execute(
        "INSERT INTO tenant_auth_migration VALUES(1,2,'prepared',?1,?2,?3,?4,?5,?6,?7)",
        params![
            legacy.db(),
            fp.as_slice(),
            cfg.auth_identity.as_slice(),
            cfg.session_binding.as_slice(),
            cfg.oauth_subject,
            cfg.static_client,
            cfg.static_redirect
        ],
    )?;
    tx.execute_schema("
      CREATE INDEX tenant_token_account_client ON auth_tokens(account_id,client_id);
      CREATE INDEX tenant_browser_account ON browser_sessions(account_id);
      CREATE TRIGGER tenant_token_insert BEFORE INSERT ON auth_tokens WHEN NEW.account_id IS NULL OR NEW.oauth_subject IS NULL OR NEW.client_id IS NULL OR NEW.redirect_uri IS NULL OR NOT EXISTS(SELECT 1 FROM tenant_oauth_subjects WHERE subject=NEW.oauth_subject AND account_id=NEW.account_id) BEGIN SELECT RAISE(ABORT,'token tenant required'); END;
      CREATE TRIGGER tenant_token_owner_update BEFORE UPDATE OF account_id,oauth_subject ON auth_tokens WHEN NEW.account_id IS NOT OLD.account_id OR NEW.oauth_subject IS NOT OLD.oauth_subject BEGIN SELECT RAISE(ABORT,'token owner immutable'); END;
      CREATE TRIGGER tenant_session_insert BEFORE INSERT ON browser_sessions WHEN NEW.account_id IS NULL OR NOT EXISTS(SELECT 1 FROM local_accounts WHERE id=NEW.account_id) BEGIN SELECT RAISE(ABORT,'session tenant required'); END;
      CREATE TRIGGER tenant_session_owner_update BEFORE UPDATE OF account_id ON browser_sessions WHEN NEW.account_id IS NOT OLD.account_id BEGIN SELECT RAISE(ABORT,'session owner immutable'); END;
    ", include_str!("storage/sql/tenant_auth_constraints.sql"))?;
    ensure!(
        tx.execute(
            "UPDATE auth_identity SET identity=?1 WHERE id=1 AND identity=?2",
            params![
                v2_identity("auth", cfg.auth_identity, legacy).as_slice(),
                cfg.auth_identity.as_slice()
            ]
        )? == 1,
        "auth identity CAS failed"
    );
    let prepared = check_auth_marker(&tx, cfg)?;
    tx.commit()?;
    Ok(prepared)
}
fn check_relay_marker(
    conn: &Connection,
    prepared: &PreparedTenant,
    cfg: &LegacyConfig<'_>,
) -> Result<RelayMarker> {
    let(id,fp,version,old):(String,Vec<u8>,i64,Vec<u8>)=conn.query_row("SELECT legacy_account,config_digest,version,old_identity FROM tenant_relay_migration WHERE id=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
    ensure!(
        AccountId::from_db(&id)? == prepared.legacy
            && fp.as_slice() == prepared.fingerprint
            && version == VERSION
            && old.as_slice() == cfg.relay_identity
            && read_identity(conn, false)?
                == v2_identity("relay", cfg.relay_identity, prepared.legacy),
        "relay migration identity changed"
    );
    ensure!(
        count(
            conn,
            "SELECT count(*) FROM devices d LEFT JOIN tenant_owners o ON d.account_id=o.account_id WHERE o.account_id IS NULL"
        )? == 0,
        "unowned device"
    );
    ensure!(
        count(
            conn,
            "SELECT count(*) FROM remote_calls c LEFT JOIN devices d ON d.id=c.device_id AND d.account_id=c.account_id WHERE d.id IS NULL"
        )? == 0,
        "unowned call"
    );
    ensure!(
        count(
            conn,
            "SELECT count(*) FROM audit a LEFT JOIN tenant_owners o ON a.account_id=o.account_id WHERE o.account_id IS NULL"
        )? == 0,
        "unowned audit"
    );
    ensure!(
        count(
            conn,
            "SELECT count(*) FROM support_cases c LEFT JOIN tenant_owners o ON c.account_id=o.account_id WHERE o.account_id IS NULL"
        )? == 0,
        "unowned support"
    );
    Ok(RelayMarker {
        legacy: prepared.legacy,
        fingerprint: prepared.fingerprint,
    })
}
pub(crate) fn migrate_relay(
    conn: &mut Connection,
    prepared: &PreparedTenant,
    cfg: &LegacyConfig<'_>,
) -> Result<RelayMarker> {
    ensure!(
        prepared.fingerprint == cfg.fingerprint()?,
        "migration configuration changed"
    );
    let tx = tx(conn)?;
    if table(&tx, "tenant_relay_migration")? {
        let marker = check_relay_marker(&tx, prepared, cfg)?;
        tx.commit()?;
        return Ok(marker);
    }
    ensure!(
        read_identity(&tx, false)? == *cfg.relay_identity,
        "not the exact configured legacy relay DB"
    );
    ensure!(
        count(
            &tx,
            "SELECT count(*) FROM (SELECT token_hash FROM devices GROUP BY token_hash HAVING count(*)>1)"
        )? == 0,
        "ambiguous device token"
    );
    ensure!(
        count(
            &tx,
            "SELECT count(*) FROM device_bindings b LEFT JOIN devices d ON d.id=b.device_id WHERE d.id IS NULL"
        )? == 0,
        "orphan device binding"
    );
    ensure!(
        count(
            &tx,
            "SELECT count(*) FROM device_platforms p LEFT JOIN devices d ON d.id=p.device_id WHERE d.id IS NULL"
        )? == 0,
        "orphan platform"
    );
    {
        let mut device_ids = HashSet::new();
        let mut statement = tx.prepare("SELECT id,token_hash FROM devices")?;
        for row in statement.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })? {
            let (id, hash) = row?;
            canonical_uuid(&id)?;
            ensure!(
                hash.len() == 32 && device_ids.insert(id),
                "invalid legacy device"
            );
        }
        let mut statement = tx.prepare("SELECT id,created,status,record_json FROM remote_calls")?;
        for row in statement.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })? {
            let (id, created, status, raw) = row?;
            let call: RecordedCall = serde_json::from_str(&raw)?;
            ensure!(
                canonical_uuid(&id)? == call.id
                    && i64::try_from(call.created)? == created
                    && call.status == status
                    && device_ids.contains(&call.device.to_string()),
                "legacy call identity mismatch"
            );
        }
        let mut statement = tx.prepare("SELECT id,record_json FROM support_cases")?;
        for row in
            statement.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        {
            let (id, raw) = row?;
            let case: Case = serde_json::from_str(&raw)?;
            ensure!(
                canonical_uuid(&id)? == case.id,
                "legacy support identity mismatch"
            );
        }
    }
    let legacy = prepared.legacy;
    tx.execute_schema("
      CREATE TABLE tenant_owners(account_id TEXT PRIMARY KEY);
      CREATE TABLE tenant_relay_migration(id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER NOT NULL CHECK(version=2),legacy_account TEXT NOT NULL REFERENCES tenant_owners(account_id),config_digest BLOB NOT NULL CHECK(length(config_digest)=32),old_identity BLOB NOT NULL CHECK(length(old_identity)=32));
      ALTER TABLE devices ADD COLUMN account_id TEXT REFERENCES tenant_owners(account_id);
      ALTER TABLE remote_calls ADD COLUMN account_id TEXT REFERENCES tenant_owners(account_id);
      ALTER TABLE remote_calls ADD COLUMN device_id TEXT REFERENCES devices(id);
      ALTER TABLE audit ADD COLUMN account_id TEXT REFERENCES tenant_owners(account_id);
      ALTER TABLE support_cases ADD COLUMN account_id TEXT REFERENCES tenant_owners(account_id);
      CREATE TABLE tenant_system_audit(id INTEGER PRIMARY KEY AUTOINCREMENT,event_json TEXT NOT NULL);
    ", include_str!("storage/sql/tenant_relay_tables.sql"))?;
    tx.execute(
        "INSERT INTO tenant_owners(account_id) VALUES(?1)",
        [legacy.db()],
    )?;
    tx.execute("UPDATE devices SET account_id=?1", [legacy.db()])?;
    tx.execute(
        "UPDATE remote_calls SET account_id=?1,device_id=json_extract(record_json,'$.device')",
        [legacy.db()],
    )?;
    tx.execute("UPDATE audit SET account_id=?1", [legacy.db()])?;
    tx.execute("UPDATE support_cases SET account_id=?1", [legacy.db()])?;
    tx.execute(
        "INSERT INTO tenant_relay_migration VALUES(1,2,?1,?2,?3)",
        params![
            legacy.db(),
            prepared.fingerprint.as_slice(),
            cfg.relay_identity.as_slice()
        ],
    )?;
    tx.execute_schema("
      CREATE INDEX tenant_devices_owner ON devices(account_id);
      CREATE INDEX tenant_calls_owner_created ON remote_calls(account_id,created);
      CREATE INDEX tenant_audit_owner ON audit(account_id,id);
      CREATE INDEX tenant_support_owner ON support_cases(account_id);
      CREATE UNIQUE INDEX tenant_device_token_unique ON devices(token_hash);
      CREATE TRIGGER tenant_device_insert BEFORE INSERT ON devices WHEN NEW.account_id IS NULL OR NOT EXISTS(SELECT 1 FROM tenant_owners WHERE account_id=NEW.account_id) BEGIN SELECT RAISE(ABORT,'device tenant required'); END;
      CREATE TRIGGER tenant_device_owner_update BEFORE UPDATE OF account_id ON devices WHEN NEW.account_id IS NOT OLD.account_id BEGIN SELECT RAISE(ABORT,'device owner immutable'); END;
      CREATE TRIGGER tenant_call_insert BEFORE INSERT ON remote_calls WHEN NEW.account_id IS NULL OR NEW.device_id IS NULL OR json_extract(NEW.record_json,'$.device') IS NOT NEW.device_id OR NOT EXISTS(SELECT 1 FROM devices WHERE id=NEW.device_id AND account_id=NEW.account_id) BEGIN SELECT RAISE(ABORT,'call tenant required'); END;
      CREATE TRIGGER tenant_call_owner_update BEFORE UPDATE OF account_id,device_id,record_json ON remote_calls WHEN NEW.account_id IS NOT OLD.account_id OR NEW.device_id IS NOT OLD.device_id OR json_extract(NEW.record_json,'$.device') IS NOT OLD.device_id BEGIN SELECT RAISE(ABORT,'call owner immutable'); END;
      CREATE TRIGGER tenant_audit_insert BEFORE INSERT ON audit WHEN NEW.account_id IS NULL OR NOT EXISTS(SELECT 1 FROM tenant_owners WHERE account_id=NEW.account_id) BEGIN SELECT RAISE(ABORT,'audit tenant required'); END;
      CREATE TRIGGER tenant_audit_owner_update BEFORE UPDATE OF account_id ON audit WHEN NEW.account_id IS NOT OLD.account_id BEGIN SELECT RAISE(ABORT,'audit owner immutable'); END;
      CREATE TRIGGER tenant_support_insert BEFORE INSERT ON support_cases WHEN NEW.account_id IS NULL OR NOT EXISTS(SELECT 1 FROM tenant_owners WHERE account_id=NEW.account_id) BEGIN SELECT RAISE(ABORT,'support tenant required'); END;
      CREATE TRIGGER tenant_support_owner_update BEFORE UPDATE OF account_id ON support_cases WHEN NEW.account_id IS NOT OLD.account_id BEGIN SELECT RAISE(ABORT,'support owner immutable'); END;
    ", include_str!("storage/sql/tenant_relay_constraints.sql"))?;
    ensure!(
        tx.execute(
            "UPDATE relay_identity SET identity=?1 WHERE id=1 AND identity=?2",
            params![
                v2_identity("relay", cfg.relay_identity, legacy).as_slice(),
                cfg.relay_identity.as_slice()
            ]
        )? == 1,
        "relay identity CAS failed"
    );
    let marker = check_relay_marker(&tx, prepared, cfg)?;
    tx.commit()?;
    Ok(marker)
}
pub(crate) fn finish_auth(
    auth: &mut Connection,
    relay: &Connection,
    prepared: &PreparedTenant,
    marker: &RelayMarker,
    cfg: &LegacyConfig<'_>,
) -> Result<TenantReady> {
    ensure!(
        marker.legacy == prepared.legacy
            && marker.fingerprint == prepared.fingerprint
            && cfg.fingerprint()? == prepared.fingerprint,
        "tenant marker mismatch"
    );
    let actual = check_relay_marker(relay, prepared, cfg)?;
    ensure!(actual.legacy == marker.legacy, "relay marker changed");
    let tx = tx(auth)?;
    let actual = check_auth_marker(&tx, cfg)?;
    ensure!(
        actual.legacy == prepared.legacy && actual.fingerprint == prepared.fingerprint,
        "auth marker changed"
    );
    ensure!(tx.execute("UPDATE tenant_auth_migration SET phase='ready' WHERE id=1 AND legacy_account=?1 AND phase IN ('prepared','ready')",[prepared.legacy.db()])?==1,"auth finalization CAS failed");
    tx.commit()?;
    let ready = TenantReady {
        legacy: prepared.legacy,
        fingerprint: prepared.fingerprint,
    };
    ready.verify_auth(auth)?;
    ready.verify_relay(relay)?;
    Ok(ready)
}
