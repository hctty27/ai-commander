//! Private single-process SQLite store for issued OAuth grants. The database
//! stores only token digests, family IDs and expiration; no plaintext tokens.
use crate::storage::{Connection, OptionalExtension, params};
use crate::{
    account_auth::{AccountId, AccountStore, ChallengeProof, PasswordDigest},
    db::Db,
    tenant_migration::{
        LegacyConfig, PreparedTenant, RelayMarker, TenantReady, canonical_subject, prepare_auth,
    },
    tenant_scope::{BrowserPrincipal, McpPrincipal, google_browser, local_browser, verified_mcp},
};
use anyhow::{Context, Result, ensure};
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
pub(crate) struct TenantSavedToken {
    pub token: SavedToken,
    pub account_id: AccountId,
    pub oauth_subject: String,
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
    _lock: Option<File>,
    tenant_prepared: bool,
    tenant: Option<TenantReady>,
}
impl AuthDb {
    pub fn open(path: &Path, identity: &[u8; 32]) -> Result<Self> {
        Self::open_inner(path, identity, false, None)
    }
    fn open_inner(
        path: &Path,
        identity: &[u8; 32],
        tenant_prepared: bool,
        postgres: Option<&crate::storage::PostgresConfig>,
    ) -> Result<Self> {
        let (conn, file) = if let Some(config) = postgres {
            (
                Connection::postgres(config, crate::storage::Schema::Auth)?,
                None,
            )
        } else {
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
            (Connection::open(path)?, Some(file))
        };

        conn.execute_schema("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS auth_identity(id INTEGER PRIMARY KEY CHECK(id=1), identity BLOB NOT NULL CHECK(length(identity)=32)); CREATE TABLE IF NOT EXISTS auth_tokens(kind INTEGER NOT NULL CHECK(kind BETWEEN 0 AND 2), hash BLOB PRIMARY KEY CHECK(length(hash)=32), family TEXT NOT NULL, expires INTEGER NOT NULL);", include_str!("storage/sql/auth_base.sql"))?;
        let current = conn
            .query_row("SELECT identity FROM auth_identity WHERE id=1", [], |row| {
                row.get::<_, Vec<u8>>(0)
            })
            .optional()?;
        match current {
            Some(stored) => ensure!(
                stored.as_slice() == identity || (tenant_prepared && conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='tenant_auth_migration')",[],|r|r.get::<_,bool>(0))?),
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
        let columns = conn.columns("auth_tokens")?;
        let tx = conn.unchecked_immediate_transaction()?;
        if !columns.iter().any(|c| c == "client_id") {
            tx.execute_schema(
                "ALTER TABLE auth_tokens ADD COLUMN client_id TEXT;",
                include_str!("storage/sql/auth_client_column.sql"),
            )?;
        }
        if !columns.iter().any(|c| c == "redirect_uri") {
            tx.execute_schema(
                "ALTER TABLE auth_tokens ADD COLUMN redirect_uri TEXT;",
                include_str!("storage/sql/auth_redirect_column.sql"),
            )?;
        }
        tx.execute_schema("CREATE TABLE IF NOT EXISTS auth_clients(id TEXT PRIMARY KEY, record_json TEXT NOT NULL); CREATE TABLE IF NOT EXISTS browser_sessions(hash BLOB PRIMARY KEY CHECK(length(hash)=32), binding BLOB NOT NULL CHECK(length(binding)=32), csrf TEXT NOT NULL CHECK(length(csrf)=43), expires INTEGER NOT NULL);", include_str!("storage/sql/auth_clients_sessions.sql"))?;
        tx.commit()?;
        Ok(Self {
            conn,
            _lock: file,
            tenant_prepared,
            tenant: None,
        })
    }

    // Exact existing private file/lock remains held throughout both-marker
    // startup. A prepared handle cannot serve legacy access or tenant routes.
    pub(crate) fn open_tenant_prepare(
        path: &Path,
        cfg: &LegacyConfig<'_>,
        now: i64,
    ) -> Result<(Self, PreparedTenant)> {
        Self::open_tenant_prepare_backend(path, cfg, now, None)
    }
    pub(crate) fn open_tenant_prepare_backend(
        path: &Path,
        cfg: &LegacyConfig<'_>,
        now: i64,
        postgres: Option<&crate::storage::PostgresConfig>,
    ) -> Result<(Self, PreparedTenant)> {
        let mut db = Self::open_inner(path, cfg.auth_identity, true, postgres)?;
        let prepared = prepare_auth(&mut db.conn, cfg, now)?;
        Ok((db, prepared))
    }
    pub(crate) fn finish_tenant(
        &mut self,
        relay: &Db,
        prepared: &PreparedTenant,
        marker: &RelayMarker,
        cfg: &LegacyConfig<'_>,
    ) -> Result<TenantReady> {
        ensure!(self.tenant_prepared, "missing prepared auth authority");
        let ready = relay.finish_tenant_auth(&mut self.conn, prepared, marker, cfg)?;
        ready.verify_auth(&self.conn)?;
        // Establish full credential schema before accepting listener.
        AccountStore::open(&mut self.conn)?;
        self.tenant = Some(ready.clone());
        Ok(ready)
    }
    pub(crate) fn tenant_ready(&self) -> Option<&TenantReady> {
        self.tenant.as_ref()
    }
    fn checked_tenant(&self) -> Result<&TenantReady> {
        let ready = self
            .tenant
            .as_ref()
            .context("tenant authentication not ready")?;
        ready.verify_auth(&self.conn)?;
        Ok(ready)
    }
    fn legacy_only(&self) -> Result<()> {
        ensure!(
            !self.tenant_prepared,
            "legacy token/session API denied after tenant preparation"
        );
        Ok(())
    }
    pub(crate) fn with_accounts<R>(
        &mut self,
        f: impl FnOnce(&mut AccountStore<'_>) -> Result<R>,
    ) -> Result<R> {
        self.checked_tenant()?;
        let mut store = AccountStore::open(&mut self.conn)?;
        f(&mut store)
    }
    pub(crate) fn finish_account_reset(
        &mut self,
        proof: ChallengeProof,
        password: PasswordDigest,
        now: i64,
    ) -> Result<Option<AccountId>> {
        self.with_accounts(|store| store.finish_reset_tenant(proof, password, now))
    }
    pub(crate) fn resolve_oidc_account(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<AccountId>> {
        self.checked_tenant()?;
        self.conn.query_row("SELECT i.account_id FROM tenant_oidc_identities i JOIN local_accounts a ON a.id=i.account_id WHERE i.issuer=?1 AND i.subject=?2",params![issuer,subject],|r|r.get::<_,String>(0)).optional()?.map(|id|AccountId::from_db(&id)).transpose()
    }
    // Verified OIDC callback + fresh current local password reauth and CSRF
    // are required at the caller. Existing issuer/subject cannot be reassigned.
    pub(crate) fn link_oidc_account(
        &mut self,
        principal: &BrowserPrincipal,
        issuer: &str,
        subject: &str,
    ) -> Result<bool> {
        let legacy = self.checked_tenant()?.legacy_account();
        ensure!(
            principal.is_local(),
            "local password reauthentication required"
        );
        if issuer.is_empty()
            || subject.is_empty()
            || issuer.len() > 4096
            || subject.len() > 4096
            || issuer.chars().any(char::is_control)
            || subject.chars().any(char::is_control)
        {
            return Ok(false);
        }
        let account = principal.account_id();
        let tx = self
            .conn
            .transaction_with_behavior(crate::storage::TransactionBehavior::Immediate)?;
        let configured: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM tenant_oidc_identities WHERE account_id=?1 AND issuer=?2)",
            params![legacy.db(), issuer],
            |r| r.get(0),
        )?;
        ensure!(configured, "different configured OIDC issuer");
        let existing: Option<String> = tx
            .query_row(
                "SELECT account_id FROM tenant_oidc_identities WHERE issuer=?1 AND subject=?2",
                params![issuer, subject],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(existing) = existing {
            return Ok(AccountId::from_db(&existing)? == account);
        }
        let other: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM tenant_oidc_identities WHERE account_id=?1 AND issuer=?2)",
            params![account.db(), issuer],
            |r| r.get(0),
        )?;
        if other {
            return Ok(false);
        }
        ensure!(tx.execute("INSERT INTO tenant_oidc_identities(issuer,subject,account_id) SELECT ?1,?2,?3 WHERE EXISTS(SELECT 1 FROM local_account_mail WHERE account_id=?3)",params![issuer,subject,account.db()])?==1,"unknown local account");
        tx.commit()?;
        Ok(true)
    }
    pub(crate) fn resolve_oauth_subject(&self, subject: &str) -> Result<Option<AccountId>> {
        self.checked_tenant()?;
        self.conn.query_row("SELECT s.account_id FROM tenant_oauth_subjects s JOIN local_accounts a ON a.id=s.account_id WHERE s.subject=?1",[subject],|r|r.get::<_,String>(0)).optional()?.map(|id|AccountId::from_db(&id)).transpose()
    }
    pub(crate) fn ensure_oauth_subject(&self, account: AccountId) -> Result<String> {
        self.checked_tenant()?;
        let subject = canonical_subject(account);
        self.conn.execute("INSERT INTO tenant_oauth_subjects(subject,account_id) SELECT ?1,?2 WHERE EXISTS(SELECT 1 FROM local_accounts WHERE id=?2) ON CONFLICT(subject) DO NOTHING",params![subject,account.db()])?;
        ensure!(
            self.resolve_oauth_subject(&subject)? == Some(account),
            "unknown or mismatched OAuth subject"
        );
        Ok(subject)
    }
    pub(crate) fn browser_principal(
        &mut self,
        raw: &str,
        now: i64,
    ) -> Result<Option<BrowserPrincipal>> {
        let ready = self.checked_tenant()?.clone();
        let local = local_browser(&mut self.conn, &ready, raw, now)?;
        let google = google_browser(&self.conn, &ready, raw, now)?;
        ensure!(
            local.is_none() || google.is_none(),
            "ambiguous browser credential"
        );
        Ok(local.or(google))
    }
    pub(crate) fn account_browser_principal(
        &mut self,
        raw: &str,
        now: i64,
    ) -> Result<Option<BrowserPrincipal>> {
        Ok(self
            .browser_principal(raw, now)?
            .filter(BrowserPrincipal::is_local))
    }
    pub(crate) fn verified_mcp_principal(
        &self,
        subject: &str,
        client: &str,
    ) -> Result<Option<McpPrincipal>> {
        verified_mcp(&self.conn, self.checked_tenant()?, subject, client)
    }
    pub(crate) fn load_tenant(&self, max: usize) -> Result<Vec<TenantSavedToken>> {
        self.checked_tenant()?;
        let count: usize = self
            .conn
            .query_row("SELECT count(*) FROM auth_tokens", [], |r| r.get(0))?;
        ensure!(count <= max, "OAuth database exceeds grant capacity");
        let mut stmt=self.conn.prepare("SELECT t.kind,t.hash,t.family,t.expires,CASE WHEN t.client_id IS NULL AND t.redirect_uri IS NULL AND t.account_id=m.legacy_account AND t.oauth_subject=m.legacy_oauth_subject THEN m.static_client ELSE t.client_id END,CASE WHEN t.client_id IS NULL AND t.redirect_uri IS NULL AND t.account_id=m.legacy_account AND t.oauth_subject=m.legacy_oauth_subject THEN m.static_redirect ELSE t.redirect_uri END,t.account_id,t.oauth_subject FROM auth_tokens t JOIN tenant_oauth_subjects s ON s.subject=t.oauth_subject AND s.account_id=t.account_id JOIN tenant_auth_migration m ON m.id=1")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, u8>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
            ))
        })?;
        let mut out = Vec::with_capacity(count);
        for row in rows {
            let (kind, hash, family, expires, client_id, redirect, account, subject) = row?;
            ensure!(
                client_id
                    .as_deref()
                    .is_some_and(crate::device_binding::valid_client_id)
                    && redirect.is_some(),
                "missing token client/redirect"
            );
            out.push(TenantSavedToken {
                token: SavedToken {
                    kind,
                    hash: hash
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("invalid OAuth digest"))?,
                    family: family.parse().context("invalid OAuth family ID")?,
                    expires,
                    client_id,
                    redirect,
                },
                account_id: AccountId::from_db(&account)?,
                oauth_subject: subject,
            });
        }
        ensure!(out.len() == count, "unmapped persisted OAuth grant");
        validate_families(&out)?;
        Ok(out)
    }
    pub(crate) fn save_tenant(&mut self, rows: &[TenantSavedToken]) -> Result<()> {
        self.checked_tenant()?;
        validate_families(rows)?;
        let tx = self
            .conn
            .transaction_with_behavior(crate::storage::TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM auth_tokens", [])?;
        {
            let mut stmt=tx.prepare("INSERT INTO auth_tokens(kind,hash,family,expires,client_id,redirect_uri,account_id,oauth_subject) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)")?;
            for row in rows {
                let token = &row.token;
                stmt.execute(params![
                    token.kind,
                    token.hash.as_slice(),
                    token.family.to_string(),
                    token.expires,
                    token.client_id,
                    token.redirect,
                    row.account_id.db(),
                    row.oauth_subject
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }
    pub(crate) fn prune_tenant_browser_sessions(
        &mut self,
        binding: &[u8; 32],
        now: i64,
        max: usize,
    ) -> Result<()> {
        self.checked_tenant()?;
        let tx = self.conn.transaction()?;
        let matches:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM tenant_auth_migration WHERE id=1 AND legacy_session_binding=?1)",[binding.as_slice()],|r|r.get(0))?;
        ensure!(matches, "different provider session binding");
        tx.execute("DELETE FROM browser_sessions WHERE expires<=?1", [now])?;
        let count: usize =
            tx.query_row("SELECT count(*) FROM browser_sessions", [], |r| r.get(0))?;
        ensure!(count <= max, "browser session capacity exceeded");
        tx.commit()?;
        Ok(())
    }
    pub(crate) fn tenant_has_browser_session(&self, hash: &[u8; 32]) -> Result<bool> {
        self.checked_tenant()?;
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM browser_sessions WHERE hash=?1)",
            [hash.as_slice()],
            |r| r.get(0),
        )?)
    }
    pub(crate) fn tenant_browser_session(
        &self,
        hash: &[u8; 32],
        binding: &[u8; 32],
        now: i64,
    ) -> Result<Option<(AccountId, String)>> {
        self.checked_tenant()?;
        let row:Option<(String,String)>=self.conn.query_row("SELECT s.account_id,s.csrf FROM browser_sessions s JOIN tenant_auth_migration m ON m.id=1 JOIN local_accounts a ON a.id=s.account_id WHERE s.hash=?1 AND s.binding=?2 AND s.binding=m.legacy_session_binding AND s.expires>?3",params![hash.as_slice(),binding.as_slice(),now],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        row.map(|(id, csrf)| -> Result<_> { Ok((AccountId::from_db(&id)?, csrf)) })
            .transpose()
    }
    pub(crate) fn insert_tenant_browser_session(
        &mut self,
        account: AccountId,
        hash: &[u8; 32],
        binding: &[u8; 32],
        csrf: &str,
        old: Option<[u8; 32]>,
        now: i64,
        expires: i64,
        max: usize,
    ) -> Result<bool> {
        self.checked_tenant()?;
        let tx = self.conn.transaction()?;
        let allowed:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM tenant_auth_migration m JOIN local_accounts a ON a.id=?1 JOIN tenant_oidc_identities i ON i.account_id=a.id WHERE m.id=1 AND m.legacy_session_binding=?2)",params![account.db(),binding.as_slice()],|r|r.get(0))?;
        ensure!(allowed, "invalid configured Google session account/binding");
        tx.execute("DELETE FROM browser_sessions WHERE expires<=?1", [now])?;
        if let Some(old) = old {
            tx.execute(
                "DELETE FROM browser_sessions WHERE hash=?1 AND binding=?2 AND account_id=?3",
                params![old.as_slice(), binding.as_slice(), account.db()],
            )?;
        }
        let total: usize =
            tx.query_row("SELECT count(*) FROM browser_sessions", [], |r| r.get(0))?;
        let own: usize = tx.query_row(
            "SELECT count(*) FROM browser_sessions WHERE account_id=?1",
            [account.db()],
            |r| r.get(0),
        )?;
        if total >= max || own >= 16 {
            return Ok(false);
        }
        ensure!(
            crate::wire::canonical_device_secret(csrf) && expires > now && expires - now <= 604800,
            "invalid session bounds"
        );
        tx.execute("INSERT INTO browser_sessions(hash,binding,csrf,expires,account_id) VALUES(?1,?2,?3,?4,?5)",params![hash.as_slice(),binding.as_slice(),csrf,expires,account.db()])?;
        tx.commit()?;
        Ok(true)
    }
    pub(crate) fn revoke_tenant_browser_session(
        &mut self,
        account: AccountId,
        hash: &[u8; 32],
        binding: &[u8; 32],
        csrf: &str,
        now: i64,
    ) -> Result<bool> {
        use subtle::ConstantTimeEq;
        self.checked_tenant()?;
        let tx = self.conn.transaction()?;
        let stored:Option<String>=tx.query_row("SELECT s.csrf FROM browser_sessions s JOIN tenant_auth_migration m ON m.id=1 WHERE s.hash=?1 AND s.binding=?2 AND s.binding=m.legacy_session_binding AND s.account_id=?3 AND s.expires>?4",params![hash.as_slice(),binding.as_slice(),account.db(),now],|r|r.get(0)).optional()?;
        if !stored
            .is_some_and(|v| bool::from(crate::wire::digest(&v).ct_eq(&crate::wire::digest(csrf))))
        {
            return Ok(false);
        }
        ensure!(
            tx.execute(
                "DELETE FROM browser_sessions WHERE hash=?1 AND binding=?2 AND account_id=?3",
                params![hash.as_slice(), binding.as_slice(), account.db()]
            )? == 1,
            "browser session delete mismatch"
        );
        tx.commit()?;
        Ok(true)
    }
    pub fn load(&self, max: usize) -> Result<Vec<SavedToken>> {
        self.legacy_only()?;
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
        self.legacy_only()?;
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
        if self.tenant_prepared {
            self.checked_tenant()?;
        }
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
        if self.tenant_prepared {
            self.checked_tenant()?;
        }
        let json = serde_json::to_string(client)?;
        ensure!(json.len() <= 16384, "OAuth client metadata too large");
        self.conn.execute(
            "INSERT INTO auth_clients(id,record_json) VALUES(?1,?2)",
            params![client.id, json],
        )?;
        Ok(())
    }
    // Browser sessions are deliberately separate from OAuth grants and codes.
    // Only the bearer digest, identity binding, CSRF and fixed expiry persist.
    pub(crate) fn prune_browser_sessions(
        &mut self,
        binding: &[u8; 32],
        now: i64,
        max: usize,
    ) -> Result<()> {
        self.legacy_only()?;
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM browser_sessions WHERE expires<=?1 OR binding!=?2",
            params![now, binding.as_slice()],
        )?;
        let count: usize =
            tx.query_row("SELECT count(*) FROM browser_sessions", [], |r| r.get(0))?;
        ensure!(count <= max, "browser session capacity exceeded");
        tx.commit()?;
        Ok(())
    }
    pub(crate) fn insert_browser_session(
        &mut self,
        hash: &[u8; 32],
        binding: &[u8; 32],
        csrf: &str,
        old: Option<[u8; 32]>,
        now: i64,
        expires: i64,
        max: usize,
    ) -> Result<bool> {
        self.legacy_only()?;
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM browser_sessions WHERE expires<=?1 OR binding!=?2",
            params![now, binding.as_slice()],
        )?;
        if let Some(old) = old {
            tx.execute(
                "DELETE FROM browser_sessions WHERE hash=?1 AND binding=?2",
                params![old.as_slice(), binding.as_slice()],
            )?;
        }
        let count: usize =
            tx.query_row("SELECT count(*) FROM browser_sessions", [], |r| r.get(0))?;
        if count >= max {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO browser_sessions(hash,binding,csrf,expires) VALUES(?1,?2,?3,?4)",
            params![hash.as_slice(), binding.as_slice(), csrf, expires],
        )?;
        tx.commit()?;
        Ok(true)
    }
    pub(crate) fn browser_session_csrf(
        &self,
        hash: &[u8; 32],
        binding: &[u8; 32],
        now: i64,
    ) -> Result<Option<String>> {
        self.legacy_only()?;
        Ok(self
            .conn
            .query_row(
                "SELECT csrf FROM browser_sessions WHERE hash=?1 AND binding=?2 AND expires>?3",
                params![hash.as_slice(), binding.as_slice(), now],
                |r| r.get(0),
            )
            .optional()?)
    }
    pub(crate) fn has_browser_session(&self, hash: &[u8; 32]) -> Result<bool> {
        self.legacy_only()?;
        Ok(self
            .conn
            .query_row(
                "SELECT 1 FROM browser_sessions WHERE hash=?1",
                [hash.as_slice()],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }
    pub(crate) fn revoke_browser_session(
        &mut self,
        hash: &[u8; 32],
        binding: &[u8; 32],
        csrf: &str,
        now: i64,
    ) -> Result<bool> {
        self.legacy_only()?;
        use subtle::ConstantTimeEq;
        let tx = self.conn.transaction()?;
        let stored: Option<String> = tx
            .query_row(
                "SELECT csrf FROM browser_sessions WHERE hash=?1 AND binding=?2 AND expires>?3",
                params![hash.as_slice(), binding.as_slice(), now],
                |r| r.get(0),
            )
            .optional()?;
        if !stored.is_some_and(|stored| {
            bool::from(crate::wire::digest(&stored).ct_eq(&crate::wire::digest(csrf)))
        }) {
            return Ok(false);
        }
        ensure!(
            tx.execute(
                "DELETE FROM browser_sessions WHERE hash=?1 AND binding=?2",
                params![hash.as_slice(), binding.as_slice()]
            )? == 1,
            "browser session deletion mismatch"
        );
        tx.commit()?;
        Ok(true)
    }
}

fn validate_families(rows: &[TenantSavedToken]) -> Result<()> {
    let mut families = std::collections::HashMap::new();
    for row in rows {
        let token = &row.token;
        ensure!(
            token.kind <= 2
                && token
                    .client_id
                    .as_deref()
                    .is_some_and(crate::device_binding::valid_client_id)
                && token.redirect.is_some(),
            "invalid persisted tenant token"
        );
        let immutable = (
            row.account_id,
            row.oauth_subject.as_str(),
            token.client_id.as_deref(),
            token.redirect.as_deref(),
        );
        if let Some(previous) = families.insert(token.family, immutable) {
            ensure!(
                previous == immutable,
                "OAuth family owner/client/subject changed"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod browser_session_tests {
    use super::*;

    #[test]
    fn browser_sessions_legacy_schema_expiry_rotation_and_fail_closed() -> Result<()> {
        let directory =
            std::env::temp_dir().join(format!("aic-browser-session-{}", Uuid::new_v4()));
        fs::create_dir(&directory)?;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        let path = directory.join("legacy.db");
        let identity = [7u8; 32];
        let binding = [8u8; 32];
        let other = [9u8; 32];
        let first = [1u8; 32];
        let second = [2u8; 32];
        let third = [3u8; 32];
        let csrf = "x".repeat(43);
        let now = 1000;
        let expires = now + 604800;
        {
            let conn = Connection::open(&path)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            conn.execute_batch("CREATE TABLE auth_identity(id INTEGER PRIMARY KEY CHECK(id=1),identity BLOB NOT NULL); CREATE TABLE auth_tokens(kind INTEGER NOT NULL,hash BLOB PRIMARY KEY,family TEXT NOT NULL,expires INTEGER NOT NULL);")?;
            conn.execute(
                "INSERT INTO auth_identity VALUES(1,?1)",
                [identity.as_slice()],
            )?;
            conn.execute(
                "INSERT INTO auth_tokens VALUES(0,?1,?2,?3)",
                params![[6u8; 32].as_slice(), Uuid::new_v4().to_string(), expires],
            )?;
        }
        {
            let mut db = AuthDb::open(&path, &identity)?;
            assert_eq!(db.load(10)?.len(), 1);
            assert!(db.insert_browser_session(&first, &binding, &csrf, None, now, expires, 1)?);
            assert!(!db.insert_browser_session(&second, &binding, &csrf, None, now, expires, 1)?);
            assert_eq!(
                db.browser_session_csrf(&first, &binding, now)?,
                Some(csrf.clone())
            );
            assert!(db.browser_session_csrf(&first, &other, now)?.is_none());
            assert!(
                db.browser_session_csrf(&first, &binding, expires)?
                    .is_none()
            );
            assert!(!db.revoke_browser_session(&first, &binding, "bad", now)?);
            assert!(db.insert_browser_session(
                &second,
                &binding,
                &csrf,
                Some(first),
                now,
                expires,
                1
            )?);
            assert!(!db.has_browser_session(&first)?);
            assert!(db.has_browser_session(&second)?);
        }
        assert!(AuthDb::open(&path, &other).is_err());
        {
            let mut db = AuthDb::open(&path, &identity)?;
            assert_eq!(
                db.browser_session_csrf(&second, &binding, now)?,
                Some(csrf.clone())
            );
            assert!(db.revoke_browser_session(&second, &binding, &csrf, now)?);
        }
        {
            let mut db = AuthDb::open(&path, &identity)?;
            assert!(!db.has_browser_session(&second)?);
            assert!(db.insert_browser_session(&first, &binding, &csrf, None, now, expires, 1)?);
            assert!(db.insert_browser_session(
                &third,
                &binding,
                &csrf,
                None,
                expires,
                expires + 604800,
                1
            )?);
            assert!(!db.has_browser_session(&first)?);
            assert_eq!(db.load(10)?.len(), 1);
            db.prune_browser_sessions(&other, expires, 1)?;
            assert!(!db.has_browser_session(&third)?);
            assert!(db.insert_browser_session(
                &third,
                &binding,
                &csrf,
                None,
                expires,
                expires + 604800,
                1
            )?);
            // A real storage error (not a fabricated success) for each operation.
            db.conn.execute_batch("DROP TABLE browser_sessions;")?;
            assert!(db.browser_session_csrf(&third, &binding, now).is_err());
            assert!(db.has_browser_session(&third).is_err());
            assert!(
                db.revoke_browser_session(&third, &binding, &csrf, now)
                    .is_err()
            );
            assert!(
                db.insert_browser_session(&first, &binding, &csrf, None, now, expires, 1)
                    .is_err()
            );
        }
        fs::remove_dir_all(directory)?;
        Ok(())
    }
}
