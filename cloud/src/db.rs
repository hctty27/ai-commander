use crate::account_auth::AccountId;
use crate::calls::RecordedCall;
use crate::device_binding::DeviceBinding;
use crate::storage::{Connection, OptionalExtension, params};
use crate::support::Case;
use crate::tenant_migration::{
    LegacyConfig, PreparedTenant, RelayMarker, TenantReady, finish_auth, migrate_relay,
};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File, OpenOptions},
    os::fd::AsRawFd,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DevicePlatform {
    Linux,
    Windows,
}
impl DevicePlatform {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "linux" => Some(Self::Linux),
            "windows" => Some(Self::Windows),
            _ => None,
        }
    }
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }
}

pub struct SavedDevice {
    pub id: Uuid,
    pub name: String,
    pub alias: Option<String>,
    pub hash: [u8; 32],
    pub revoked: bool,
    pub(crate) binding: Option<DeviceBinding>,
    pub(crate) platform: Option<DevicePlatform>,
}
pub struct Db {
    conn: Connection,
    _lock: Option<File>,
    tenant_prepared: bool,
    tenant: Option<TenantReady>,
}
impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_inner(path, None, false, None)
    }
    pub(crate) fn open_bound(path: &Path, binding: &[u8; 32]) -> Result<Self> {
        Self::open_inner(path, Some(binding), false, None)
    }
    fn open_inner(
        path: &Path,
        binding: Option<&[u8; 32]>,
        tenant_prepared: bool,
        postgres: Option<&crate::storage::PostgresConfig>,
    ) -> Result<Self> {
        let (conn, file) = if let Some(config) = postgres {
            (
                Connection::postgres(config, crate::storage::Schema::Relay)?,
                None,
            )
        } else {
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
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)?;
            let m = file.metadata()?;
            ensure!(
                m.is_file()
                    && m.uid() == unsafe { libc::geteuid() }
                    && m.permissions().mode() & 0o077 == 0
                    && m.nlink() == 1,
                "database must be a private regular file"
            );
            ensure!(
                unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
                "relay database already used by another server"
            );
            (Connection::open(path)?, Some(file))
        };

        conn.execute_schema("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, name TEXT NOT NULL, token_hash BLOB NOT NULL CHECK(length(token_hash)=32), revoked INTEGER NOT NULL CHECK(revoked IN (0,1))); CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, event_json TEXT NOT NULL); CREATE TABLE IF NOT EXISTS remote_calls(id TEXT PRIMARY KEY, created INTEGER NOT NULL, status TEXT NOT NULL, record_json TEXT NOT NULL); CREATE TABLE IF NOT EXISTS support_cases(id TEXT PRIMARY KEY, record_json TEXT NOT NULL);", include_str!("storage/sql/relay_base.sql"))?;
        conn.execute_schema("CREATE TABLE IF NOT EXISTS relay_identity(id INTEGER PRIMARY KEY CHECK(id=1), identity BLOB NOT NULL CHECK(length(identity)=32))", include_str!("storage/sql/relay_identity.sql"))?;
        // A bound row is explicit and separate from legacy device records.
        // No public route creates or changes this row in this phase.
        conn.execute_schema("CREATE TABLE IF NOT EXISTS device_bindings(device_id TEXT PRIMARY KEY REFERENCES devices(id), client_id TEXT NOT NULL, grant_id TEXT NOT NULL UNIQUE, epoch INTEGER NOT NULL CHECK(epoch>0), wire_pending INTEGER NOT NULL DEFAULT 1 CHECK(wire_pending IN (0,1)), runtime_contract TEXT, access_mode TEXT NOT NULL DEFAULT 'full_current_account_v1' CHECK(access_mode IN ('full_current_account_v1','full_linux_root_v1')));", include_str!("storage/sql/relay_bindings.sql"))?;
        // Existing dormant rows default to pending, never authenticated by a
        // legacy WSS handshake after migration.
        let names = conn.columns("device_bindings")?;
        if !names.iter().any(|name| name == "wire_pending") {
            conn.execute_schema("ALTER TABLE device_bindings ADD COLUMN wire_pending INTEGER NOT NULL DEFAULT 1 CHECK(wire_pending IN (0,1));", include_str!("storage/sql/binding_pending.sql"))?;
        }
        if !names.iter().any(|name| name == "runtime_contract") {
            conn.execute_schema(
                "ALTER TABLE device_bindings ADD COLUMN runtime_contract TEXT;",
                include_str!("storage/sql/binding_contract.sql"),
            )?;
        }
        if !names.iter().any(|name| name == "access_mode") {
            conn.execute_schema("ALTER TABLE device_bindings ADD COLUMN access_mode TEXT NOT NULL DEFAULT 'full_current_account_v1' CHECK(access_mode IN ('full_current_account_v1','full_linux_root_v1'));", include_str!("storage/sql/binding_access.sql"))?;
        }
        // Optional display metadata does not change the existing device or
        // binding row schema and is never an authorization input.
        conn.execute_schema("CREATE TABLE IF NOT EXISTS device_platforms(device_id TEXT PRIMARY KEY REFERENCES devices(id),platform TEXT NOT NULL CHECK(platform IN ('linux','windows')));", include_str!("storage/sql/device_platforms.sql"))?;
        // User-facing aliases are independent of the authenticated device identity.
        conn.execute_schema("CREATE TABLE IF NOT EXISTS device_aliases(device_id TEXT PRIMARY KEY REFERENCES devices(id),alias TEXT);", include_str!("storage/sql/device_aliases.sql"))?;
        let orphaned: i64 = conn.query_row("SELECT count(*) FROM device_bindings b LEFT JOIN devices d ON d.id=b.device_id WHERE d.id IS NULL", [], |row| row.get(0))?;
        ensure!(orphaned == 0, "orphaned durable device binding");
        use crate::storage::OptionalExtension;
        let existing = conn
            .query_row(
                "SELECT identity FROM relay_identity WHERE id=1",
                [],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        match (existing, binding) {
            (None, None) => {}
            (Some(old), Some(expected)) => ensure!(
                old.as_slice() == expected || (tenant_prepared && conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='tenant_relay_migration')",[],|r|r.get::<_,bool>(0))?),
                "relay database bound to a different named identity"
            ),
            (None, Some(expected)) => {
                let rows: i64 = conn.query_row("SELECT (SELECT count(*) FROM devices)+(SELECT count(*) FROM audit)+(SELECT count(*) FROM remote_calls)+(SELECT count(*) FROM support_cases)+(SELECT count(*) FROM device_bindings)", [], |row| row.get(0))?;
                ensure!(rows == 0, "cannot adopt populated unbound preview database");
                conn.execute(
                    "INSERT INTO relay_identity(id,identity) VALUES(1,?1)",
                    [expected.as_slice()],
                )?;
            }
            (Some(_), None) => {
                anyhow::bail!("named relay database cannot be opened in test-owner mode")
            }
        }
        Ok(Self {
            conn,
            _lock: file,
            tenant_prepared,
            tenant: None,
        })
    }

    pub(crate) fn open_tenant_prepare(
        path: &Path,
        prepared: &PreparedTenant,
        cfg: &LegacyConfig<'_>,
    ) -> Result<(Self, RelayMarker)> {
        Self::open_tenant_prepare_backend(path, prepared, cfg, None)
    }
    pub(crate) fn open_tenant_prepare_backend(
        path: &Path,
        prepared: &PreparedTenant,
        cfg: &LegacyConfig<'_>,
        postgres: Option<&crate::storage::PostgresConfig>,
    ) -> Result<(Self, RelayMarker)> {
        let mut db = Self::open_inner(path, Some(cfg.relay_identity), true, postgres)?;
        let marker = migrate_relay(&mut db.conn, prepared, cfg)?;
        Ok((db, marker))
    }
    pub(crate) fn finish_tenant_auth(
        &self,
        auth: &mut Connection,
        prepared: &PreparedTenant,
        marker: &RelayMarker,
        cfg: &LegacyConfig<'_>,
    ) -> Result<TenantReady> {
        ensure!(self.tenant_prepared, "missing prepared relay authority");
        finish_auth(auth, &self.conn, prepared, marker, cfg)
    }
    pub(crate) fn set_tenant_ready(&mut self, ready: &TenantReady) -> Result<()> {
        ensure!(self.tenant_prepared, "missing prepared relay authority");
        ready.verify_relay(&self.conn)?;
        self.tenant = Some(ready.clone());
        Ok(())
    }
    pub(crate) fn tenant_ready(&self) -> Option<&TenantReady> {
        self.tenant.as_ref()
    }
    fn checked_tenant(&self) -> Result<&TenantReady> {
        let ready = self.tenant.as_ref().context("tenant relay not ready")?;
        ready.verify_relay(&self.conn)?;
        Ok(ready)
    }
    fn legacy_only(&self) -> Result<()> {
        ensure!(
            !self.tenant_prepared,
            "legacy relay database API denied after tenant preparation"
        );
        Ok(())
    }
    // Only verified current browser/MCP principals may supply account IDs to
    // registry and request paths; restoration uses immutable persisted IDs.
    pub(crate) fn ensure_tenant_account(&self, account: AccountId) -> Result<()> {
        self.checked_tenant()?;
        self.conn.execute(
            "INSERT INTO tenant_owners(account_id) VALUES(?1) ON CONFLICT(account_id) DO NOTHING",
            [account.db()],
        )?;
        Ok(())
    }
    pub(crate) fn tenant_accounts(&self) -> Result<Vec<AccountId>> {
        self.checked_tenant()?;
        let mut stmt = self
            .conn
            .prepare("SELECT account_id FROM tenant_owners ORDER BY account_id")?;
        let mut out = Vec::new();
        for row in stmt.query_map([], |r| r.get::<_, String>(0))? {
            out.push(AccountId::from_db(&row?)?);
        }
        Ok(out)
    }
    // All-owner restore only, never returned directly to HTTP/MCP callers.
    pub(crate) fn tenant_devices(&self) -> Result<Vec<(AccountId, SavedDevice)>> {
        self.checked_tenant()?;
        let devices = self.load_devices()?;
        let mut out = Vec::with_capacity(devices.len());
        for device in devices {
            let raw:String=self.conn.query_row("SELECT d.account_id FROM devices d JOIN tenant_owners a ON a.account_id=d.account_id WHERE d.id=?1",[device.id.to_string()],|r|r.get(0))?;
            out.push((AccountId::from_db(&raw)?, device));
        }
        Ok(out)
    }
    pub(crate) fn tenant_insert_device(
        &self,
        account: AccountId,
        id: Uuid,
        name: &str,
        hash: &[u8; 32],
        audit: &str,
    ) -> Result<()> {
        self.checked_tenant()?;
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO devices(id,name,token_hash,revoked,account_id) VALUES(?1,?2,?3,0,?4)",
            params![id.to_string(), name, hash.as_slice(), account.db()],
        )?;
        tx.execute(
            "INSERT INTO audit(event_json,account_id) VALUES(?1,?2)",
            params![audit, account.db()],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub(crate) fn tenant_insert_full_pending(
        &self,
        account: AccountId,
        id: Uuid,
        name: &str,
        hash: &[u8; 32],
        binding: &DeviceBinding,
        audit: &str,
    ) -> Result<()> {
        self.checked_tenant()?;
        ensure!(
            binding.wire_pending(),
            "full pairing must remain wire pending"
        );
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO devices(id,name,token_hash,revoked,account_id) VALUES(?1,?2,?3,0,?4)",
            params![id.to_string(), name, hash.as_slice(), account.db()],
        )?;
        tx.execute("INSERT INTO device_bindings(device_id,client_id,grant_id,epoch,wire_pending,runtime_contract,access_mode) VALUES(?1,?2,?3,?4,1,?5,?6)",params![id.to_string(),binding.exact_client_id(),binding.grant_id().to_string(),i64::try_from(binding.epoch())?,binding.pending_contract(),binding.access_mode().as_str()])?;
        tx.execute(
            "INSERT INTO audit(event_json,account_id) VALUES(?1,?2)",
            params![audit, account.db()],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub(crate) fn tenant_save_device_platform(
        &self,
        account: AccountId,
        id: Uuid,
        token_hash: &[u8; 32],
        platform: DevicePlatform,
    ) -> Result<bool> {
        self.checked_tenant()?;
        let changed=self.conn.execute("INSERT INTO device_platforms(device_id,platform) SELECT ?1,?2 FROM devices WHERE id=?1 AND token_hash=?3 AND revoked=0 AND account_id=?4 ON CONFLICT(device_id) DO UPDATE SET platform=excluded.platform",params![id.to_string(),platform.as_str(),token_hash.as_slice(),account.db()])?;
        Ok(changed == 1)
    }
    pub(crate) fn tenant_activate_full_runtime(
        &self,
        account: AccountId,
        id: Uuid,
        token_hash: &[u8; 32],
        binding: &DeviceBinding,
        event: &str,
    ) -> Result<()> {
        self.checked_tenant()?;
        ensure!(
            binding.wire_pending() || binding.runtime_activated(),
            "stale full runtime marker"
        );
        let tx = self.conn.unchecked_transaction()?;
        let changed=tx.execute("UPDATE device_bindings SET wire_pending=0, runtime_contract=?6 WHERE device_id=?1 AND client_id=?2 AND grant_id=?3 AND epoch=?4 AND access_mode=?7 AND ((wire_pending=1 AND runtime_contract IS ?8) OR (wire_pending=0 AND runtime_contract=?6)) AND EXISTS(SELECT 1 FROM devices d WHERE d.id=?1 AND d.token_hash=?5 AND d.revoked=0 AND d.account_id=?9)",
            params![id.to_string(),binding.exact_client_id(),binding.grant_id().to_string(),i64::try_from(binding.epoch())?,token_hash.as_slice(),binding.runtime_contract(),binding.access_mode().as_str(),binding.pending_contract(),account.db()])?;
        ensure!(changed == 1, "durable full runtime authorization changed");
        tx.execute(
            "INSERT INTO audit(event_json,account_id) VALUES(?1,?2)",
            params![event, account.db()],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub(crate) fn tenant_device_revoked(
        &self,
        account: AccountId,
        id: Uuid,
        hash: &[u8; 32],
    ) -> Result<Option<bool>> {
        self.checked_tenant()?;
        let revoked: Option<i64> = self
            .conn
            .query_row(
                "SELECT revoked FROM devices WHERE id=?1 AND token_hash=?2 AND account_id=?3",
                params![id.to_string(), hash.as_slice(), account.db()],
                |r| r.get(0),
            )
            .optional()?;
        match revoked {
            Some(0) => Ok(Some(false)),
            Some(1) => Ok(Some(true)),
            None => Ok(None),
            Some(_) => anyhow::bail!("invalid durable revocation marker"),
        }
    }
    pub(crate) fn tenant_revoke_self(
        &self,
        account: AccountId,
        id: Uuid,
        hash: &[u8; 32],
        event: &str,
    ) -> Result<bool> {
        self.checked_tenant()?;
        let tx = self.conn.unchecked_transaction()?;
        let changed=tx.execute("UPDATE devices SET revoked=1 WHERE id=?1 AND token_hash=?2 AND account_id=?3 AND revoked=0",params![id.to_string(),hash.as_slice(),account.db()])?;
        ensure!(changed <= 1, "unexpected self-revocation count");
        if changed == 1 {
            tx.execute(
                "INSERT INTO audit(event_json,account_id) VALUES(?1,?2)",
                params![event, account.db()],
            )?;
        } else {
            let revoked: bool = tx.query_row(
                "SELECT revoked FROM devices WHERE id=?1 AND token_hash=?2 AND account_id=?3",
                params![id.to_string(), hash.as_slice(), account.db()],
                |r| r.get(0),
            )?;
            ensure!(revoked, "self-revocation identity not confirmed");
        }
        tx.commit()?;
        Ok(changed == 1)
    }
    pub(crate) fn tenant_revoke_owner(
        &self,
        account: AccountId,
        id: Uuid,
        event: &str,
    ) -> Result<bool> {
        self.checked_tenant()?;
        let tx = self.conn.unchecked_transaction()?;
        let changed = tx.execute(
            "UPDATE devices SET revoked=1 WHERE id=?1 AND account_id=?2 AND revoked=0",
            params![id.to_string(), account.db()],
        )?;
        if changed == 0 {
            return Ok(false);
        }
        ensure!(changed == 1, "unexpected owner revoke count");
        tx.execute(
            "INSERT INTO audit(event_json,account_id) VALUES(?1,?2)",
            params![event, account.db()],
        )?;
        tx.commit()?;
        Ok(true)
    }
    pub(crate) fn tenant_append_audit(&self, account: AccountId, event: &str) -> Result<()> {
        self.checked_tenant()?;
        self.conn.execute(
            "INSERT INTO audit(event_json,account_id) VALUES(?1,?2)",
            params![event, account.db()],
        )?;
        Ok(())
    }
    pub(crate) fn tenant_append_system_audit(&self, event: &str) -> Result<()> {
        self.checked_tenant()?;
        self.conn.execute(
            "INSERT INTO tenant_system_audit(event_json) VALUES(?1)",
            [event],
        )?;
        Ok(())
    }
    pub(crate) fn tenant_recent_audit(&self, account: AccountId) -> Result<Vec<String>> {
        self.checked_tenant()?;
        let mut stmt = self.conn.prepare(
            "SELECT event_json FROM audit WHERE account_id=?1 ORDER BY id DESC LIMIT 2048",
        )?;
        let mut rows = stmt
            .query_map([account.db()], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>>>()?;
        rows.reverse();
        Ok(rows)
    }
    pub(crate) fn tenant_save_call(&self, account: AccountId, c: &RecordedCall) -> Result<()> {
        self.checked_tenant()?;
        let value = serde_json::to_string(c)?;
        ensure!(value.len() <= 2 * 1024 * 1024, "call record too large");
        let changed=self.conn.execute("INSERT INTO remote_calls(id,created,status,record_json,account_id,device_id) SELECT ?1,?2,?3,?4,?5,?6 WHERE EXISTS(SELECT 1 FROM devices WHERE id=?6 AND account_id=?5) ON CONFLICT(id) DO UPDATE SET status=excluded.status,record_json=excluded.record_json WHERE remote_calls.account_id=excluded.account_id AND remote_calls.device_id=excluded.device_id AND remote_calls.created=excluded.created",params![c.id.to_string(),c.created,c.status,value,account.db(),c.device.to_string()])?;
        ensure!(changed == 1, "call owner/device changed");
        Ok(())
    }
    pub(crate) fn tenant_calls(&self) -> Result<Vec<(AccountId, RecordedCall)>> {
        self.checked_tenant()?;
        let accounts = self.tenant_accounts()?;
        let mut out = Vec::new();
        let mut stmt=self.conn.prepare("SELECT c.id,c.device_id,c.record_json FROM remote_calls c JOIN devices d ON d.id=c.device_id AND d.account_id=c.account_id WHERE c.account_id=?1 ORDER BY c.created DESC LIMIT 512")?;
        for account in accounts {
            for row in stmt.query_map([account.db()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })? {
                let (id, device, raw) = row?;
                let call: RecordedCall = serde_json::from_str(&raw)?;
                ensure!(
                    call.id.to_string() == id && call.device.to_string() == device,
                    "stored call identity mismatch"
                );
                out.push((account, call));
            }
        }
        Ok(out)
    }
    pub(crate) fn tenant_delete_call(&self, account: AccountId, id: Uuid) -> Result<()> {
        self.checked_tenant()?;
        self.conn.execute(
            "DELETE FROM remote_calls WHERE id=?1 AND account_id=?2",
            params![id.to_string(), account.db()],
        )?;
        Ok(())
    }
    pub(crate) fn tenant_support_cases(&self) -> Result<Vec<(AccountId, Case)>> {
        self.checked_tenant()?;
        let accounts = self.tenant_accounts()?;
        let mut out = Vec::new();
        let mut stmt = self
            .conn
            .prepare("SELECT id,record_json FROM support_cases WHERE account_id=?1 LIMIT 512")?;
        for account in accounts {
            for row in stmt.query_map([account.db()], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })? {
                let (id, raw) = row?;
                let case: Case = serde_json::from_str(&raw)?;
                ensure!(
                    case.id.to_string() == id,
                    "stored support identity mismatch"
                );
                out.push((account, case));
            }
        }
        Ok(out)
    }
    pub(crate) fn tenant_save_support_case(&self, account: AccountId, c: &Case) -> Result<()> {
        self.checked_tenant()?;
        let changed=self.conn.execute("INSERT INTO support_cases(id,record_json,account_id) VALUES(?1,?2,?3) ON CONFLICT(id) DO UPDATE SET record_json=excluded.record_json WHERE support_cases.account_id=excluded.account_id",params![c.id.to_string(),serde_json::to_string(c)?,account.db()])?;
        ensure!(changed == 1, "support case owner changed");
        Ok(())
    }
    pub fn devices(&self) -> Result<Vec<SavedDevice>> {
        self.legacy_only()?;
        self.load_devices()
    }
    fn load_devices(&self) -> Result<Vec<SavedDevice>> {
        let mut q = self
            .conn
            .prepare("SELECT d.id, d.name, d.token_hash, d.revoked, b.client_id, b.grant_id, b.epoch, b.wire_pending, b.runtime_contract, b.access_mode, p.platform, a.alias FROM devices d LEFT JOIN device_bindings b ON b.device_id=d.id LEFT JOIN device_platforms p ON p.device_id=d.id LEFT JOIN device_aliases a ON a.device_id=d.id")?;
        let rows = q.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, bool>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<i64>>(6)?,
                r.get::<_, Option<i64>>(7)?,
                r.get::<_, Option<String>>(8)?,
                r.get::<_, Option<String>>(9)?,
                r.get::<_, Option<String>>(10)?,
                r.get::<_, Option<String>>(11)?,
            ))
        })?;
        let mut out = vec![];
        for row in rows {
            let (
                id,
                name,
                h,
                revoked,
                client,
                grant,
                epoch,
                pending,
                contract,
                mode,
                platform,
                alias,
            ) = row?;
            let binding = match (client, grant, epoch, pending, contract, mode) {
                (None, None, None, None, None, None) => None,
                (Some(client), Some(grant), Some(epoch), Some(pending), contract, Some(mode)) => {
                    let mode = match mode.as_str() {
                        "full_current_account_v1" => crate::wire::AccessMode::FullCurrentAccountV1,
                        "full_linux_root_v1" => crate::wire::AccessMode::FullLinuxRootV1,
                        _ => anyhow::bail!("invalid durable access mode"),
                    };
                    let grant_id: Uuid = grant.parse()?;
                    ensure!(
                        grant == grant_id.to_string(),
                        "noncanonical durable grant identity"
                    );
                    ensure!(
                        matches!(pending, 0 | 1),
                        "invalid durable wire pending marker"
                    );
                    Some(DeviceBinding::restored_mode(
                        client,
                        grant_id,
                        epoch.try_into()?,
                        pending == 1,
                        mode,
                        contract.as_deref(),
                    )?)
                }
                _ => anyhow::bail!("incomplete durable device binding"),
            };
            out.push(SavedDevice {
                id: id.parse()?,
                name,
                alias,
                hash: h
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid token hash"))?,
                revoked,
                binding,
                platform: platform.as_deref().and_then(DevicePlatform::parse),
            });
        }
        Ok(out)
    }
    pub(crate) fn save_device_alias(
        &self,
        account: Option<AccountId>,
        id: Uuid,
        alias: Option<&str>,
    ) -> Result<bool> {
        let changed = match account {
            Some(account) => {
                self.checked_tenant()?;
                self.conn.execute(
                    "INSERT INTO device_aliases(device_id,alias) SELECT id,?1 FROM devices WHERE id=?2 AND account_id=?3 AND revoked=0 ON CONFLICT(device_id) DO UPDATE SET alias=excluded.alias",
                    params![alias, id.to_string(), account.db()],
                )?
            }
            None => {
                self.legacy_only()?;
                self.conn.execute(
                    "INSERT INTO device_aliases(device_id,alias) SELECT id,?1 FROM devices WHERE id=?2 AND revoked=0 ON CONFLICT(device_id) DO UPDATE SET alias=excluded.alias",
                    params![alias, id.to_string()],
                )?
            }
        };
        Ok(changed == 1)
    }

    pub(crate) fn save_device_platform(
        &self,
        id: Uuid,
        token_hash: &[u8; 32],
        platform: DevicePlatform,
    ) -> Result<bool> {
        self.legacy_only()?;
        let changed = self.conn.execute(
            "INSERT INTO device_platforms(device_id,platform) SELECT ?1,?2 FROM devices WHERE id=?1 AND token_hash=?3 AND revoked=0 ON CONFLICT(device_id) DO UPDATE SET platform=excluded.platform",
            params![id.to_string(),platform.as_str(),token_hash.as_slice()],
        )?;
        Ok(changed == 1)
    }

    pub fn upsert(&self, id: Uuid, name: &str, hash: &[u8; 32], revoked: bool) -> Result<()> {
        self.legacy_only()?;
        self.conn.execute("INSERT INTO devices(id,name,token_hash,revoked) VALUES(?1,?2,?3,?4) ON CONFLICT(id) DO UPDATE SET name=excluded.name, token_hash=excluded.token_hash, revoked=excluded.revoked",params![id.to_string(),name,hash.as_slice(),revoked])?;
        Ok(())
    }
    /// Full-mode enrollment atomically persists the new device, exact
    /// selected client binding and audit before issuing its credential.
    /// The pending marker cannot be cleared by this API.
    pub(crate) fn insert_full_pending(
        &self,
        id: Uuid,
        name: &str,
        hash: &[u8; 32],
        binding: &DeviceBinding,
        audit: &str,
    ) -> Result<()> {
        self.legacy_only()?;
        ensure!(
            binding.wire_pending(),
            "full pairing must remain wire pending"
        );
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO devices(id,name,token_hash,revoked) VALUES(?1,?2,?3,0)",
            params![id.to_string(), name, hash.as_slice()],
        )?;
        tx.execute("INSERT INTO device_bindings(device_id,client_id,grant_id,epoch,wire_pending,runtime_contract,access_mode) VALUES(?1,?2,?3,?4,1,?5,?6)", params![id.to_string(),binding.exact_client_id(),binding.grant_id().to_string(),i64::try_from(binding.epoch())?,binding.pending_contract(),binding.access_mode().as_str()])?;
        tx.execute("INSERT INTO audit(event_json) VALUES(?1)", [audit])?;
        tx.commit()?;
        Ok(())
    }
    /// The exact same authenticated bound device and selected grant are
    /// committed after the typed native runtime ConfirmActive. A historical
    /// false pending marker without the explicit contract is not eligible.
    /// This records durable eligibility, never an online Connection.
    pub(crate) fn activate_full_runtime(
        &self,
        id: Uuid,
        token_hash: &[u8; 32],
        binding: &DeviceBinding,
        event: &str,
    ) -> Result<()> {
        self.legacy_only()?;
        ensure!(
            binding.wire_pending() || binding.runtime_activated(),
            "stale full runtime marker"
        );
        let tx = self.conn.unchecked_transaction()?;
        let changed = tx.execute(
            "UPDATE device_bindings SET wire_pending=0, runtime_contract=?6 WHERE device_id=?1 AND client_id=?2 AND grant_id=?3 AND epoch=?4 AND access_mode=?7 AND ((wire_pending=1 AND runtime_contract IS ?8) OR (wire_pending=0 AND runtime_contract=?6)) AND EXISTS(SELECT 1 FROM devices d WHERE d.id=?1 AND d.token_hash=?5 AND d.revoked=0)",
            params![id.to_string(),binding.exact_client_id(),binding.grant_id().to_string(),i64::try_from(binding.epoch())?,token_hash.as_slice(),binding.runtime_contract(),binding.access_mode().as_str(),binding.pending_contract()],
        )?;
        ensure!(changed == 1, "durable full runtime authorization changed");
        tx.execute("INSERT INTO audit(event_json) VALUES(?1)", [event])?;
        tx.commit()?;
        Ok(())
    }
    // Read the durable revocation state of the exact authenticated credential.
    // No update, token recovery, session or audit side effect.
    pub(crate) fn device_revoked(&self, id: Uuid, hash: &[u8; 32]) -> Result<Option<bool>> {
        self.legacy_only()?;
        use crate::storage::OptionalExtension;
        let revoked: Option<i64> = self
            .conn
            .query_row(
                "SELECT revoked FROM devices WHERE id=?1 AND token_hash=?2",
                params![id.to_string(), hash.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        match revoked {
            Some(0) => Ok(Some(false)),
            Some(1) => Ok(Some(true)),
            None => Ok(None),
            Some(_) => anyhow::bail!("invalid durable revocation marker"),
        }
    }

    /// A self-logout confirmation is issued only after durable revocation and
    /// its first audit record commit in the same transaction. A repeat with
    /// the exact original digest confirms the existing revoked row.
    pub(crate) fn revoke_self(&self, id: Uuid, hash: &[u8; 32], event: &str) -> Result<bool> {
        self.legacy_only()?;
        let tx = self.conn.unchecked_transaction()?;
        let changed = tx.execute(
            "UPDATE devices SET revoked=1 WHERE id=?1 AND token_hash=?2 AND revoked=0",
            params![id.to_string(), hash.as_slice()],
        )?;
        ensure!(changed <= 1, "unexpected self-revocation update count");
        if changed == 1 {
            tx.execute("INSERT INTO audit(event_json) VALUES(?1)", [event])?;
        } else {
            let revoked: bool = tx.query_row(
                "SELECT revoked FROM devices WHERE id=?1 AND token_hash=?2",
                params![id.to_string(), hash.as_slice()],
                |r| r.get(0),
            )?;
            ensure!(revoked, "self-revocation identity not confirmed in storage");
        }
        tx.commit()?;
        Ok(changed == 1)
    }
    pub fn append_audit(&self, event: &str) -> Result<()> {
        self.legacy_only()?;
        self.conn
            .execute("INSERT INTO audit(event_json) VALUES(?1)", [event])?;
        Ok(())
    }
    pub fn recent_audit(&self) -> Result<Vec<String>> {
        self.legacy_only()?;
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
    pub fn save_call(&self, c: &RecordedCall) -> Result<()> {
        self.legacy_only()?;
        let v = serde_json::to_string(c)?;
        ensure!(v.len() <= 2 * 1024 * 1024, "call record too large");
        self.conn.execute("INSERT INTO remote_calls(id,created,status,record_json) VALUES(?1,?2,?3,?4) ON CONFLICT(id) DO UPDATE SET status=excluded.status,record_json=excluded.record_json",params![c.id.to_string(),c.created,c.status,v])?;
        Ok(())
    }
    pub fn calls(&self) -> Result<Vec<RecordedCall>> {
        self.legacy_only()?;
        let mut q = self
            .conn
            .prepare("SELECT record_json FROM remote_calls ORDER BY created DESC LIMIT 512")?;
        let rows = q.query_map([], |r| r.get::<_, String>(0))?;
        let mut v = vec![];
        for r in rows {
            v.push(serde_json::from_str(&r?)?);
        }
        Ok(v)
    }
    pub fn delete_call(&self, id: Uuid) -> Result<()> {
        self.legacy_only()?;
        self.conn
            .execute("DELETE FROM remote_calls WHERE id=?1", [id.to_string()])?;
        Ok(())
    }
    pub fn support_cases(&self) -> Result<Vec<Case>> {
        self.legacy_only()?;
        let mut q = self
            .conn
            .prepare("SELECT record_json FROM support_cases LIMIT 512")?;
        let mut out = vec![];
        for row in q.query_map([], |r| r.get::<_, String>(0))? {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }
    pub fn save_support_case(&self, c: &Case) -> Result<()> {
        self.legacy_only()?;
        self.conn.execute("INSERT INTO support_cases(id,record_json) VALUES(?1,?2) ON CONFLICT(id) DO UPDATE SET record_json=excluded.record_json",params![c.id.to_string(),serde_json::to_string(c)?])?;
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod full_pending_transaction_tests {
    use super::*;
    #[test]
    fn full_pending_device_binding_audit_commit_atomically() {
        use std::os::unix::fs::DirBuilderExt;
        let temp = std::env::temp_dir().join(format!("aic-full-pair-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&temp)
            .unwrap();
        let db = Db::open(&temp.join("relay.sqlite")).unwrap();
        let binding = DeviceBinding::new("fixture-client".into(), Uuid::new_v4(), 1).unwrap();
        let id = Uuid::new_v4();
        let hash = [7_u8; 32];
        db.conn.execute_batch("CREATE TRIGGER fail_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
        assert!(
            db.insert_full_pending(id, "fixture", &hash, &binding, "{}")
                .is_err()
        );
        assert!(db.devices().unwrap().is_empty());
        assert_eq!(
            db.conn
                .query_row("SELECT count(*) FROM device_bindings", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert!(db.recent_audit().unwrap().is_empty());
        db.conn.execute_batch("DROP TRIGGER fail_audit").unwrap();
        db.insert_full_pending(id, "fixture", &hash, &binding, "{}")
            .unwrap();
        let rows = db.devices().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, id);
        assert!(rows[0].binding.as_ref().unwrap().wire_pending());
        assert_eq!(db.recent_audit().unwrap().len(), 1);
        drop(db);
        std::fs::remove_dir_all(temp).unwrap();
    }
    #[test]
    fn linux_root_binding_migration_mode_cas_and_old_marker_refusal() {
        use crate::wire::AccessMode;
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let temp = std::env::temp_dir().join(format!("aic-root-binding-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&temp)
            .unwrap();
        let path = temp.join("relay.sqlite");
        let ordinary_id = Uuid::new_v4();
        let ordinary_grant = Uuid::new_v4();
        let hash = [7_u8; 32];
        {
            let old = Connection::open(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            old.execute_batch("CREATE TABLE devices(id TEXT PRIMARY KEY, name TEXT NOT NULL, token_hash BLOB NOT NULL CHECK(length(token_hash)=32), revoked INTEGER NOT NULL CHECK(revoked IN (0,1))); CREATE TABLE device_bindings(device_id TEXT PRIMARY KEY REFERENCES devices(id),client_id TEXT NOT NULL,grant_id TEXT NOT NULL UNIQUE,epoch INTEGER NOT NULL CHECK(epoch>0),wire_pending INTEGER NOT NULL DEFAULT 1 CHECK(wire_pending IN (0,1)),runtime_contract TEXT);").unwrap();
            old.execute(
                "INSERT INTO devices VALUES(?1,'old',?2,0)",
                params![ordinary_id.to_string(), hash.as_slice()],
            )
            .unwrap();
            old.execute("INSERT INTO device_bindings VALUES(?1,'fixture-old-client',?2,1,0,'os_user_native_v1')",params![ordinary_id.to_string(),ordinary_grant.to_string()]).unwrap();
        }
        let db = Db::open(&path).unwrap();
        let saved = db.devices().unwrap();
        let ordinary = saved[0].binding.clone().unwrap();
        assert_eq!(ordinary.access_mode(), AccessMode::FullCurrentAccountV1);
        assert!(ordinary.runtime_activated());
        assert_eq!(ordinary.grant_id(), ordinary_grant);
        let id = Uuid::new_v4();
        let grant = Uuid::new_v4();
        let root = DeviceBinding::new_mode(
            "fixture-client".into(),
            grant,
            1,
            AccessMode::FullLinuxRootV1,
        )
        .unwrap();
        db.insert_full_pending(id, "root-labelled", &hash, &root, "{}")
            .unwrap();
        let restore = || {
            db.devices()
                .unwrap()
                .into_iter()
                .find(|r| r.id == id)
                .unwrap()
                .binding
                .unwrap()
        };
        assert!(restore().wire_pending());
        assert_eq!(restore().access_grant(), root.access_grant());
        assert!(
            DeviceBinding::restored_runtime(
                "fixture-client".into(),
                grant,
                1,
                true,
                root.pending_contract()
            )
            .is_err()
        );
        let wrong = DeviceBinding::new("fixture-client".into(), grant, 1).unwrap();
        assert!(db.activate_full_runtime(id, &hash, &wrong, "{}").is_err());
        db.activate_full_runtime(id, &hash, &root, "{}").unwrap();
        assert!(restore().runtime_activated());
        assert_eq!(restore().runtime_contract(), "linux_root_native_v1");
        assert!(
            DeviceBinding::restored_runtime(
                "fixture-client".into(),
                grant,
                1,
                false,
                Some(root.runtime_contract())
            )
            .is_err()
        );
        assert!(db.activate_full_runtime(id, &hash, &wrong, "{}").is_err());
        drop(db);
        let db = Db::open(&path).unwrap();
        let restored = db
            .devices()
            .unwrap()
            .into_iter()
            .find(|r| r.id == id)
            .unwrap()
            .binding
            .unwrap();
        assert_eq!(restored.access_grant(), root.access_grant());
        assert!(restored.runtime_activated());
        db.upsert(id, "root-labelled", &hash, true).unwrap();
        assert!(
            db.activate_full_runtime(id, &hash, &restored, "{}")
                .is_err()
        );
        db.conn.execute("UPDATE device_bindings SET runtime_contract='os_user_native_v1' WHERE device_id=?1",[id.to_string()]).unwrap();
        assert!(db.devices().is_err());
        drop(db);
        std::fs::remove_dir_all(temp).unwrap();
    }
    #[test]
    fn full_runtime_activation_exact_cas_and_audit_rollback() {
        use std::os::unix::fs::DirBuilderExt;
        let temp = std::env::temp_dir().join(format!("aic-full-runtime-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&temp)
            .unwrap();
        let db = Db::open(&temp.join("relay.sqlite")).unwrap();
        let grant = Uuid::new_v4();
        let binding = DeviceBinding::new("fixture-client".into(), grant, 1).unwrap();
        let id = Uuid::new_v4();
        let hash = [7_u8; 32];
        db.insert_full_pending(id, "fixture", &hash, &binding, "{}")
            .unwrap();
        assert!(
            db.activate_full_runtime(id, &[8; 32], &binding, "{}")
                .is_err()
        );
        let stale = DeviceBinding::new("fixture-client".into(), grant, 2).unwrap();
        assert!(db.activate_full_runtime(id, &hash, &stale, "{}").is_err());
        let wrong_client = DeviceBinding::new("fixture-other".into(), grant, 1).unwrap();
        assert!(
            db.activate_full_runtime(id, &hash, &wrong_client, "{}")
                .is_err()
        );
        db.conn.execute_batch("CREATE TRIGGER fail_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
        assert!(db.activate_full_runtime(id, &hash, &binding, "{}").is_err());
        assert!(
            db.devices().unwrap()[0]
                .binding
                .as_ref()
                .unwrap()
                .wire_pending()
        );
        assert!(
            !db.devices().unwrap()[0]
                .binding
                .as_ref()
                .unwrap()
                .runtime_activated()
        );
        assert_eq!(db.recent_audit().unwrap().len(), 1);
        db.conn.execute_batch("DROP TRIGGER fail_audit").unwrap();
        db.activate_full_runtime(id, &hash, &binding, "{}").unwrap();
        let restored = db.devices().unwrap()[0].binding.clone().unwrap();
        assert!(!restored.wire_pending() && restored.runtime_activated());
        db.activate_full_runtime(id, &hash, &restored, "{}")
            .unwrap();
        assert_eq!(db.recent_audit().unwrap().len(), 3);
        db.upsert(id, "fixture", &hash, true).unwrap();
        assert!(
            db.activate_full_runtime(id, &hash, &restored, "{}")
                .is_err()
        );
        assert_eq!(db.recent_audit().unwrap().len(), 3);
        db.conn
            .execute(
                "UPDATE device_bindings SET runtime_contract='fake' WHERE device_id=?1",
                [id.to_string()],
            )
            .unwrap();
        assert!(db.devices().is_err());
        db.conn
            .execute(
                "UPDATE device_bindings SET runtime_contract=NULL WHERE device_id=?1",
                [id.to_string()],
            )
            .unwrap();
        let historical = db.devices().unwrap()[0].binding.clone().unwrap();
        assert!(!historical.wire_pending() && !historical.runtime_activated());
        assert!(
            db.activate_full_runtime(id, &hash, &historical, "{}")
                .is_err()
        );
        drop(db);
        std::fs::remove_dir_all(temp).unwrap();
    }
}
