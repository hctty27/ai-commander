//! Dormant tenant-specific authorization/query primitives. Constructors
//! validate actual persisted session/access-token credentials and never accept
//! a caller-chosen account ID as authority. Production routes and live agent
//! connections must still be migrated to these typed boundaries.
use crate::storage::{Connection, OptionalExtension, params};
use crate::{
    account_auth::{AccountId, AccountStore},
    calls::RecordedCall,
    device_binding::DeviceBinding,
    support::Case,
    tenant_migration::{TenantReady, canonical_subject},
    wire::{AccessMode, canonical_device_secret, digest},
};
use anyhow::{Result, ensure};
use uuid::Uuid;

pub(crate) struct BrowserPrincipal {
    account: AccountId,
    csrf: String,
    local: bool,
}
impl BrowserPrincipal {
    pub(crate) fn account_id(&self) -> AccountId {
        self.account
    }
    pub(crate) fn csrf(&self) -> &str {
        &self.csrf
    }
    pub(crate) fn is_local(&self) -> bool {
        self.local
    }
}
pub(crate) struct McpPrincipal {
    account: AccountId,
    client: String,
}
impl McpPrincipal {
    pub(crate) fn account_id(&self) -> AccountId {
        self.account
    }
    pub(crate) fn client_id(&self) -> &str {
        &self.client
    }
}
// A local browser session is from the actual credential store, not arbitrary
// AccountId parsing. A request must validate the session at each entrypoint.
pub(crate) fn local_browser(
    auth: &mut Connection,
    ready: &TenantReady,
    token: &str,
    now: i64,
) -> Result<Option<BrowserPrincipal>> {
    ready.verify_auth(auth)?;
    let store = AccountStore::open(auth)?;
    Ok(store.session(token, now)?.map(|s| BrowserPrincipal {
        account: s.account(),
        csrf: s.csrf().to_owned(),
        local: true,
    }))
}
// The old cookie is a distinct credential format. It belongs only to the
// migrated exact legacy identity and binding, not to any email account.
pub(crate) fn google_browser(
    auth: &Connection,
    ready: &TenantReady,
    token: &str,
    now: i64,
) -> Result<Option<BrowserPrincipal>> {
    ready.verify_auth(auth)?;
    if !canonical_device_secret(token) {
        return Ok(None);
    }
    let row: Option<(String, String)> = auth
        .query_row(
            "
    SELECT s.account_id,s.csrf FROM browser_sessions s
    JOIN tenant_auth_migration m ON m.id=1
    JOIN local_accounts a ON a.id=s.account_id
    WHERE s.hash=?1 AND s.binding=m.legacy_session_binding AND s.expires>?2
    ",
            params![digest(token).as_slice(), now],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    row.map(|(id, csrf)| -> Result<_> {
        ensure!(
            canonical_device_secret(&csrf),
            "invalid stored browser CSRF"
        );
        Ok(BrowserPrincipal {
            account: AccountId::from_db(&id)?,
            csrf,
            local: false,
        })
    })
    .transpose()
}
pub(crate) fn legacy_browser(
    auth: &Connection,
    ready: &TenantReady,
    token: &str,
    now: i64,
) -> Result<Option<BrowserPrincipal>> {
    Ok(google_browser(auth, ready, token, now)?.filter(|p| p.account == ready.legacy_account()))
}
// Caller must verify fresh issuer introspection against exact trusted resource,
// scope, subject and client before invoking this. No disk bearer lookup is
// equivalent to live issuer authority.
pub(crate) fn verified_mcp(
    auth: &Connection,
    ready: &TenantReady,
    subject: &str,
    client: &str,
) -> Result<Option<McpPrincipal>> {
    ready.verify_auth(auth)?;
    if !crate::device_binding::valid_client_id(client) {
        return Ok(None);
    }
    let account:Option<String>=auth.query_row("SELECT s.account_id FROM tenant_oauth_subjects s JOIN local_accounts a ON a.id=s.account_id WHERE s.subject=?1",[subject],|r|r.get(0)).optional()?;
    account
        .map(|id| -> Result<_> {
            Ok(McpPrincipal {
                account: AccountId::from_db(&id)?,
                client: client.to_owned(),
            })
        })
        .transpose()
}
// Actual persistent access-token lookup. Scope is the existing fixed
// mcp:access grant; new issuer integration must issue that scope only after
// explicit consent and validate the same subject/client in fresh introspection.
#[cfg(test)] // Persistent-token oracle only, not live resource authorization.
pub(crate) fn mcp_access(
    auth: &Connection,
    ready: &TenantReady,
    token: &str,
    now: i64,
) -> Result<Option<McpPrincipal>> {
    ready.verify_auth(auth)?;
    if !canonical_device_secret(token) {
        return Ok(None);
    }
    let principal:Option<(String,String)>=auth.query_row("
        SELECT t.account_id,CASE WHEN t.client_id IS NOT NULL THEN t.client_id ELSE m.static_client END
        FROM auth_tokens t JOIN tenant_oauth_subjects s ON s.subject=t.oauth_subject AND s.account_id=t.account_id
        JOIN tenant_auth_migration m ON m.id=1
        WHERE t.hash=?1 AND t.kind=0 AND t.expires>?2 AND
          ((t.client_id IS NOT NULL AND t.redirect_uri IS NOT NULL) OR
           (t.client_id IS NULL AND t.redirect_uri IS NULL AND t.account_id=m.legacy_account AND t.oauth_subject=m.legacy_oauth_subject))",
        params![digest(token).as_slice(),now],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    principal
        .map(|(account, client)| -> Result<_> {
            ensure!(
                crate::device_binding::valid_client_id(&client),
                "invalid client binding"
            );
            Ok(McpPrincipal {
                account: AccountId::from_db(&account)?,
                client,
            })
        })
        .transpose()
}
// Replicate an already verified account into the relay registry. The only
// input is a typed authenticated browser principal, never a supplied UUID.
// No new device or grant is authorized by this registry operation.
pub(crate) fn ensure_relay_account(
    auth: &Connection,
    relay: &Connection,
    ready: &TenantReady,
    principal: &BrowserPrincipal,
) -> Result<()> {
    ready.verify_auth(auth)?;
    ready.verify_relay(relay)?;
    let account = principal.account;
    ensure!(
        auth.query_row(
            "SELECT EXISTS(SELECT 1 FROM local_accounts WHERE id=?1)",
            [account.db()],
            |r| r.get::<_, bool>(0)
        )?,
        "unknown account"
    );
    let subject = canonical_subject(account);
    auth.execute("INSERT INTO tenant_oauth_subjects(subject,account_id) VALUES(?1,?2) ON CONFLICT(subject) DO NOTHING",params![subject,account.db()])?;
    ensure!(
        auth.query_row(
            "SELECT EXISTS(SELECT 1 FROM tenant_oauth_subjects WHERE subject=?1 AND account_id=?2)",
            params![subject, account.db()],
            |r| r.get::<_, bool>(0)
        )?,
        "subject binding conflict"
    );
    relay.execute(
        "INSERT INTO tenant_owners(account_id) VALUES(?1) ON CONFLICT(account_id) DO NOTHING",
        [account.db()],
    )?;
    Ok(())
}
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ScopedDevice {
    pub id: Uuid,
    pub name: String,
    pub platform: Option<String>,
    pub mode: Option<String>,
}
fn devices(
    conn: &Connection,
    account: AccountId,
    client: Option<&str>,
) -> Result<Vec<ScopedDevice>> {
    let mut q=conn.prepare("
      SELECT d.id,d.name,p.platform,b.access_mode FROM devices d
      LEFT JOIN device_bindings b ON b.device_id=d.id LEFT JOIN device_platforms p ON p.device_id=d.id
      WHERE d.account_id=?1 AND d.revoked=0 AND (?2 IS NULL OR b.device_id IS NULL OR b.client_id=?2) ORDER BY d.id")?;
    let rows = q.query_map(params![account.db(), client], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, Option<String>>(3)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (id, name, platform, mode) = row?;
        out.push(ScopedDevice {
            id: id.parse()?,
            name,
            platform,
            mode,
        });
    }
    Ok(out)
}
pub(crate) fn browser_devices(
    conn: &Connection,
    ready: &TenantReady,
    principal: &BrowserPrincipal,
) -> Result<Vec<ScopedDevice>> {
    ready.verify_relay(conn)?;
    devices(conn, principal.account, None)
}
pub(crate) fn mcp_devices(
    conn: &Connection,
    ready: &TenantReady,
    principal: &McpPrincipal,
) -> Result<Vec<ScopedDevice>> {
    ready.verify_relay(conn)?;
    devices(conn, principal.account, Some(&principal.client))
}
pub(crate) fn mcp_device_allowed(
    conn: &Connection,
    ready: &TenantReady,
    principal: &McpPrincipal,
    id: Uuid,
) -> Result<bool> {
    ready.verify_relay(conn)?;
    Ok(conn.query_row("SELECT EXISTS(SELECT 1 FROM devices d LEFT JOIN device_bindings b ON b.device_id=d.id WHERE d.id=?1 AND d.account_id=?2 AND d.revoked=0 AND (b.device_id IS NULL OR b.client_id=?3))",params![id.to_string(),principal.account.db(),principal.client],|r|r.get(0))?)
}
// Retained result ownership, exact client and existing binding epoch/mode
// must all match; a cross-account or nonexistent ID yields identical None.
pub(crate) fn mcp_call(
    conn: &Connection,
    ready: &TenantReady,
    principal: &McpPrincipal,
    id: Uuid,
) -> Result<Option<RecordedCall>> {
    ready.verify_relay(conn)?;
    let row:Option<(String,Option<String>,Option<String>,Option<i64>,Option<bool>,Option<String>,Option<String>)>=conn.query_row("
      SELECT c.record_json,b.client_id,b.grant_id,b.epoch,b.wire_pending,b.runtime_contract,b.access_mode
      FROM remote_calls c JOIN devices d ON d.id=c.device_id AND d.account_id=c.account_id
      LEFT JOIN device_bindings b ON b.device_id=d.id
      WHERE c.id=?1 AND c.account_id=?2 AND d.revoked=0 AND (b.device_id IS NULL OR b.client_id=?3)",
      params![id.to_string(),principal.account.db(),principal.client],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).optional()?;
    let Some((raw, client, grant, epoch, pending, contract, mode)) = row else {
        return Ok(None);
    };
    let call: RecordedCall = serde_json::from_str(&raw)?;
    ensure!(call.id == id, "stored call identity mismatch");
    let current = match (client, grant, epoch, pending, contract, mode) {
        (None, None, None, None, None, None) => None,
        (Some(client), Some(grant), Some(epoch), Some(pending), contract, Some(mode)) => {
            let mode = match mode.as_str() {
                "full_current_account_v1" => AccessMode::FullCurrentAccountV1,
                "full_linux_root_v1" => AccessMode::FullLinuxRootV1,
                _ => anyhow::bail!("invalid binding mode"),
            };
            let binding = DeviceBinding::restored_mode(
                client,
                grant.parse()?,
                epoch.try_into()?,
                pending,
                mode,
                contract.as_deref(),
            )?;
            if !binding.runtime_activated() {
                return Ok(None);
            }
            Some(binding.stamp())
        }
        _ => anyhow::bail!("incomplete binding"),
    };
    Ok((current == call.binding_stamp).then_some(call))
}
pub(crate) fn browser_audit(
    conn: &Connection,
    ready: &TenantReady,
    principal: &BrowserPrincipal,
) -> Result<Vec<String>> {
    ready.verify_relay(conn)?;
    let mut q = conn
        .prepare("SELECT event_json FROM audit WHERE account_id=?1 ORDER BY id DESC LIMIT 2048")?;
    let mut rows = q
        .query_map([principal.account.db()], |r| r.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    rows.reverse();
    Ok(rows)
}
pub(crate) fn mcp_support_case(
    conn: &Connection,
    ready: &TenantReady,
    principal: &McpPrincipal,
    id: Uuid,
) -> Result<Option<Case>> {
    ready.verify_relay(conn)?;
    let raw: Option<String> = conn
        .query_row(
            "SELECT record_json FROM support_cases WHERE id=?1 AND account_id=?2",
            params![id.to_string(), principal.account.db()],
            |r| r.get(0),
        )
        .optional()?;
    raw.map(|r| -> Result<_> {
        let case: Case = serde_json::from_str(&r)?;
        ensure!(case.id == id, "case identity mismatch");
        Ok(case)
    })
    .transpose()
}
// Scoped revocation SQL prototype. Production relay will also terminate the
// exact current owned connection and retained jobs, under its existing locks.
pub(crate) fn browser_revoke(
    conn: &Connection,
    ready: &TenantReady,
    principal: &BrowserPrincipal,
    id: Uuid,
    now: i64,
) -> Result<bool> {
    ready.verify_relay(conn)?;
    let tx = conn.unchecked_transaction()?;
    let changed = tx.execute(
        "UPDATE devices SET revoked=1 WHERE id=?1 AND account_id=?2 AND revoked=0",
        params![id.to_string(), principal.account.db()],
    )?;
    if changed == 0 {
        return Ok(false);
    }
    ensure!(changed == 1, "unexpected scoped revoke count");
    let event=serde_json::json!({"time":now,"device":id,"event":"device_revoked","tool":null,"outcome":"revoked"}).to_string();
    tx.execute(
        "INSERT INTO audit(event_json,account_id) VALUES(?1,?2)",
        params![event, principal.account.db()],
    )?;
    tx.commit()?;
    Ok(true)
}
