use crate::{
    account_auth::{AccountStore, EmailAddress, PasswordEngine, Purpose},
    calls::RecordedCall,
    db::{Db, DevicePlatform},
    device_binding::DeviceBinding,
    oauth_db::{AuthDb, RegisteredClient, SavedToken, TenantSavedToken},
    support::Case,
    tenant_migration::{LegacyConfig, canonical_subject, finish_auth, migrate_relay, prepare_auth},
    tenant_scope::*,
    wire::{AccessMode, digest, secret},
};
use rusqlite::{Connection, params};
use serde_json::json;
use std::{os::unix::fs::DirBuilderExt, path::PathBuf};
use uuid::Uuid;

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn snapshots(conn: &Connection, queries: &[&str]) -> Vec<Vec<Vec<rusqlite::types::Value>>> {
    queries
        .iter()
        .map(|sql| {
            let mut q = conn.prepare(sql).unwrap();
            let n = q.column_count();
            q.query_map([], |r| {
                (0..n)
                    .map(|i| r.get(i))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
        })
        .collect()
}
fn event(device: Uuid, outcome: &str) -> String {
    json!({"time":2000000000_u64,"device":device,"event":"agent_connection","tool":null,"outcome":outcome}).to_string()
}

#[tokio::test]
async fn actual_legacy_db_migration_crash_resume_and_two_tenant_scope() {
    let temp = std::env::temp_dir().join(format!("aic-actual-tenant-migration-{}", Uuid::new_v4()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&temp)
        .unwrap();
    let temp = Temp(temp);
    let ap = temp.0.join("auth.sqlite");
    let rp = temp.0.join("relay.sqlite");
    let auth_id = [11u8; 32];
    let relay_id = [22u8; 32];
    let session_binding = [33u8; 32];
    let cfg = LegacyConfig {
        auth_identity: &auth_id,
        relay_identity: &relay_id,
        session_binding: &session_binding,
        oidc_issuer: "https://fixture.invalid",
        oidc_subject: "legacy-owner-subject",
        oauth_subject: "legacy-owner-subject",
        static_client: "legacy-static",
        static_redirect: "http://127.0.0.1:9998/cb",
    };
    let client = "shared-dcr-client";
    let redirect = "http://127.0.0.1:9999/cb";
    let now = 2_000_000_000_i64;
    let old_cookie = secret();
    let old_csrf = secret();
    let stale_cookie = secret();
    let a_token = secret();
    let a_refresh = secret();
    let a_spent = secret();
    let old_static_token = secret();
    let family = Uuid::new_v4();
    {
        let mut db = AuthDb::open(&ap, &auth_id).unwrap();
        db.save_client(&RegisteredClient {
            id: client.into(),
            name: "same client metadata".into(),
            redirects: vec![redirect.into()],
            application_type: "native".into(),
            issued: now,
        })
        .unwrap();
        db.save(&[
            SavedToken {
                kind: 0,
                hash: digest(&a_token),
                family,
                expires: now + 3600,
                client_id: Some(client.into()),
                redirect: Some(redirect.into()),
            },
            SavedToken {
                kind: 1,
                hash: digest(&a_refresh),
                family,
                expires: now + 3600,
                client_id: Some(client.into()),
                redirect: Some(redirect.into()),
            },
            SavedToken {
                kind: 2,
                hash: digest(&a_spent),
                family,
                expires: now + 3600,
                client_id: Some(client.into()),
                redirect: Some(redirect.into()),
            },
            SavedToken {
                kind: 0,
                hash: digest(&old_static_token),
                family: Uuid::new_v4(),
                expires: now + 3600,
                client_id: None,
                redirect: None,
            },
        ])
        .unwrap();
        // Exact real historical cookie storage path, then a stale prior
        // identity binding fixture inserted directly only to verify denial.
        assert!(
            db.insert_browser_session(
                &digest(&old_cookie),
                &session_binding,
                &old_csrf,
                None,
                now,
                now + 3600,
                128
            )
            .unwrap()
        );
    }
    {
        let auth = Connection::open(&ap).unwrap();
        auth.execute(
            "INSERT INTO browser_sessions(hash,binding,csrf,expires) VALUES(?1,?2,?3,?4)",
            params![
                digest(&stale_cookie).as_slice(),
                [44u8; 32].as_slice(),
                secret(),
                now + 3600
            ],
        )
        .unwrap();
    }
    let a_legacy = Uuid::new_v4();
    let a_normal = Uuid::new_v4();
    let a_root = Uuid::new_v4();
    let revoked = Uuid::new_v4();
    let root_binding = DeviceBinding::new_mode(
        client.into(),
        Uuid::new_v4(),
        3,
        AccessMode::FullLinuxRootV1,
    )
    .unwrap();
    let normal_binding = DeviceBinding::new(client.into(), Uuid::new_v4(), 1).unwrap();
    let a_call_id = Uuid::new_v4();
    let stale_call_id = Uuid::new_v4();
    let a_support_id = Uuid::new_v4();
    {
        let db = Db::open_bound(&rp, &relay_id).unwrap();
        db.upsert(a_legacy, "legacy scoped", &digest(&secret()), false)
            .unwrap();
        db.upsert(revoked, "revoked legacy", &digest(&secret()), true)
            .unwrap();
        let normal_hash = digest(&secret());
        let root_hash = digest(&secret());
        db.insert_full_pending(
            a_normal,
            "ordinary Windows",
            &normal_hash,
            &normal_binding,
            &event(a_normal, "pending"),
        )
        .unwrap();
        db.activate_full_runtime(
            a_normal,
            &normal_hash,
            &normal_binding,
            &event(a_normal, "online"),
        )
        .unwrap();
        db.save_device_platform(a_normal, &normal_hash, DevicePlatform::Windows)
            .unwrap();
        db.insert_full_pending(
            a_root,
            "explicit Linux root",
            &root_hash,
            &root_binding,
            &event(a_root, "pending"),
        )
        .unwrap();
        db.activate_full_runtime(a_root, &root_hash, &root_binding, &event(a_root, "online"))
            .unwrap();
        db.save_device_platform(a_root, &root_hash, DevicePlatform::Linux)
            .unwrap();
        let mut call = RecordedCall::new(a_call_id, a_root, "read_file".into());
        call.binding_stamp = Some(root_binding.stamp());
        call.status = "completed".into();
        call.deferred = true;
        call.result = Some(json!({"content":[{"type":"text","text":"tenant A result"}]}));
        db.save_call(&call).unwrap();
        let stale_binding = DeviceBinding::new_mode(
            client.into(),
            root_binding.grant_id(),
            2,
            AccessMode::FullLinuxRootV1,
        )
        .unwrap();
        let mut stale = RecordedCall::new(stale_call_id, a_root, "read_file".into());
        stale.binding_stamp = Some(stale_binding.stamp());
        stale.status = "completed".into();
        db.save_call(&stale).unwrap();
        db.append_audit(&event(a_legacy, "online")).unwrap();
        db.save_support_case(&Case {
            id: a_support_id,
            kind: "question".into(),
            query: "tenant A private case".into(),
            viewed: vec![],
            outcome: None,
        })
        .unwrap();
    }
    const AUTH_QUERIES: &[&str] = &[
        "SELECT kind,hash,family,expires,client_id,redirect_uri FROM auth_tokens ORDER BY hash",
        "SELECT hash,binding,csrf,expires FROM browser_sessions ORDER BY hash",
        "SELECT id,record_json FROM auth_clients ORDER BY id",
    ];
    const RELAY_QUERIES: &[&str] = &[
        "SELECT id,name,token_hash,revoked FROM devices ORDER BY id",
        "SELECT device_id,client_id,grant_id,epoch,wire_pending,runtime_contract,access_mode FROM device_bindings ORDER BY device_id",
        "SELECT device_id,platform FROM device_platforms ORDER BY device_id",
        "SELECT id,created,status,record_json FROM remote_calls ORDER BY id",
        "SELECT id,event_json FROM audit ORDER BY id",
        "SELECT id,record_json FROM support_cases ORDER BY id",
    ];
    let mut auth = Connection::open(&ap).unwrap();
    let mut relay = Connection::open(&rp).unwrap();
    let before_auth = snapshots(&auth, AUTH_QUERIES);
    let before_relay = snapshots(&relay, RELAY_QUERIES);
    let _prepared = prepare_auth(&mut auth, &cfg, now).unwrap();
    let exact_legacy: String = auth
        .query_row(
            "SELECT legacy_account FROM tenant_auth_migration WHERE id=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        auth.query_row("SELECT phase FROM tenant_auth_migration", [], |r| r
            .get::<_, String>(0))
            .unwrap(),
        "prepared"
    );
    assert_eq!(snapshots(&auth, AUTH_QUERIES), before_auth);
    drop(auth);
    drop(relay);
    assert!(
        AuthDb::open(&ap, &auth_id).is_err(),
        "single-owner auth binary must refuse migrated auth DB"
    );
    // Simulate crash after auth prepare. Exact configuration resumes the
    // original account, mismatch refuses before relay migration.
    let mut auth = Connection::open(&ap).unwrap();
    let mut relay = Connection::open(&rp).unwrap();
    let wrong = LegacyConfig {
        relay_identity: &[99; 32],
        ..cfg
    };
    assert!(prepare_auth(&mut auth, &wrong, now).is_err());
    let prepared = prepare_auth(&mut auth, &cfg, now).unwrap();
    let _marker = migrate_relay(&mut relay, &prepared, &cfg).unwrap();
    assert_eq!(snapshots(&relay, RELAY_QUERIES), before_relay);
    drop(auth);
    drop(relay);
    assert!(
        Db::open_bound(&rp, &relay_id).is_err(),
        "single-owner relay binary must refuse migrated relay DB"
    );
    // Simulate another crash after relay marker before auth ready.
    let mut auth = Connection::open(&ap).unwrap();
    let mut relay = Connection::open(&rp).unwrap();
    let prepared = prepare_auth(&mut auth, &cfg, now).unwrap();
    let marker = migrate_relay(&mut relay, &prepared, &cfg).unwrap();
    let ready = finish_auth(&mut auth, &relay, &prepared, &marker, &cfg).unwrap();
    assert_eq!(ready.legacy_account().db(), exact_legacy);
    assert_eq!(snapshots(&auth, AUTH_QUERIES), before_auth);
    assert_eq!(snapshots(&relay, RELAY_QUERIES), before_relay);
    let a = legacy_browser(&auth, &ready, &old_cookie, now + 1)
        .unwrap()
        .unwrap();
    assert_eq!(a.account_id(), ready.legacy_account());
    assert!(
        legacy_browser(&auth, &ready, &stale_cookie, now + 1)
            .unwrap()
            .is_none()
    );
    let a_mcp = mcp_access(&auth, &ready, &a_token, now + 1)
        .unwrap()
        .unwrap();
    assert_eq!(a_mcp.account_id(), a.account_id());
    assert_eq!(a_mcp.client_id(), client);
    assert!(
        mcp_access(&auth, &ready, &a_refresh, now + 1)
            .unwrap()
            .is_none()
    );
    assert!(
        mcp_access(&auth, &ready, &a_spent, now + 1)
            .unwrap()
            .is_none()
    );
    assert!(
        mcp_access(&auth, &ready, &a_token, now + 3600)
            .unwrap()
            .is_none()
    );
    let legacy_mcp = mcp_access(&auth, &ready, &old_static_token, now + 1)
        .unwrap()
        .unwrap();
    assert_eq!(legacy_mcp.client_id(), cfg.static_client);
    assert!(!mcp_device_allowed(&relay, &ready, &legacy_mcp, a_root).unwrap());
    // Real email credential flow for second account in the same auth DB.
    // No public signup route or network; mail secret stays in fixture memory.
    let email = EmailAddress::parse("tenant-b@example.test").unwrap();
    let kdf = PasswordEngine::new().unwrap();
    let mut store = AccountStore::open(&mut auth).unwrap();
    let mail = store
        .begin_mail(&email, Purpose::Signup, now + 1)
        .unwrap()
        .unwrap();
    let proof = store
        .challenge(Purpose::Signup, mail.token(), now + 2)
        .unwrap()
        .unwrap();
    let pass = "fixture only account B strong password";
    let password = kdf.hash_new(pass.into()).await.unwrap();
    let b_id = store
        .finish_signup(proof, password, now + 2)
        .unwrap()
        .unwrap();
    let attempt = store.login_attempt(&email, now + 2).unwrap().unwrap();
    let login = kdf
        .authenticate(attempt, pass.into())
        .await
        .unwrap()
        .unwrap();
    let session = store.create_session(login, None, now + 2).unwrap().unwrap();
    drop(store);
    let b = local_browser(&mut auth, &ready, session.token(), now + 3)
        .unwrap()
        .unwrap();
    assert_eq!(b.account_id(), b_id);
    assert_ne!(b.account_id(), a.account_id());
    assert!(
        local_browser(&mut auth, &ready, &old_cookie, now + 3)
            .unwrap()
            .is_none()
    );
    assert!(
        legacy_browser(&auth, &ready, session.token(), now + 3)
            .unwrap()
            .is_none()
    );
    ensure_relay_account(&auth, &relay, &ready, &b).unwrap();
    // Synthetic issued access rows use the exact persisted format. Actual
    // future HTTP OAuth issuance/refresh/consent remains a separate gate.
    let b_token = secret();
    auth.execute("INSERT INTO auth_tokens(kind,hash,family,expires,client_id,redirect_uri,account_id,oauth_subject) VALUES(0,?1,?2,?3,?4,?5,?6,?7)",
        params![digest(&b_token).as_slice(),Uuid::new_v4().to_string(),now+3600,client,redirect,b_id.db(),canonical_subject(b_id)]).unwrap();
    let b_mcp = mcp_access(&auth, &ready, &b_token, now + 3)
        .unwrap()
        .unwrap();
    assert_eq!(b_mcp.client_id(), a_mcp.client_id());
    assert_ne!(b_mcp.account_id(), a_mcp.account_id());
    assert!(auth.execute("INSERT INTO auth_tokens(kind,hash,family,expires,client_id,redirect_uri,account_id,oauth_subject) VALUES(0,?1,?2,?3,?4,?5,?6,?7)",
        params![digest(&secret()).as_slice(),Uuid::new_v4().to_string(),now+3600,client,redirect,b_id.db(),cfg.oauth_subject]).is_err());
    let b_device = Uuid::new_v4();
    let b_binding = DeviceBinding::new(client.into(), Uuid::new_v4(), 1).unwrap();
    relay.execute("INSERT INTO devices(id,name,token_hash,revoked,account_id) VALUES(?1,'B device',?2,0,?3)",params![b_device.to_string(),digest(&secret()).as_slice(),b_id.db()]).unwrap();
    relay.execute("INSERT INTO device_bindings(device_id,client_id,grant_id,epoch,wire_pending,runtime_contract,access_mode) VALUES(?1,?2,?3,1,0,?4,?5)",params![b_device.to_string(),client,b_binding.grant_id().to_string(),b_binding.runtime_contract(),b_binding.access_mode().as_str()]).unwrap();
    relay
        .execute(
            "INSERT INTO device_platforms(device_id,platform) VALUES(?1,'linux')",
            [b_device.to_string()],
        )
        .unwrap();
    let b_call_id = Uuid::new_v4();
    let mut b_call = RecordedCall::new(b_call_id, b_device, "read_file".into());
    b_call.binding_stamp = Some(b_binding.stamp());
    b_call.status = "completed".into();
    b_call.result = Some(json!({"content":[{"type":"text","text":"tenant B result"}]}));
    relay.execute("INSERT INTO remote_calls(id,created,status,record_json,account_id,device_id) VALUES(?1,?2,?3,?4,?5,?6)",params![b_call_id.to_string(),b_call.created,b_call.status,serde_json::to_string(&b_call).unwrap(),b_id.db(),b_device.to_string()]).unwrap();
    let b_case = Case {
        id: Uuid::new_v4(),
        kind: "question".into(),
        query: "tenant B private case".into(),
        viewed: vec![],
        outcome: None,
    };
    relay
        .execute(
            "INSERT INTO support_cases(id,record_json,account_id) VALUES(?1,?2,?3)",
            params![
                b_case.id.to_string(),
                serde_json::to_string(&b_case).unwrap(),
                b_id.db()
            ],
        )
        .unwrap();
    relay
        .execute(
            "INSERT INTO audit(event_json,account_id) VALUES(?1,?2)",
            params![event(b_device, "online"), b_id.db()],
        )
        .unwrap();
    let a_rows = mcp_devices(&relay, &ready, &a_mcp).unwrap();
    let b_rows = mcp_devices(&relay, &ready, &b_mcp).unwrap();
    assert_eq!(a_rows.len(), 3);
    assert_eq!(b_rows.len(), 1);
    assert_eq!(b_rows[0].id, b_device);
    assert!(a_rows.iter().any(|r| r.id == a_root
        && r.mode.as_deref() == Some("full_linux_root_v1")
        && r.platform.as_deref() == Some("linux")));
    assert!(
        a_rows
            .iter()
            .any(|r| r.id == a_normal && r.platform.as_deref() == Some("windows"))
    );
    assert!(a_rows.iter().all(|r| r.id != b_device && r.id != revoked));
    assert_eq!(browser_devices(&relay, &ready, &a).unwrap().len(), 3);
    assert_eq!(browser_devices(&relay, &ready, &b).unwrap().len(), 1);
    assert!(!mcp_device_allowed(&relay, &ready, &a_mcp, b_device).unwrap());
    assert!(!mcp_device_allowed(&relay, &ready, &b_mcp, a_root).unwrap());
    assert!(!mcp_device_allowed(&relay, &ready, &b_mcp, Uuid::new_v4()).unwrap());
    assert!(
        mcp_call(&relay, &ready, &a_mcp, a_call_id)
            .unwrap()
            .is_some()
    );
    assert!(
        mcp_call(&relay, &ready, &a_mcp, stale_call_id)
            .unwrap()
            .is_none()
    );
    assert!(
        mcp_call(&relay, &ready, &b_mcp, b_call_id)
            .unwrap()
            .is_some()
    );
    assert!(
        mcp_call(&relay, &ready, &a_mcp, b_call_id)
            .unwrap()
            .is_none()
    );
    assert!(
        mcp_call(&relay, &ready, &b_mcp, a_call_id)
            .unwrap()
            .is_none()
    );
    assert!(
        mcp_call(&relay, &ready, &b_mcp, Uuid::new_v4())
            .unwrap()
            .is_none()
    );
    assert!(
        mcp_support_case(&relay, &ready, &a_mcp, a_support_id)
            .unwrap()
            .is_some()
    );
    assert!(
        mcp_support_case(&relay, &ready, &b_mcp, b_case.id)
            .unwrap()
            .is_some()
    );
    assert!(
        mcp_support_case(&relay, &ready, &b_mcp, a_support_id)
            .unwrap()
            .is_none()
    );
    assert!(
        mcp_support_case(&relay, &ready, &a_mcp, b_case.id)
            .unwrap()
            .is_none()
    );
    assert!(
        !browser_audit(&relay, &ready, &a)
            .unwrap()
            .iter()
            .any(|s| s.contains(&b_device.to_string()))
    );
    assert!(
        browser_audit(&relay, &ready, &b)
            .unwrap()
            .iter()
            .all(|s| s.contains(&b_device.to_string()))
    );
    assert!(!browser_revoke(&relay, &ready, &b, a_root, now + 4).unwrap());
    assert!(!browser_revoke(&relay, &ready, &a, b_device, now + 4).unwrap());
    assert!(
        relay
            .execute(
                "UPDATE devices SET account_id=?1 WHERE id=?2",
                params![b_id.db(), a_root.to_string()]
            )
            .is_err()
    );
    assert!(
        relay
            .execute(
                "INSERT INTO devices(id,name,token_hash,revoked) VALUES(?1,'unowned',?2,0)",
                params![Uuid::new_v4().to_string(), digest(&secret()).as_slice()]
            )
            .is_err()
    );
    assert!(relay.execute("INSERT INTO remote_calls(id,created,status,record_json,account_id,device_id) VALUES(?1,?2,?3,?4,?5,?6)",params![Uuid::new_v4().to_string(),b_call.created,b_call.status,serde_json::to_string(&b_call).unwrap(),a.account_id().db(),b_device.to_string()]).is_err());
    assert!(browser_revoke(&relay, &ready, &b, b_device, now + 4).unwrap());
    assert!(mcp_devices(&relay, &ready, &b_mcp).unwrap().is_empty());
    assert_eq!(mcp_devices(&relay, &ready, &a_mcp).unwrap().len(), 3);
    println!(
        "TENANT_ACTUAL exact old auth tokens/redirects/cookies/root/platform/calls/audit/support bytes preserved; two marker crashes resumed; old auth and relay open refused; two real local/legacy principals same client isolated list/call/support/audit/revoke; mismatched writes denied"
    );
}

#[tokio::test]
async fn actual_locked_tenant_stores_scope_every_mutation_and_reset() {
    let td = std::env::temp_dir().join(format!("aic-locked-tenant-{}", Uuid::new_v4()));
    std::fs::DirBuilder::new().mode(0o700).create(&td).unwrap();
    let td = Temp(td);
    let ap = td.0.join("auth.sqlite");
    let rp = td.0.join("relay.sqlite");
    let ai = [44u8; 32];
    let ri = [55u8; 32];
    let sb = [66u8; 32];
    let cfg = LegacyConfig {
        auth_identity: &ai,
        relay_identity: &ri,
        session_binding: &sb,
        oidc_issuer: "https://fixture.invalid",
        oidc_subject: "old-sub",
        oauth_subject: "old-sub",
        static_client: "shared-client",
        static_redirect: "http://127.0.0.1:9998/cb",
    };
    let now = 2_000_000_000i64;
    let a_token = secret();
    let a_cookie = secret();
    let a_csrf = secret();
    let a_device = Uuid::new_v4();
    let a_device_token = digest(&secret());
    let a_call = RecordedCall::new(Uuid::new_v4(), a_device, "read_file".into());
    let a_case = Case {
        id: Uuid::new_v4(),
        kind: "question".into(),
        query: "private A".into(),
        viewed: vec![],
        outcome: None,
    };
    {
        let mut db = AuthDb::open(&ap, &ai).unwrap();
        db.save(&[SavedToken {
            kind: 0,
            hash: digest(&a_token),
            family: Uuid::new_v4(),
            expires: now + 600,
            client_id: None,
            redirect: None,
        }])
        .unwrap();
        assert!(
            db.insert_browser_session(
                &digest(&a_cookie),
                &sb,
                &a_csrf,
                None,
                now,
                now + 604800,
                64
            )
            .unwrap()
        );
        let db = Db::open_bound(&rp, &ri).unwrap();
        db.upsert(a_device, "legacy A", &a_device_token, false)
            .unwrap();
        db.save_device_platform(a_device, &a_device_token, DevicePlatform::Windows)
            .unwrap();
        db.save_call(&a_call).unwrap();
        db.save_support_case(&a_case).unwrap();
        db.append_audit(&event(a_device, "A")).unwrap();
    }
    // Actual private locks held; crash/resume after each partial marker.
    {
        let (auth, _) = AuthDb::open_tenant_prepare(&ap, &cfg, now).unwrap();
        assert!(
            auth.tenant_ready().is_none()
                && auth.load(64).is_err()
                && auth.load_tenant(64).is_err()
        );
        assert!(AuthDb::open(&ap, &ai).is_err());
    }
    {
        let (auth, prepared) = AuthDb::open_tenant_prepare(&ap, &cfg, now).unwrap();
        let (relay, _) = Db::open_tenant_prepare(&rp, &prepared, &cfg).unwrap();
        assert!(
            relay.tenant_ready().is_none()
                && relay.tenant_devices().is_err()
                && relay.devices().is_err()
        );
        assert!(Db::open_bound(&rp, &ri).is_err());
        drop(auth);
        drop(relay);
    }
    let (mut auth, prepared) = AuthDb::open_tenant_prepare(&ap, &cfg, now).unwrap();
    let (mut relay, marker) = Db::open_tenant_prepare(&rp, &prepared, &cfg).unwrap();
    let ready = auth
        .finish_tenant(&relay, &prepared, &marker, &cfg)
        .unwrap();
    relay.set_tenant_ready(&ready).unwrap();
    let aid = ready.legacy_account();
    assert_eq!(
        auth.resolve_oidc_account(cfg.oidc_issuer, cfg.oidc_subject)
            .unwrap(),
        Some(aid)
    );
    assert_eq!(
        auth.resolve_oauth_subject(cfg.oauth_subject).unwrap(),
        Some(aid)
    );
    assert_eq!(
        auth.browser_principal(&a_cookie, now + 1)
            .unwrap()
            .unwrap()
            .csrf(),
        a_csrf
    );
    let mut rows = auth.load_tenant(64).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].account_id, aid);
    assert_eq!(rows[0].oauth_subject, cfg.oauth_subject);
    assert_eq!(rows[0].token.client_id.as_deref(), Some(cfg.static_client));
    assert_eq!(rows[0].token.redirect.as_deref(), Some(cfg.static_redirect));
    assert!(
        auth.load(64).is_err()
            && relay.calls().is_err()
            && relay
                .upsert(a_device, "no", &a_device_token, false)
                .is_err()
    );
    println!(
        "PASS locked marker crash recovery and exact old subject/token/cookie; legacy APIs deny"
    );
    // Actual email account proof; network never called.
    let email = EmailAddress::parse("second-tenant@example.test").unwrap();
    let passphrase = "test account B strong local passphrase";
    let kdf = PasswordEngine::new().unwrap();
    let mail = auth
        .with_accounts(|store| store.begin_mail(&email, Purpose::Signup, now + 1))
        .unwrap()
        .unwrap();
    let proof = auth
        .with_accounts(|store| store.challenge(Purpose::Signup, mail.token(), now + 2))
        .unwrap()
        .unwrap();
    let phc = kdf.hash_new(passphrase.into()).await.unwrap();
    let bid = auth
        .with_accounts(|store| store.finish_signup(proof, phc, now + 2))
        .unwrap()
        .unwrap();
    let attempt = auth
        .with_accounts(|store| store.login_attempt(&email, now + 2))
        .unwrap()
        .unwrap();
    let login = kdf
        .authenticate(attempt, passphrase.into())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(login.account(), bid);
    assert!(
        auth.with_accounts(|store| store.verify_login_proof(&login))
            .unwrap()
    );
    let session = auth
        .with_accounts(|store| store.create_session(login, None, now + 2))
        .unwrap()
        .unwrap();
    let b_principal = auth
        .browser_principal(session.token(), now + 3)
        .unwrap()
        .unwrap();
    assert!(b_principal.is_local() && b_principal.account_id() == bid);
    assert_ne!(aid, bid);
    assert!(
        !auth
            .link_oidc_account(&b_principal, cfg.oidc_issuer, cfg.oidc_subject)
            .unwrap()
    );
    assert!(
        auth.resolve_oidc_account(cfg.oidc_issuer, "new-signed-sub")
            .unwrap()
            .is_none()
    );
    assert!(
        auth.link_oidc_account(&b_principal, cfg.oidc_issuer, "new-signed-sub")
            .unwrap()
    );
    assert!(
        !auth
            .link_oidc_account(&b_principal, cfg.oidc_issuer, "another-sub")
            .unwrap()
    );
    assert!(
        auth.link_oidc_account(&b_principal, "https://wrong.invalid", "new-sub")
            .is_err()
    );
    assert_eq!(
        auth.resolve_oidc_account(cfg.oidc_issuer, "new-signed-sub")
            .unwrap(),
        Some(bid)
    );
    let b_cookie = secret();
    let b_csrf = secret();
    assert!(
        auth.insert_tenant_browser_session(
            bid,
            &digest(&b_cookie),
            &sb,
            &b_csrf,
            Some(digest(&a_cookie)),
            now + 3,
            now + 3 + 604800,
            64
        )
        .unwrap()
    );
    assert_eq!(
        auth.browser_principal(&a_cookie, now + 4)
            .unwrap()
            .unwrap()
            .account_id(),
        aid
    );
    assert_eq!(
        auth.browser_principal(&b_cookie, now + 4)
            .unwrap()
            .unwrap()
            .account_id(),
        bid
    );
    assert!(
        !auth
            .revoke_tenant_browser_session(bid, &digest(&a_cookie), &sb, &a_csrf, now + 4)
            .unwrap()
    );
    assert!(
        auth.prune_tenant_browser_sessions(&[99u8; 32], now + 4, 64)
            .is_err()
    );
    assert!(auth.prune_tenant_browser_sessions(&sb, now + 4, 64).is_ok());
    println!(
        "PASS local sessions, explicit nonmerging identity link, Google cookie scope+rotation"
    );
    let bsubject = auth.ensure_oauth_subject(bid).unwrap();
    let bfamily = Uuid::new_v4();
    let b_access = secret();
    rows.push(TenantSavedToken {
        token: SavedToken {
            kind: 0,
            hash: digest(&b_access),
            family: bfamily,
            expires: now + 600,
            client_id: Some(cfg.static_client.into()),
            redirect: Some(cfg.static_redirect.into()),
        },
        account_id: bid,
        oauth_subject: bsubject.clone(),
    });
    auth.save_tenant(&rows).unwrap();
    let apx = auth
        .verified_mcp_principal(cfg.oauth_subject, cfg.static_client)
        .unwrap()
        .unwrap();
    let bpx = auth
        .verified_mcp_principal(&bsubject, cfg.static_client)
        .unwrap()
        .unwrap();
    assert_eq!(apx.client_id(), bpx.client_id());
    assert_ne!(apx.account_id(), bpx.account_id());
    // Adversarial family mismatch must roll back full snapshot unchanged.
    rows[1].token.family = rows[0].token.family;
    assert!(auth.save_tenant(&rows).is_err());
    assert_eq!(auth.load_tenant(64).unwrap().len(), 2);
    rows[1].token.family = bfamily;
    rows[1].oauth_subject = cfg.oauth_subject.into();
    assert!(auth.save_tenant(&rows).is_err());
    assert_eq!(auth.load_tenant(64).unwrap().len(), 2);
    rows[1].oauth_subject = bsubject.clone();
    println!(
        "PASS same-client independent OAuth family/store isolation and alias mismatch rollback"
    );
    relay.ensure_tenant_account(bid).unwrap();
    let bd = Uuid::new_v4();
    let bhash = digest(&secret());
    let bind = DeviceBinding::new_mode(
        cfg.static_client.into(),
        Uuid::new_v4(),
        1,
        AccessMode::FullLinuxRootV1,
    )
    .unwrap();
    relay
        .tenant_insert_full_pending(bid, bd, "B root", &bhash, &bind, &event(bd, "B"))
        .unwrap();
    assert!(
        relay
            .tenant_insert_device(aid, bd, "wrong owner", &digest(&secret()), "{}")
            .is_err()
    );
    assert!(
        !relay
            .tenant_save_device_platform(aid, bd, &bhash, DevicePlatform::Linux)
            .unwrap()
    );
    assert!(
        relay
            .tenant_save_device_platform(bid, bd, &bhash, DevicePlatform::Linux)
            .unwrap()
    );
    assert!(
        relay
            .tenant_activate_full_runtime(aid, bd, &bhash, &bind, "{}")
            .is_err()
    );
    relay
        .tenant_activate_full_runtime(bid, bd, &bhash, &bind, &event(bd, "B active"))
        .unwrap();
    assert_eq!(relay.tenant_device_revoked(aid, bd, &bhash).unwrap(), None);
    assert_eq!(
        relay.tenant_device_revoked(bid, bd, &bhash).unwrap(),
        Some(false)
    );
    let b_call = RecordedCall::new(Uuid::new_v4(), bd, "read_file".into());
    relay.tenant_save_call(bid, &b_call).unwrap();
    assert!(relay.tenant_save_call(aid, &b_call).is_err());
    relay.tenant_delete_call(aid, b_call.id).unwrap();
    assert!(
        relay
            .tenant_calls()
            .unwrap()
            .iter()
            .any(|(owner, c)| *owner == bid && c.id == b_call.id)
    );
    let b_case = Case {
        id: Uuid::new_v4(),
        kind: "question".into(),
        query: "private B".into(),
        viewed: vec![],
        outcome: None,
    };
    relay.tenant_save_support_case(bid, &b_case).unwrap();
    assert!(relay.tenant_save_support_case(aid, &b_case).is_err());
    assert!(
        !relay
            .tenant_recent_audit(aid)
            .unwrap()
            .iter()
            .any(|v| v.contains(&bd.to_string()))
    );
    assert!(!relay.tenant_revoke_owner(aid, bd, "{}").unwrap());
    assert!(relay.tenant_revoke_self(aid, bd, &bhash, "{}").is_err());
    assert!(
        relay
            .tenant_revoke_self(bid, bd, &bhash, &event(bd, "B self revoked"))
            .unwrap()
    );
    assert!(!relay.tenant_revoke_self(bid, bd, &bhash, "{}").unwrap());
    assert_eq!(
        relay
            .tenant_device_revoked(aid, a_device, &a_device_token)
            .unwrap(),
        Some(false)
    );
    assert!(
        relay
            .tenant_devices()
            .unwrap()
            .iter()
            .any(|(owner, d)| *owner == aid
                && d.id == a_device
                && d.platform == Some(DevicePlatform::Windows))
    );
    assert!(
        relay
            .tenant_devices()
            .unwrap()
            .iter()
            .any(|(owner, d)| *owner == bid
                && d.id == bd
                && d.revoked
                && d.binding.as_ref().unwrap().access_mode() == AccessMode::FullLinuxRootV1)
    );
    assert_eq!(relay.tenant_accounts().unwrap().len(), 2);
    println!(
        "PASS actual device root/platform/activation/status/revoke, calls/audit/support all owner-scoped"
    );
    // Actual B password reset removes only B cookie and OAuth authorization
    // rows in the same SQLite transaction; issuer live memory purge separate.
    let reset = auth
        .with_accounts(|store| store.begin_mail(&email, Purpose::Reset, now + 10))
        .unwrap()
        .unwrap();
    let proof = auth
        .with_accounts(|store| store.challenge(Purpose::Reset, reset.token(), now + 11))
        .unwrap()
        .unwrap();
    let phc = kdf
        .hash_new("fixture account B changed strong passphrase".into())
        .await
        .unwrap();
    assert_eq!(
        auth.finish_account_reset(proof, phc, now + 11).unwrap(),
        Some(bid)
    );
    assert!(
        auth.browser_principal(session.token(), now + 12)
            .unwrap()
            .is_none()
    );
    assert!(
        auth.browser_principal(&b_cookie, now + 12)
            .unwrap()
            .is_none()
    );
    assert!(
        auth.browser_principal(&a_cookie, now + 12)
            .unwrap()
            .is_some()
    );
    let rows = auth.load_tenant(64).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].account_id, aid);
    drop(auth);
    drop(relay);
    assert!(AuthDb::open(&ap, &ai).is_err() && Db::open_bound(&rp, &ri).is_err());
    let (mut auth, prepared) = AuthDb::open_tenant_prepare(&ap, &cfg, now + 13).unwrap();
    let (mut relay, marker) = Db::open_tenant_prepare(&rp, &prepared, &cfg).unwrap();
    let ready = auth
        .finish_tenant(&relay, &prepared, &marker, &cfg)
        .unwrap();
    relay.set_tenant_ready(&ready).unwrap();
    assert_eq!(ready.legacy_account(), aid);
    assert_eq!(
        auth.resolve_oidc_account(cfg.oidc_issuer, "new-signed-sub")
            .unwrap(),
        Some(bid)
    );
    assert!(
        auth.browser_principal(&a_cookie, now + 13)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        relay.tenant_device_revoked(bid, bd, &bhash).unwrap(),
        Some(true)
    );
    println!(
        "PASS transactional account-local reset and exact restart preservation; old binary downgrade refused"
    );
}
