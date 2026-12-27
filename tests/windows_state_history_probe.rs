// This is the real runtime History + Store source in an independent regression
// harness. All data and paths in this test are synthetic.
#[path = "../src/agent_state.rs"]
mod agent_state;
#[path = "../src/device_config.rs"]
mod device_config;
#[path = "../src/history.rs"]
mod history;

use agent_state::{Credential, Store};
// The direct state source must use the library's canonical wire types,
// while its crate-private validation helper remains private in production.
#[path = "../src/wire.rs"]
mod wire_source;
mod wire {
    pub use ai_commander::wire::{AccessGrant, FullPairPollResponse};
    pub(crate) use super::wire_source::canonical_device_secret;
}

use ai_commander::{local_policy, process};
use history::History;
use serde_json::{Value, json};
use std::{fs, path::PathBuf, sync::Arc, time::Duration};

struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn fixture() -> (PathBuf, PathBuf, Cleanup) {
    let base = std::env::var_os("RUNNER_TEMP")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(format!("aic-synthetic-history-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&base).unwrap();
    let root = base.join("Allowed");
    fs::create_dir(&root).unwrap();
    (base.join("Private"), root, Cleanup(base))
}
fn state(path: &std::path::Path, root: &std::path::Path) -> Arc<Store> {
    Arc::new(Store::open_for_root(path, root).unwrap())
}
fn rows(h: &History) -> Value {
    let result = h.call("get_recent_tool_calls", &json!({"maxResults":50}));
    serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap()
}
fn record(h: &mut History, name: &str) -> anyhow::Result<()> {
    h.record(
        name,
        &json!({"path":"synthetic.txt","token":"fake-token","nested":{"password":"fake-password"}}),
        &json!({"success":true,"api_key":"fake-api-key"}),
        Duration::from_millis(12),
    )
}

#[test]
fn actual_history_redaction_persistence_and_lock() {
    let (path, root, _cleanup) = fixture();
    let store = state(&path, &root);
    let c = Credential {
        relay: "https://synthetic.invalid/".into(),
        device_id: uuid::Uuid::from_u128(4),
        device_token: "x".repeat(43),
    };
    store.save(&c).unwrap();
    let mut h = History::open_for_store(Some(store.clone())).unwrap();
    assert_eq!(rows(&h), json!([]));
    record(&mut h, "read_file").unwrap();
    record(&mut h, "get_recent_tool_calls").unwrap();
    let all = rows(&h);
    assert_eq!(all.as_array().unwrap().len(), 1);
    assert_eq!(all[0]["tool_name"], "read_file");
    assert_eq!(all[0]["arguments"]["path"], "synthetic.txt");
    assert_eq!(all[0]["arguments"]["token"], "[redacted]");
    assert_eq!(all[0]["arguments"]["nested"]["password"], "[redacted]");
    assert_eq!(all[0]["output"]["api_key"], "[redacted]");
    assert_eq!(all[0]["duration_ms"], 12);
    assert!(
        !fs::read_to_string(store.history_file())
            .unwrap()
            .contains("fake-token")
    );
    record(&mut h, "list_directory").unwrap();
    let stats: Value = serde_json::from_str(
        h.call("get_usage_stats", &json!({}))["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(stats["totalToolCalls"], 2);
    assert_eq!(stats["byTool"]["read_file"]["success"], 1);
    assert!(store.load(&c.relay).unwrap().unwrap() == c);
    drop(store);
    #[cfg(windows)]
    assert!(
        Store::open(&path).is_err(),
        "live History retains private state lock and ancestors"
    );
    drop(h);
    let store = state(&path, &root);
    let h = History::open_for_store(Some(store.clone())).unwrap();
    assert_eq!(rows(&h).as_array().unwrap().len(), 2);
    assert!(store.load(&c.relay).unwrap().unwrap() == c);
    let mut volatile = History::open_for_store(None).unwrap();
    record(&mut volatile, "read_file").unwrap();
    assert_eq!(rows(&volatile).as_array().unwrap().len(), 1);
    assert_eq!(rows(&h).as_array().unwrap().len(), 2);
}

#[cfg(windows)]
#[test]
fn actual_native_history_rejects_untrusted_destinations_and_preserves_old_bytes() {
    use std::{
        io::Write,
        os::windows::fs::{OpenOptionsExt, symlink_file},
    };
    let (path, root, _cleanup) = fixture();
    let store = state(&path, &root);
    let mut h = History::open_for_store(Some(store.clone())).unwrap();
    record(&mut h, "read_file").unwrap();
    let history = store.history_file();
    let original = fs::read(&history).unwrap();
    let blocker = fs::OpenOptions::new()
        .read(true)
        .share_mode(1 | 2)
        .open(&history)
        .unwrap();
    assert!(record(&mut h, "list_directory").is_err());
    assert_eq!(fs::read(&history).unwrap(), original);
    assert!(
        fs::read_dir(&path).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp"))
    );
    drop(blocker);
    record(&mut h, "search").unwrap();

    let external = path.parent().unwrap().join("synthetic-sentinel");
    fs::write(&external, b"unrelated synthetic sentinel").unwrap();
    let old = path.join("history.old");
    fs::rename(&history, &old).unwrap();
    symlink_file(&external, &history).unwrap();
    assert!(History::open_for_store(Some(store.clone())).is_err());
    assert!(record(&mut h, "read_file").is_err());
    assert_eq!(
        fs::read(&external).unwrap(),
        b"unrelated synthetic sentinel"
    );
    fs::remove_file(&history).unwrap();
    fs::rename(&old, &history).unwrap();

    let alias = path.join("history.alias");
    fs::hard_link(&history, &alias).unwrap();
    assert!(History::open_for_store(Some(store.clone())).is_err());
    let saved = fs::read(&history).unwrap();
    assert!(record(&mut h, "read_file").is_err());
    assert_eq!(fs::read(&history).unwrap(), saved);
    fs::remove_file(&alias).unwrap();
    // New inherited file is not accepted as an exact protected private state file.
    fs::rename(&history, &old).unwrap();
    fs::write(&history, b"untrusted synthetic state").unwrap();
    assert!(History::open_for_store(Some(store.clone())).is_err());
    assert!(record(&mut h, "read_file").is_err());
    assert_eq!(fs::read(&history).unwrap(), b"untrusted synthetic state");
    fs::remove_file(&history).unwrap();
    fs::rename(&old, &history).unwrap();
    record(&mut h, "read_file").unwrap();
    drop(h);

    // Extend the valid private file itself, retaining its ACL. Reopen must
    // reject oversized state before reading/deserializing it.
    let mut f = fs::OpenOptions::new().append(true).open(&history).unwrap();
    f.write_all(&vec![b' '; 12 * 1024 * 1024]).unwrap();
    drop(f);
    let oversized = fs::metadata(&history).unwrap().len();
    assert!(oversized > 12 * 1024 * 1024);
    assert!(History::open_for_store(Some(store.clone())).is_err());
    assert_eq!(fs::metadata(&history).unwrap().len(), oversized);
}
