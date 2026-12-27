// Compile the actual runtime files in the independent state regression harness.
#[path = "../src/agent_state.rs"]
mod agent_state;
#[path = "../src/device_config.rs"]
mod device_config;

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
use device_config::Preferences;
use std::{
    fs,
    path::{Path, PathBuf},
};

struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn fixture() -> (PathBuf, Cleanup) {
    let root = std::env::var_os("RUNNER_TEMP")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(format!("aic-synthetic-state-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&root).unwrap();
    (root.clone(), Cleanup(root))
}
fn credential() -> Credential {
    Credential {
        relay: "https://synthetic.invalid/".into(),
        device_id: uuid::Uuid::from_u128(1),
        device_token: "x".repeat(43),
    }
}
fn store(path: &Path, authorized: &Path) -> Store {
    Store::open_for_root(path, authorized).unwrap()
}

#[test]
fn actual_state_lifecycle_and_overlap() {
    let (root, _cleanup) = fixture();
    let allowed = root.join("Allowed");
    fs::create_dir(&allowed).unwrap();
    let state = root.join("Private");
    let absent_inside = allowed.join("Forbidden");
    assert!(Store::open_for_root(&absent_inside, &allowed).is_err());
    assert!(!absent_inside.exists());
    let credential = credential();
    let device = store(&state, &allowed);
    assert!(
        Store::open(&state).is_err(),
        "second store must not acquire existing lock"
    );
    assert!(device.validate_root(&state).is_err());
    assert!(device.validate_root(&root).is_err());
    #[cfg(windows)]
    {
        assert!(
            device
                .validate_root(&PathBuf::from(state.to_string_lossy().to_uppercase()))
                .is_err()
        );
        assert!(
            Store::open_for_root(
                &PathBuf::from(allowed.to_string_lossy().to_uppercase()),
                &allowed
            )
            .is_err()
        );
        assert!(Store::open(Path::new(r"\\server\share\state")).is_err());
        assert!(Store::open(Path::new(r"C:state")).is_err());
    }
    assert!(device.load(&credential.relay).unwrap().is_none());
    assert!(device.load_preferences().unwrap().is_none());
    device.save(&credential).unwrap();
    let got = device.load(&credential.relay).unwrap().unwrap();
    assert!(got == credential);
    assert!(device.load("https://another.invalid/").is_err());
    let mut prefs = Preferences::default();
    prefs.file_read_line_limit = 73;
    prefs.file_write_line_limit = 11;
    device.save_preferences(&prefs).unwrap();
    assert_eq!(device.load_preferences().unwrap(), Some(prefs));
    prefs.file_read_line_limit = 88;
    device.save_preferences(&prefs).unwrap();
    assert_eq!(device.load_preferences().unwrap(), Some(prefs));
    device.save(&credential).unwrap(); // atomically replace existing private destination
    assert!(device.load(&credential.relay).unwrap().unwrap() == credential);
    assert!(
        fs::read_dir(&state).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp"))
    );
    drop(device);
    let device = store(&state, &allowed);
    assert!(device.load(&credential.relay).unwrap().unwrap() == credential);
    assert_eq!(device.load_preferences().unwrap(), Some(prefs));
    let mut wrong = self::credential();
    wrong.device_id = uuid::Uuid::from_u128(2);
    assert!(device.remove_confirmed(&wrong).is_err());
    assert!(state.join("credential.json").exists());
    device.remove_confirmed(&credential).unwrap();
    assert!(!state.join("credential.json").exists());
    assert_eq!(device.load_preferences().unwrap(), Some(prefs));
    drop(device);
    let device = store(&state, &allowed);
    assert!(device.load(&credential.relay).unwrap().is_none());
}

#[test]
fn actual_state_refuses_links_and_substituted_receipt() {
    let (root, _cleanup) = fixture();
    let allowed = root.join("Allowed");
    fs::create_dir(&allowed).unwrap();
    let state = root.join("Private");
    let other = root.join("Other");
    let c = credential();
    let device = store(&state, &allowed);
    let replacement = store(&other, &allowed);
    replacement.save(&c).unwrap();
    drop(replacement);
    device.save(&c).unwrap();
    assert!(device.load(&c.relay).unwrap().unwrap() == c);
    let path = state.join("credential.json");
    let link = state.join("copy.link");
    fs::hard_link(&path, &link).unwrap();
    assert!(device.load(&c.relay).is_err());
    fs::remove_file(&link).unwrap();
    assert!(device.load(&c.relay).unwrap().unwrap() == c);
    let old = state.join("credential.old");
    fs::rename(&path, &old).unwrap();
    fs::rename(other.join("credential.json"), &path).unwrap();
    #[cfg(windows)]
    {
        assert!(
            device.remove_confirmed(&c).is_err(),
            "loaded identity must not delete substituted file with matching payload"
        );
        assert!(old.exists() && path.exists());
    }
    assert!(device.load(&c.relay).unwrap().unwrap() == c);
    device.remove_confirmed(&c).unwrap();
    assert!(old.exists() && !path.exists());
    #[cfg(unix)]
    std::os::unix::fs::symlink(&old, &path).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(&old, &path).unwrap();
    assert!(device.load(&c.relay).is_err());
    #[cfg(windows)]
    assert!(device.save(&c).is_err()); // refuses non-private destination
    assert!(old.exists());
}

#[cfg(windows)]
#[test]
fn actual_windows_ancestor_reparse_and_rename_refusal() {
    let (root, _cleanup) = fixture();
    let allowed = root.join("Allowed");
    let parent = root.join("Parent");
    fs::create_dir(&allowed).unwrap();
    fs::create_dir(&parent).unwrap();
    let device = store(&parent.join("Private"), &allowed);
    let renamed = root.join("Renamed");
    assert!(
        fs::rename(&parent, &renamed).is_err(),
        "held ancestor must deny rename"
    );
    drop(device);
    fs::rename(&parent, &renamed).unwrap();
    let output = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(&parent)
        .arg(&renamed)
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(Store::open_for_root(&parent.join("Private"), &allowed).is_err());
    assert!(Store::open_for_root(&root.join("Other"), &parent).is_err());
    fs::remove_dir(&parent).unwrap();
    assert!(
        store(&renamed.join("Private"), &allowed)
            .load(&credential().relay)
            .unwrap()
            .is_none()
    );
}
