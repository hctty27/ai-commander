#![cfg(feature = "device-runtime")]
//! Native synthetic runtime scope proof. No production device or network.
use ai_commander::{
    agent_state::{Credential, Store},
    local_policy::LocalPolicy,
    tools::Executor,
};
use anyhow::Result;
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Result<Self> {
        let root = std::env::temp_dir().join(format!("aic-multi-root-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root)?;
        let root = Self(root.canonicalize()?);
        for name in ["first", "second", "third", "outside"] {
            fs::create_dir(root.0.join(name))?;
        }
        Ok(root)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn text(v: &Value) -> String {
    v["content"]
        .as_array()
        .expect("content")
        .iter()
        .filter_map(|item| item["text"].as_str())
        .collect::<Vec<_>>()
        .join("\n")
}
fn assert_ok(v: Value) -> Value {
    assert_ne!(v["isError"], true, "{v}");
    v
}
fn assert_error(v: Value) {
    assert_eq!(v["isError"], true, "{v}");
}

#[test]
fn local_policy_runtime_file_scope_and_shared_config() -> Result<()> {
    let f = Fixture::new()?;
    let first = f.0.join("first");
    let second = f.0.join("second");
    let third = f.0.join("third");
    let outside = f.0.join("outside");
    let state = f.0.join("state");
    for (root, name) in [
        (&first, "FIRST"),
        (&second, "SECOND"),
        (&third, "THIRD"),
        (&outside, "OUTSIDE"),
    ] {
        fs::write(root.join("hello.txt"), format!("{name}\nnext\n"))?;
    }
    let store = Arc::new(Store::open_for_root(&state, &first)?);
    let credential = Credential {
        relay: "https://synthetic.invalid/".into(),
        device_id: uuid::Uuid::new_v4(),
        device_token: "x".repeat(43),
    };
    store.save(&credential)?;
    let policy = LocalPolicy::selected(
        vec![
            (first.clone(), false),
            (second.clone(), true),
            (third.clone(), false),
        ],
        vec![],
        vec![],
        &[state.clone()],
    )?;
    let executor = Executor::new(&first)?.with_local_policy(policy, Arc::clone(&store))?;
    let call = |name: &str, args: Value| executor.invoke(name, &args);
    let a = assert_ok(call("read_file", json!({"path":"hello.txt"})));
    assert!(text(&a).contains("FIRST"));
    assert!(!text(&a).contains("SECOND"));
    let b = assert_ok(call("read_file", json!({"path":second.join("hello.txt")})));
    assert!(text(&b).contains("SECOND"));
    let c = assert_ok(call("read_file", json!({"path":third.join("hello.txt")})));
    assert!(text(&c).contains("THIRD"));
    let listed = assert_ok(call("list_directory", json!({"path":second, "depth":1})));
    assert!(text(&listed).contains("hello.txt"));
    assert_ok(call(
        "get_file_info",
        json!({"path":third.join("hello.txt")}),
    ));
    let batch = assert_ok(call(
        "read_multiple_files",
        json!({"paths": [
            PathBuf::from("hello.txt"), second.join("hello.txt"), third.join("hello.txt"), outside.join("hello.txt")
        ]}),
    ));
    let wire = text(&batch);
    assert!(
        wire.contains("FIRST") && wire.contains("SECOND") && wire.contains("THIRD"),
        "{wire}"
    );
    assert!(
        wire.contains("Error") && !wire.contains("OUTSIDE"),
        "{wire}"
    );
    assert!(wire.find("FIRST").unwrap() < wire.find("SECOND").unwrap());
    assert!(wire.find("SECOND").unwrap() < wire.find("THIRD").unwrap());

    // Shared local configuration applies to every scope; scope policy cannot
    // be expanded via either the config tool or an ordinary file request.
    let config = assert_ok(call("get_config", json!({})));
    assert_eq!(
        config["structuredContent"]["config"]["allowedDirectories"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        config["structuredContent"]["config"]["fileRootPermissions"][1]["writable"],
        true
    );
    assert_eq!(
        config["structuredContent"]["config"]["fileRootPermissions"][0]["writable"],
        false
    );
    assert_error(call(
        "set_config_value",
        json!({"key":"allowedDirectories","value":[]}),
    ));
    assert_ok(call(
        "set_config_value",
        json!({"key":"fileReadLineLimit","value":1}),
    ));
    let b = assert_ok(call("read_file", json!({"path":second.join("hello.txt")})));
    assert!(
        text(&b).contains("SECOND") && !text(&b).contains("\nnext\n"),
        "{b}"
    );
    let first_read = assert_ok(call("read_file", json!({"path":"hello.txt"})));
    assert!(text(&first_read).contains("FIRST") && !text(&first_read).contains("\nnext\n"));

    assert_ok(call(
        "write_file",
        json!({"path":second.join("fresh.txt"),"content":"new","mode":"rewrite"}),
    ));
    assert_eq!(fs::read(second.join("fresh.txt"))?, b"new");
    assert_ok(call(
        "write_file",
        json!({"path":second.join("fresh.txt"),"content":" plus","mode":"append"}),
    ));
    assert_eq!(fs::read(second.join("fresh.txt"))?, b"new plus");
    for path in [
        first.join("denied.txt"),
        third.join("denied.txt"),
        outside.join("denied.txt"),
        state.join("credential.json"),
        second.join("document.pdf"),
        second.join("IMAGE.PNG"),
        second.join("BOOK.XLSX"),
        second.join("DOC.DOCX"),
    ] {
        assert_error(call(
            "write_file",
            json!({"path":path,"content":"bad","mode":"rewrite"}),
        ));
    }
    for root in [&first, &third, &outside] {
        assert!(!root.join("denied.txt").exists());
    }
    for name in ["document.pdf", "IMAGE.PNG", "BOOK.XLSX", "DOC.DOCX"] {
        assert!(!second.join(name).exists());
    }
    assert!(store.load(&credential.relay)?.unwrap() == credential);
    assert_error(call(
        "read_file",
        json!({"path":state.join("credential.json")}),
    ));
    assert_error(call("read_file", json!({"path":outside.join("hello.txt")})));
    assert_error(call("read_file", json!({"path":"../outside/hello.txt"})));
    assert_error(call(
        "move_file",
        json!({"source":second.join("fresh.txt"),"destination":first.join("moved.txt")}),
    ));
    assert!(second.join("fresh.txt").exists() && !first.join("moved.txt").exists());
    assert_error(call(
        "edit_block",
        json!({"file_path":second.join("fresh.txt"),"old_string":"new","new_string":"wrong"}),
    ));
    assert_eq!(fs::read(second.join("fresh.txt"))?, b"new plus");
    assert_error(call(
        "create_directory",
        json!({"path":second.join("not-supported")}),
    ));
    assert!(!second.join("not-supported").exists());
    assert_error(call(
        "start_search",
        json!({"path":second,"pattern":"hello","searchType":"files"}),
    ));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside.join("hello.txt"), second.join("outside-alias.txt"))?;
        assert_error(call(
            "read_file",
            json!({"path":second.join("outside-alias.txt")}),
        ));
        assert_error(call(
            "write_file",
            json!({"path":second.join("outside-alias.txt"),"content":"bad","mode":"rewrite"}),
        ));
        assert_eq!(fs::read(outside.join("hello.txt"))?, b"OUTSIDE\nnext\n");
    }
    executor.disconnect()?;
    drop(executor);
    // Scope is explicit process-lifetime only; restart without opt-in retains
    // exactly the existing single-root authority and the same paired credential.
    let legacy = Executor::new(&first)?.with_store(Arc::clone(&store))?;
    assert!(store.load(&credential.relay)?.unwrap() == credential);
    assert_error(legacy.invoke("read_file", &json!({"path":second.join("hello.txt")})));
    assert_ok(legacy.invoke("read_file", &json!({"path":Path::new("hello.txt")})));
    println!("PASS actual Executor shared config and local scope; no re-pair or persistent grant");
    Ok(())
}

#[test]
fn local_policy_runtime_primary_write_and_secondary_refusal() -> Result<()> {
    let f = Fixture::new()?;
    let first = f.0.join("first");
    let second = f.0.join("second");
    let state = f.0.join("state");
    fs::write(second.join("old.txt"), "old")?;
    let store = Arc::new(Store::open_for_root(&state, &first)?);
    let policy = LocalPolicy::selected(
        vec![(first.clone(), true), (second.clone(), true)],
        vec![],
        vec![],
        &[state],
    )?;
    let executor = Executor::new(&first)?.with_local_policy(policy, store)?;
    let call = |name: &str, args: Value| executor.invoke(name, &args);
    assert_ok(call(
        "write_file",
        json!({"path":"primary.txt","mode":"rewrite","content":"primary"}),
    ));
    assert_eq!(fs::read(first.join("primary.txt"))?, b"primary");
    for (name, args) in [
        (
            "move_file",
            json!({"source":second.join("old.txt"),"destination":first.join("moved.txt")}),
        ),
        (
            "edit_block",
            json!({"file_path":second.join("old.txt"),"old_string":"old","new_string":"changed"}),
        ),
        ("create_directory", json!({"path":second.join("new-dir")})),
        (
            "write_pdf",
            json!({"path":second.join("new.pdf"),"content":"text"}),
        ),
    ] {
        let response = call(name, args);
        assert_error(response);
    }
    assert_eq!(fs::read(second.join("old.txt"))?, b"old");
    assert!(
        !first.join("moved.txt").exists()
            && !second.join("new-dir").exists()
            && !second.join("new.pdf").exists()
    );
    assert_error(call("start_process", json!({"command":"echo denied"})));
    executor.disconnect()?;
    Ok(())
}
