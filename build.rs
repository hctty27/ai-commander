//! Embed the same selected icon in both supported native Windows executables.
fn main() {
    println!("cargo:rerun-if-changed=assets/ai-commander.ico");
    println!("cargo:rerun-if-changed=build.rs");
    let target = std::env::var("TARGET").expect("Cargo TARGET");
    if !target.ends_with("-windows-msvc")
        || std::env::var_os("CARGO_FEATURE_DEVICE_RUNTIME").is_none()
    {
        return;
    }
    #[cfg(windows)]
    windows_icon(&target);
    #[cfg(not(windows))]
    panic!("Native Windows SDK resource compiler required for Windows MSVC binaries");
}

#[cfg(windows)]
fn windows_icon(target: &str) {
    use std::{fs, path::PathBuf};
    let root = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("manifest directory"));
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("Cargo output directory"));
    fs::copy(root.join("assets/ai-commander.ico"), out.join("app.ico"))
        .expect("copy exact AI Commander icon");
    fs::write(out.join("app.rc"), b"101 ICON \"app.ico\"\r\n").expect("write icon resource");
    let rc = cc::windows_registry::find_tool(target, "rc.exe")
        .expect("Windows SDK resource compiler rc.exe required");
    let status = rc
        .to_command()
        .current_dir(&out)
        .args(["/nologo", "/fo", "app.res", "app.rc"])
        .status()
        .expect("run Windows SDK resource compiler");
    assert!(status.success(), "compile AI Commander icon resource");
    let resource = out.join("app.res");
    assert!(resource.is_file(), "compiled AI Commander resource missing");
    for bin in ["agent", "agent-tray"] {
        println!("cargo:rustc-link-arg-bin={bin}={}", resource.display());
    }
}
