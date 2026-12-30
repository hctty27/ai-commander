//! Test-only harness for the separate Linux path context; not an agent feature.
pub use ai_commander::local_policy;
use anyhow::{Context, Result, bail, ensure};
use cap_std::fs::Dir;
use serde_json::{Value, json};
use std::{
    ffi::CString,
    fs,
    io::{self, Read},
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    path::{Path, PathBuf},
};
#[derive(Clone, Copy, Debug)]
pub(crate) enum OsUserPathIntent {
    Target,
    Entry,
    // Match the native module's read-only traversal intent.
    TraversalEntry,
}
pub(crate) struct ResolvedOsUserPath {
    pub(crate) requested: PathBuf,
    pub(crate) effective: PathBuf,
    pub(crate) parent_path: PathBuf,
    pub(crate) parent: Dir,
    pub(crate) relative: PathBuf,
    pub(crate) guard: platform::PathGuard,
}
#[allow(dead_code)]
#[path = "../src/agent_self_protection.rs"]
mod agent_self_protection;
#[path = "../src/os_user_path_unix.rs"]
mod platform;
use platform::OsUserPathContext;
fn run(ctx: &OsUserPathContext, c: &Value) -> Result<Value> {
    let name = c["name"].as_str().context("name")?;
    let a = &c["args"];
    let arg = |k: &str| a[k].as_str().with_context(|| format!("missing {k}"));
    let p = |k: &str, intent| ctx.resolve(Path::new(arg(k)?), intent);
    use OsUserPathIntent::{Entry, Target};
    match name {
        "read_file" => {
            let x = p("path", Target)?;
            ctx.revalidate(&x)?;
            let v = x.parent.read_to_string(&x.relative)?;
            ctx.revalidate(&x)?;
            Ok(json!(v))
        }
        "write_file" => {
            let x = p("path", Target)?;
            ctx.revalidate(&x)?;
            x.parent.write(&x.relative, arg("content")?)?;
            Ok(Value::Null)
        }
        "edit_block" => {
            let x = p("file_path", Target)?;
            ctx.revalidate(&x)?;
            let old = x.parent.read_to_string(&x.relative)?;
            let needle = arg("old_string")?;
            ensure!(old.matches(needle).count() == 1, "nonunique test edit");
            ctx.revalidate(&x)?;
            x.parent
                .write(&x.relative, old.replacen(needle, arg("new_string")?, 1))?;
            Ok(Value::Null)
        }
        "get_file_info" => {
            let x = p("path", Target)?;
            ctx.revalidate(&x)?;
            let m = x.parent.metadata(&x.relative)?;
            ctx.revalidate(&x)?;
            Ok(json!({"len":m.len(),"regular":m.is_file()}))
        }
        "list_directory" => {
            let x = p("path", Target)?;
            ctx.revalidate(&x)?;
            let mut names = Vec::new();
            for e in x.parent.read_dir(&x.relative)? {
                names.push(e?.file_name().to_string_lossy().into_owned());
            }
            ctx.revalidate(&x)?;
            names.sort();
            Ok(json!(names))
        }
        "create_directory" => {
            let x = p("path", Target)?;
            ctx.revalidate(&x)?;
            x.parent.create_dir_all(&x.relative)?;
            Ok(Value::Null)
        }
        "move_file" => {
            let x = p("source", Entry)?;
            let y = p("destination", Entry)?;
            ctx.revalidate(&x)?;
            ctx.revalidate(&y)?;
            // Test-only exact Linux no-clobber rename using the held parent fds.
            // No std::fs::rename, copy fallback, or reusable mutation API.
            ensure!(
                x.relative.components().count() == 1 && y.relative.components().count() == 1,
                "test leaf required"
            );
            let a = CString::new(x.relative.as_os_str().as_bytes())?;
            let b = CString::new(y.relative.as_os_str().as_bytes())?;
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    x.parent.as_raw_fd(),
                    a.as_ptr(),
                    y.parent.as_raw_fd(),
                    b.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error().into());
            }
            Ok(Value::Null)
        }
        _ => bail!("unsupported test operation"),
    }
}
fn main() -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } != 0 && unsafe { libc::getegid() } != 0,
        "ordinary account required"
    );
    let argv: Vec<_> = std::env::args().collect();
    ensure!(argv.len() == 3, "fixture cwd/home");
    let cwd = fs::canonicalize(&argv[1])?;
    let home = fs::canonicalize(&argv[2])?;
    let base = cwd.parent().context("fixture base")?;
    ensure!(
        base.to_string_lossy()
            .starts_with("/tmp/aic-os-user-file-baseline-")
            && home.parent() == Some(base),
        "not approved synthetic fixture"
    );
    let protected = cwd.join("control");
    fs::create_dir(&protected)?;
    fs::write(protected.join("secret.txt"), "CONTROL SENTINEL")?;
    std::os::unix::fs::symlink(&protected, cwd.join("control-link"))?;
    fs::hard_link(protected.join("secret.txt"), cwd.join("control-hardlink"))?;
    let ctx = OsUserPathContext::new(&cwd, &home, &[protected.clone()])?;
    ensure!(ctx.cwd() == cwd && ctx.home() == home, "immutable cwd/home");
    use OsUserPathIntent::{Entry, Target};
    for p in [
        protected.join("secret.txt"),
        cwd.join("control-link/secret.txt"),
        cwd.join("control-hardlink"),
    ] {
        ensure!(ctx.resolve(&p, Target).is_err(), "protected target allowed");
    }
    ensure!(
        ctx.resolve(base, Entry).is_err(),
        "protected ancestor entry allowed"
    );
    ensure!(
        ctx.resolve(&cwd.join("control-hardlink"), Entry).is_err(),
        "protected hardlink entry allowed"
    );
    let x = ctx.resolve(Path::new("ordinary.txt"), Target)?;
    ensure!(
        x.requested == cwd.join("ordinary.txt")
            && x.effective == cwd.join("ordinary.txt")
            && x.parent_path == cwd
            && x.relative == Path::new("ordinary.txt"),
        "exact resolution labels"
    );
    let moved = cwd.join("ordinary-saved.txt");
    fs::rename(cwd.join("ordinary.txt"), &moved)?;
    fs::write(cwd.join("ordinary.txt"), "REPLACEMENT")?;
    ensure!(
        ctx.revalidate(&x).is_err(),
        "stale resolved identity accepted"
    );
    fs::remove_file(cwd.join("ordinary.txt"))?;
    fs::rename(moved, cwd.join("ordinary.txt"))?;
    ensure!(
        fs::read_to_string(protected.join("secret.txt"))? == "CONTROL SENTINEL",
        "protected sentinel changed"
    );
    eprintln!(
        "PASS native held path protection lexical, symlink, hardlink, ancestor and replaced leaf"
    );
    let mut s = String::new();
    io::stdin().read_to_string(&mut s)?;
    let cases: Vec<Value> = serde_json::from_str(&s)?;
    let mut out = Vec::new();
    for c in &cases {
        match run(&ctx, c) {
            Ok(v) => out.push(json!({"id":c["id"],"ok":true,"result":v})),
            Err(e) => out.push(json!({"id":c["id"],"ok":false,"error":format!("{e:#}")})),
        }
    }
    println!("{}", serde_json::to_string(&out)?);
    Ok(())
}
