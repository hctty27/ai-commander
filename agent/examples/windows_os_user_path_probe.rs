//! Disposable Windows OS-native path primitive probe, NOT production authorization.
#[cfg(not(windows))]
fn main() {
    panic!("Windows-only ordinary-account CI");
}

#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    use anyhow::{Context, ensure};
    use cap_std::{
        ambient_authority,
        fs::{Dir, OpenOptions},
    };
    use serde_json::json;
    use std::{
        fs,
        io::{Read, Write},
        path::{Path, PathBuf},
    };

    // All callers in this test originate from a known random fixture.
    // A separate production policy must validate device identity/authorization,
    // protect private state and handle link/rename races. No such activation here.
    fn request(raw: &str, home: &Path) -> anyhow::Result<PathBuf> {
        let expanded = if raw == "~" {
            home.to_owned()
        } else if let Some(tail) = raw.strip_prefix("~/") {
            home.join(tail)
        } else {
            PathBuf::from(raw)
        };
        Ok(std::path::absolute(expanded)?)
    }
    fn effective(path: &Path) -> std::io::Result<PathBuf> {
        match fs::canonicalize(path) {
            Ok(found) => Ok(found),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let parent = path.parent().ok_or(error)?;
                let leaf = path.file_name().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "missing ordinary fixture leaf",
                    )
                })?;
                Ok(effective(parent)?.join(leaf))
            }
            Err(error) => Err(error),
        }
    }
    fn held_parent(path: &Path) -> anyhow::Result<(Dir, &Path)> {
        let parent = path.parent().context("no parent")?;
        let leaf = Path::new(path.file_name().context("no leaf")?);
        Ok((Dir::open_ambient_dir(parent, ambient_authority())?, leaf))
    }
    fn read(path: &Path) -> anyhow::Result<String> {
        let (dir, leaf) = held_parent(path)?;
        let mut file = dir.open(leaf)?;
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        Ok(text)
    }
    fn write(path: &Path, content: &str) -> anyhow::Result<()> {
        let (dir, leaf) = held_parent(path)?;
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        let mut file = dir.open_with(leaf, &opts)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        Ok(())
    }
    fn denied(err: &anyhow::Error) -> bool {
        err.chain()
            .filter_map(|e| e.downcast_ref::<std::io::Error>())
            .any(|e| {
                e.kind() == std::io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(5)
            })
    }
    fn emit(label: &str, requested: &str, effective: Option<&Path>, outcome: &str) {
        println!(
            "{}",
            json!({"label":label,"requested":requested,"effective":effective,"outcome":outcome})
        );
    }

    let base = PathBuf::from(std::env::args_os().nth(1).context("fixture path")?);
    ensure!(
        base.is_absolute()
            && base
                .file_name()
                .and_then(|x| x.to_str())
                .is_some_and(|x| x.starts_with("aic-os-user-"))
    );
    ensure!(
        std::env::var_os("GITHUB_ACTIONS").is_some() || std::env::var_os("RUNNER_TEMP").is_some(),
        "disposable CI only"
    );
    let primary = base.join("primary");
    let secondary = base.join("secondary");
    let home = base.join("home");
    let denied_dir = base.join("denied");
    std::env::set_current_dir(&primary)?;
    let ordinary = secondary
        .join("sentinel.txt")
        .to_str()
        .context("unicode fixture")?
        .to_owned();
    let drive_root = ordinary.get(2..).context("DOS spelling")?.to_owned();
    let extended = format!("\\\\?\\{ordinary}");
    let tests = [
        (
            "absolute primary",
            primary.join("sentinel.txt").to_string_lossy().into_owned(),
            "PRIMARY",
            primary.join("sentinel.txt"),
        ),
        (
            "absolute outside cwd",
            ordinary.clone(),
            "SECONDARY",
            secondary.join("sentinel.txt"),
        ),
        (
            "relative parent",
            "..\\secondary\\sentinel.txt".into(),
            "SECONDARY",
            secondary.join("sentinel.txt"),
        ),
        (
            "drive-root relative",
            drive_root,
            "SECONDARY",
            secondary.join("sentinel.txt"),
        ),
        (
            "extended DOS",
            extended,
            "SECONDARY",
            secondary.join("sentinel.txt"),
        ),
        (
            "tilde slash",
            "~/sentinel.txt".into(),
            "SYNTHETIC HOME",
            home.join("sentinel.txt"),
        ),
        (
            "tilde backslash literal",
            "~\\sentinel.txt".into(),
            "LITERAL TILDE",
            primary.join("~").join("sentinel.txt"),
        ),
        (
            "junction target",
            primary
                .join("junction")
                .join("sentinel.txt")
                .to_string_lossy()
                .into_owned(),
            "SECONDARY",
            secondary.join("sentinel.txt"),
        ),
    ];
    for (label, raw, expected, expected_path) in tests {
        let resolved = effective(&request(&raw, &home)?)?;
        ensure!(
            resolved == fs::canonicalize(expected_path)?,
            "{label}: effective target mismatch"
        );
        let content = read(&resolved)?;
        ensure!(content == expected, "{label}: content mismatch");
        emit(label, &raw, Some(&resolved), &content);
    }
    let raw = "../secondary";
    let directory = effective(&request(raw, &home)?)?;
    ensure!(directory == fs::canonicalize(&secondary)?);
    let cap = Dir::open_ambient_dir(&directory, ambient_authority())?;
    let names = cap
        .entries()?
        .map(|x| x.map(|e| e.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;
    ensure!(names.iter().any(|x| x == "sentinel.txt"));
    emit(
        "relative sibling list",
        raw,
        Some(&directory),
        "sentinel.txt",
    );

    for (label, path, operation) in [
        ("ACL direct read", denied_dir.join("sentinel.txt"), 0),
        ("ACL direct list", denied_dir.clone(), 1),
        ("ACL direct write", denied_dir.join("sentinel.txt"), 2),
        (
            "ACL junction read",
            primary.join("denied-junction").join("sentinel.txt"),
            0,
        ),
        (
            "ACL junction write",
            primary.join("denied-junction").join("sentinel.txt"),
            2,
        ),
    ] {
        let raw = path.to_str().context("fixture path")?;
        let attempted = (|| -> anyhow::Result<()> {
            let resolved = effective(&request(raw, &home)?)?;
            match operation {
                0 => {
                    let _ = read(&resolved)?;
                }
                1 => {
                    let cap = Dir::open_ambient_dir(&resolved, ambient_authority())?;
                    let _ = cap.entries()?.collect::<std::io::Result<Vec<_>>>()?;
                }
                _ => write(&resolved, "UNAUTHORIZED MUTATION")?,
            }
            Ok(())
        })();
        let err = attempted.expect_err("denied synthetic operation unexpectedly succeeded");
        ensure!(
            denied(&err),
            "{label}: expected actual OS ACL error, got {err:#}"
        );
        emit(label, raw, None, "OS ACL denied");
    }

    let raw = secondary.join("out.txt").to_string_lossy().into_owned();
    let target = effective(&request(&raw, &home)?)?;
    write(&target, "EXPLICIT SYNTHETIC WRITE")?;
    ensure!(fs::read_to_string(secondary.join("out.txt"))? == "EXPLICIT SYNTHETIC WRITE");
    emit(
        "sibling write",
        &raw,
        Some(&target),
        &format!("Successfully wrote to {raw} (1 lines) "),
    );

    let raw = secondary
        .join("nested")
        .join("deeper")
        .to_string_lossy()
        .into_owned();
    let target = effective(&request(&raw, &home)?)?;
    // This fixture specifically has two missing levels and an existing parent.
    let cap = Dir::open_ambient_dir(fs::canonicalize(&secondary)?, ambient_authority())?;
    cap.create_dir_all("nested/deeper")?;
    ensure!(target.is_dir());
    emit(
        "nested sibling mkdir",
        &raw,
        Some(&target),
        &format!("Successfully created directory {raw}"),
    );

    let from = effective(&primary.join("move.txt"))?;
    let to = effective(&secondary.join("moved.txt"))?;
    ensure!(
        !to.exists(),
        "probe only permits known empty synthetic destination"
    );
    let (source_dir, source_leaf) = held_parent(&from)?;
    let (target_dir, target_leaf) = held_parent(&to)?;
    source_dir.rename(source_leaf, &target_dir, target_leaf)?;
    ensure!(!from.exists() && fs::read_to_string(&to)? == "MOVE SENTINEL");
    let raw_source = primary.join("move.txt").to_string_lossy().into_owned();
    let raw_dest = secondary.join("moved.txt").to_string_lossy().into_owned();
    emit(
        "ordinary move",
        &raw_source,
        Some(&to),
        &format!("Successfully moved {raw_source} to {raw_dest}"),
    );

    let raw = primary
        .join("junction")
        .join("junction-out.txt")
        .to_string_lossy()
        .into_owned();
    let target = effective(&request(&raw, &home)?)?;
    ensure!(target == fs::canonicalize(&secondary)?.join("junction-out.txt"));
    write(&target, "JUNCTION WRITE")?;
    ensure!(fs::read_to_string(secondary.join("junction-out.txt"))? == "JUNCTION WRITE");
    // Display caller spelling, not resolved junction target; this is the
    // observed original public success text.
    emit(
        "junction write",
        &raw,
        Some(&target),
        &format!("Successfully wrote to {raw} (1 lines) "),
    );
    println!("PASS actual ordinary-account native primitives (no runtime authorization)");
    Ok(())
}
