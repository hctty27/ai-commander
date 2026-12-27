//! Actual Windows ordinary token other-owner file write proof, no runtime activation.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OsUserPathIntent { Target, Entry }
#[cfg(windows)]
#[path = "../src/os_user_path_windows.rs"]
mod platform;
#[cfg(windows)]
pub(crate) struct ResolvedOsUserPath {
    pub(crate) requested: std::path::PathBuf,
    pub(crate) effective: std::path::PathBuf,
    pub(crate) parent_path: std::path::PathBuf,
    pub(crate) parent: cap_std::fs::Dir,
    pub(crate) relative: std::path::PathBuf,
    pub(crate) guard: platform::PathGuard,
}
fn main() {}

#[cfg(windows)]
#[test]
fn actual_other_owner_write() -> anyhow::Result<()> {
    use anyhow::{Context, ensure};
    use std::{fs, path::{Path,PathBuf}};
    use platform::OsUserPathContext;
    use OsUserPathIntent::Target;
    const LIMIT:usize=1024*1024;
    let base=PathBuf::from(std::env::var_os("AIC_OS_USER_WRITE_FIXTURE").context("actual disposable fixture")?);
    ensure!(base.is_absolute()&&base.file_name().and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("aic-os-user-")));
    let primary=base.join("primary");let secondary=base.join("secondary");let home=base.join("home");
    let private=primary.join("private");
    fs::create_dir(&private)?;
    fs::write(private.join("secret.txt"),b"PRIVATE SYNTHETIC ONLY")?;
    let alias=secondary.join("private-alias.txt");
    fs::hard_link(private.join("secret.txt"),&alias)?;
    let context=OsUserPathContext::new(&primary,&home,&[private.clone()])?;
    let file=secondary.join("sentinel.txt");
    let path=context.resolve(Path::new("../secondary/sentinel.txt"),Target)?;
    let origin=context.open_existing_text(&path,LIMIT)?;
    ensure!(origin.text(LIMIT)?=="SECONDARY"&&origin.len()==9&&!origin.is_empty()&&origin.sample(3)?==b"SEC");
    // The held real file handle excludes competing ordinary writes/deletes.
    ensure!(fs::OpenOptions::new().write(true).open(&file).is_err());
    ensure!(fs::rename(&file,secondary.join("unexpected.txt")).is_err());
    origin.publish(b"OTHER OWNER UPDATED",LIMIT)?;
    context.revalidate(&path)?;
    ensure!(fs::read(&file)?==b"OTHER OWNER UPDATED");
    println!("PASS held other-owner existing file rewrite, original source inode retained");
    let junction=context.resolve(Path::new("junction/sentinel.txt"),Target)?;
    let origin=context.open_existing_text(&junction,LIMIT)?;
    let mut replacement=origin.bytes(LIMIT)?;
    replacement.extend_from_slice(b" plus");
    origin.publish(&replacement,LIMIT)?;
    context.revalidate(&junction)?;
    ensure!(fs::read(&file)?==b"OTHER OWNER UPDATED plus");
    println!("PASS held other-owner append through effective junction target");
    ensure!(context.write_existing(&path,b"INCORRECT EXPECTED",b"NOT WRITTEN",LIMIT).is_err());
    ensure!(fs::read(&file)?==b"OTHER OWNER UPDATED plus");
    println!("PASS wrong expected bytes rejected before mutation");
    // Inject synchronous failure after write_all, before final length; test
    // growing and shrinking originals. No test hook in production builds.
    for replacement in [b"X".as_slice(),b"LONGER SYNTHETIC CONTENT FOR ROLLBACK".as_slice()] {
        let origin=context.open_existing_text(&path,LIMIT)?;
        let failure=origin.publish_injected_for_probe(replacement,LIMIT).expect_err("injected write must fail");
        ensure!(failure.to_string().contains("original bytes restored on held identity"));
        ensure!(fs::read(&file)?==b"OTHER OWNER UPDATED plus");
        context.revalidate(&path)?;
    }
    println!("PASS synchronous short/grow write failure restored original exact bytes on held identity");
    ensure!(context.resolve(&base.join("denied").join("sentinel.txt"),Target).is_err());
    ensure!(context.resolve(&primary.join("denied-junction").join("sentinel.txt"),Target).is_err());
    ensure!(context.resolve(&alias,Target).is_err());
    println!("PASS actual ACL and protected hardlink refused before mutation");
    drop(path);drop(junction);drop(context);
    fs::remove_file(alias)?;
    fs::remove_dir_all(private)?;
    println!("PASS actual Windows other-owner held write and rollback proof");
    Ok(())
}
