//! Actual isolated Windows OS-user resolver proof. No Executor or relay activation.
#[cfg(not(windows))]
fn main() { panic!("Windows-only disposable fixture"); }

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
#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    use anyhow::{Context, ensure};
    use platform::OsUserPathContext;
    use OsUserPathIntent::{Target, Entry};
    use std::{fs, io::Read, path::{Path, PathBuf}};

    let base=PathBuf::from(std::env::args_os().nth(1).context("fixture")?);
    ensure!(base.is_absolute() && base.file_name().and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("aic-os-user-")));
    let primary=base.join("primary");
    let secondary=base.join("secondary");
    let home=base.join("home");
    let private=primary.join("private");
    fs::create_dir(&private)?;
    fs::write(private.join("secret.txt"),b"PRIVATE SYNTHETIC ONLY")?;
    let hardlink=secondary.join("private-alias.txt");
    fs::hard_link(private.join("secret.txt"),&hardlink)?;
    let context=OsUserPathContext::new(&primary,&home,&[private.clone()])?;
    ensure!(context.cwd()==fs::canonicalize(&primary)?&&context.home()==fs::canonicalize(&home)?);
    // No process cwd mutation: the request anchor stays immutable even if
    // the caller process currently works elsewhere.
    let original_cwd=std::env::current_dir()?;
    let sibling=secondary.join("sentinel.txt").to_string_lossy().into_owned();
    let cases=[
        (primary.join("sentinel.txt").to_string_lossy().into_owned(),"PRIMARY"),
        (sibling.clone(),"SECONDARY"),
        ("..\\secondary\\sentinel.txt".into(),"SECONDARY"),
        (sibling[2..].to_owned(),"SECONDARY"),
        (format!("\\\\?\\{sibling}"),"SECONDARY"),
        ("~/sentinel.txt".into(),"SYNTHETIC HOME"),
        ("~\\sentinel.txt".into(),"LITERAL TILDE"),
        (primary.join("junction").join("sentinel.txt").to_string_lossy().into_owned(),"SECONDARY"),
    ];
    for (request,expected) in cases {
        let resolved=context.resolve(Path::new(&request),Target)?;
        context.revalidate(&resolved)?;
        let mut data=String::new();
        resolved.parent.open(&resolved.relative)?.read_to_string(&mut data)?;
        context.revalidate(&resolved)?;
        ensure!(data==expected);
        println!("PASS resolved actual read {request}");
    }
    ensure!(std::env::current_dir()?==original_cwd);
    let list=context.resolve(Path::new("../secondary"),Target)?;
    context.revalidate(&list)?;
    ensure!(list.parent.read_dir(&list.relative)?.any(|entry|entry.is_ok_and(|e|e.file_name()=="sentinel.txt")));
    context.revalidate(&list)?;
    println!("PASS resolved sibling list");
    for path in [
        base.join("denied").join("sentinel.txt"),
        base.join("denied"),
        primary.join("denied-junction").join("sentinel.txt"),
        private.join("secret.txt"),
        hardlink.clone(),
    ] {
        ensure!(context.resolve(&path,Target).is_err(),"unexpected authorized path {}",path.display());
        println!("PASS actual ACL/protected alias denied {}",path.display());
    }
    ensure!(context.resolve(&primary,Entry).is_err(),"protected ancestor move allowed");
    ensure!(context.resolve(&private,Entry).is_err());
    println!("PASS protected entry ancestor denied");
    for request in ["\\\\server\\share\\file","\\\\.\\NUL","\\\\?\\GLOBALROOT\\Device\\Vol","sentinel.txt:secret","NUL","COM1.txt","other. ","Z:relative"] {
        ensure!(context.resolve(Path::new(request),Target).is_err(),"unsafe unverified form {request}");
        println!("PASS unsupported form refused {request}");
    }
    let out=context.resolve(Path::new("../secondary/out.txt"),Target)?;
    ensure!(out.relative==Path::new("out.txt") && out.parent_path==fs::canonicalize(&secondary)?);
    context.revalidate(&out)?;
    let junction=context.resolve(Path::new("junction/junction-out.txt"),Target)?;
    ensure!(junction.requested==primary.join("junction/junction-out.txt")&&junction.effective==fs::canonicalize(&secondary)?.join("junction-out.txt"));
    context.revalidate(&junction)?;
    let nested=context.resolve(Path::new("../secondary/nested/deeper"),Target)?;
    ensure!(nested.relative==Path::new("nested/deeper"));
    context.revalidate(&nested)?;
    let moved_from=context.resolve(Path::new("move.txt"),Entry)?;
    let moved_to=context.resolve(Path::new("../secondary/moved.txt"),Entry)?;
    ensure!(moved_from.effective==fs::canonicalize(&primary)?.join("move.txt")&&moved_to.effective==fs::canonicalize(&secondary)?.join("moved.txt"));
    context.revalidate(&moved_from)?;
    context.revalidate(&moved_to)?;
    println!("PASS missing write/mkdir/junction and move entry targets resolved");
    let alias=primary.join("ordinary-move-alias.txt");
    fs::hard_link(primary.join("move.txt"),&alias)?;
    let ordinary_alias=context.resolve(&alias,Entry)?;
    ensure!(context.same_existing_entry(&moved_from,&ordinary_alias)?);
    ensure!(context.move_existing_entry(&moved_from,&moved_to).is_err(),"ambiguous hardlinked source unexpectedly moved");
    drop(ordinary_alias);
    fs::remove_file(&alias)?;
    context.move_existing_entry(&moved_from,&moved_to)?;
    let post=context.resolve(Path::new("../secondary/moved.txt"),Entry)?;
    ensure!(context.same_existing_entry(&moved_from,&post)? && fs::read_to_string(secondary.join("moved.txt"))?=="MOVE SENTINEL" && !primary.join("move.txt").exists());
    context.revalidate_parent(&moved_from)?;
    context.revalidate_parent(&moved_to)?;
    ensure!(context.revalidate(&moved_from).is_err() && context.revalidate(&moved_to).is_err(),"expired old leaf should not revalidate after move");
    println!("PASS post-move held parent revalidation, old leaf expectations expired");
    println!("PASS held native cross-parent no-replace move, exact source identity and bytes retained");
    let occupied_source=primary.join("occupied-source.txt");
    let occupied_target=secondary.join("occupied-target.txt");
    fs::write(&occupied_source,b"SOURCE")?;
    let source=context.resolve(&occupied_source,Entry)?;
    let target=context.resolve(&occupied_target,Entry)?;
    fs::write(&occupied_target,b"COMPETITOR")?;
    ensure!(context.move_existing_entry(&source,&target).is_err());
    ensure!(fs::read(&occupied_source)?==b"SOURCE"&&fs::read(&occupied_target)?==b"COMPETITOR");
    drop(source);drop(target);drop(post);
    println!("PASS raced occupied target refused without mutation");

    // The parent pin must stop directory rename; a changed leaf must be
    // detected by revalidate. This is not an operation-atomic mutation proof.
    let race_dir=secondary.join("race");
    fs::create_dir(&race_dir)?;
    fs::write(race_dir.join("leaf.txt"),b"ORIGINAL")?;
    let race=context.resolve(&race_dir.join("leaf.txt"),Target)?;
    ensure!(fs::rename(&race_dir,secondary.join("race-renamed")).is_err(),"held parent rename unexpectedly succeeded");
    let old=race_dir.join("leaf.txt");
    fs::rename(&old,race_dir.join("old.txt"))?;
    fs::write(&old,b"REPLACEMENT")?;
    ensure!(context.revalidate(&race).is_err(),"changed leaf accepted");
    context.revalidate_parent(&race)?;
    println!("PASS changed leaf does not invalidate unchanged held parent");
    println!("PASS held parent rename refused and replaced leaf revalidation failed");
    drop(race);drop(moved_to);drop(moved_from);drop(nested);drop(junction);drop(out);drop(list);drop(context);
    fs::remove_file(&hardlink)?;
    fs::remove_dir_all(&private)?;
    println!("PASS actual Windows OS-user resolver isolated proof");
    Ok(())
}
