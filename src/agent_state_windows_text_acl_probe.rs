//! Test-only native same-owner ACL publication using the existing verified
//! local NTFS relative-handle primitives. Not production text writer.
use super::*;

const GROUP_SECURITY_INFORMATION: u32 = 2;
const FULL_SECURITY_INFORMATION: u32 =
    OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
        descriptor: *const c_void,
        revision: u32,
        information: u32,
        string: *mut *mut u16,
        length: *mut u32,
    ) -> i32;
}

struct Snapshot {
    descriptor: LocalAllocation,
    sddl: String,
    owner: String,
    group: String,
    id: FileIdInfo,
}
fn plain_file(h: &OwnedHandle) -> Result<()> {
    let i = info(h)?;
    check(
        i.attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) == 0
            && i.links == 1,
        "plain single-link file required",
    )
}
fn snapshot(h: &OwnedHandle) -> Result<Snapshot> {
    plain_file(h)?;
    let mut owner = ptr::null_mut();
    let mut group = ptr::null_mut();
    let mut dacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let result = unsafe {
        GetSecurityInfo(
            h.raw(), SE_FILE_OBJECT, FULL_SECURITY_INFORMATION,
            &mut owner, &mut group, &mut dacl, ptr::null_mut(), &mut sd,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let descriptor = LocalAllocation(sd);
    let mut control = 0;
    let mut revision = 0;
    win(unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) })?;
    check(!owner.is_null() && !group.is_null() && !dacl.is_null()
        && control & SE_DACL_PRESENT != 0, "complete owner/group/DACL required")?;
    let owner = sid_string(owner)?;
    let group = sid_string(group)?;
    let mut text = ptr::null_mut();
    let mut len = 0;
    win(unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd, 1, FULL_SECURITY_INFORMATION, &mut text, &mut len,
        )
    })?;
    let text = LocalAllocation(text.cast());
    let raw = unsafe { std::slice::from_raw_parts(text.0.cast::<u16>(), len as usize) };
    let end = raw.iter().position(|x| *x == 0).unwrap_or(raw.len());
    let sddl = String::from_utf16(&raw[..end]).map_err(|_| bad("invalid SDDL"))?;
    Ok(Snapshot { descriptor, sddl, owner, group, id: identity(h)? })
}
fn verify_same(expected: &Snapshot, actual: &Snapshot, check_id: bool) -> Result<()> {
    check(expected.owner == actual.owner && expected.group == actual.group
        && expected.sddl == actual.sddl && (!check_id || expected.id == actual.id),
        "source identity or full DACL changed")
}
fn source_open(parent: &OwnedHandle, name: &str, share: u32) -> Result<OwnedHandle> {
    let file = relative_raw(parent, OsStr::new(name), GENERIC_READ | READ_CONTROL, share, false, None)?;
    plain_file(&file)?;
    Ok(file)
}
fn staged_copy(parent: &OwnedHandle, name: &str, original: &Snapshot) -> Result<OwnedHandle> {
    check(original.owner == current_user_sid()?, "only same owner may stage")?;
    let stage = relative_raw(parent, OsStr::new(name),
        GENERIC_READ | GENERIC_WRITE | READ_CONTROL | DELETE_ACCESS,
        SHARE_READ, false, Some(&original.descriptor))?;
    let st = snapshot(&stage)?;
    if let Err(err) = verify_same(original, &st, false) {
        let _ = dispose(&stage);
        return Err(err);
    }
    Ok(stage)
}
fn create_fixture(parent: &OwnedHandle, name: &str, sid: &str, bytes: &[u8]) -> Result<()> {
    let sd = descriptor(sid, false, true)?;
    let file = relative_raw(parent, OsStr::new(name),
        GENERIC_READ | GENERIC_WRITE | DELETE_ACCESS,
        SHARE_READ, false, Some(&sd))?;
    write_bytes(&file, bytes)
}
fn checked(ok: bool, label: &str) {
    assert!(ok, "{label}");
    println!("PASS {label}");
}
#[test]
fn native_text_acl_handle_relative() {
    let path = PathBuf::from(std::env::var_os("AIC_TEXT_ACL_PROBE_ROOT").expect("synthetic CI root"));
    assert!(std::env::var_os("GITHUB_ACTIONS").is_some(), "disposable CI only");
    let sid = current_user_sid().unwrap();
    let (drive, names) = local_path(&path).unwrap();
    let chain = walk(drive, &names).unwrap();
    let parent = chain.last();
    checked(!names.is_empty(), "fixed local NTFS root chain retained without reparse");
    create_fixture(parent, "target.txt", &sid, b"old").unwrap();
    let guard = source_open(parent, "target.txt", SHARE_READ).unwrap();
    let original = snapshot(&guard).unwrap();
    checked(original.owner == sid, "actual source owned by calling standard account");
    checked(original.sddl.contains("D:P"), "actual protected source descriptor");
    let stage = staged_copy(parent, "stage.tmp", &original).unwrap();
    let stage_before = snapshot(&stage).unwrap();
    checked(verify_same(&original, &stage_before, false).is_ok(), "complete owner/group/DACL exactly at stage creation before bytes");
    checked(original.id != stage_before.id, "stage and original distinct identities");
    write_bytes(&stage, b"new").unwrap();
    let named = source_open(parent, "stage.tmp", SHARE_READ | SHARE_WRITE | SHARE_DELETE).unwrap();
    checked(snapshot(&named).unwrap().id == stage_before.id, "actual named stage still exact held ID");
    drop(named);
    let concurrent_write = relative_raw(parent, OsStr::new("target.txt"), GENERIC_WRITE,
        SHARE_READ | SHARE_WRITE | SHARE_DELETE, false, None);
    checked(concurrent_write.is_err(), "guard denies concurrent content write");
    let concurrent_delete = relative_raw(parent, OsStr::new("target.txt"), DELETE_ACCESS,
        SHARE_READ | SHARE_WRITE | SHARE_DELETE, false, None);
    checked(concurrent_delete.is_err(), "guard denies ordinary concurrent DELETE open");
    let locked_rename = rename_relative(&stage, "target.txt", true);
    checked(locked_rename.is_err(), "ordinary native replace honors existing no-delete guard");
    checked(read_bytes(&guard, 16).unwrap() == b"old" && verify_same(&original, &snapshot(&guard).unwrap(), true).is_ok(),
        "locked replace refusal preserves target bytes/identity/DACL");
    drop(guard);
    // Reopen with share-delete only after proving the original is unchanged.
    // No POSIX/force flags; if native rename requires closure, record the
    // limitation honestly instead of bypassing any sharing constraint.
    let guard = source_open(parent, "target.txt", SHARE_READ | SHARE_DELETE).unwrap();
    checked(verify_same(&original, &snapshot(&guard).unwrap(), true).is_ok(),
        "target exact ID and DACL on share-delete guard");
    let named = source_open(parent, "target.txt", SHARE_READ | SHARE_WRITE | SHARE_DELETE).unwrap();
    checked(verify_same(&original, &snapshot(&named).unwrap(), true).is_ok(),
        "final name recheck matches original snapshot");
    drop(named);
    match rename_relative(&stage, "target.txt", true) {
        Ok(()) => {
            println!("OBSERVATION ordinary atomic replace allowed while target read handle has share-delete");
            checked(read_bytes(&guard, 16).unwrap() == b"old", "retained old object still exact bytes after replace");
        }
        Err(e) => {
            println!("OBSERVATION ordinary replace with share-delete read guard refused OS {:?}", e.raw_os_error());
            checked(verify_same(&original, &snapshot(&guard).unwrap(), true).is_ok(), "refused publication keeps original");
            drop(guard);
            // Existing Linux-style final-check boundary, not a CAS.
            let latest = source_open(parent, "target.txt", SHARE_READ).unwrap();
            checked(verify_same(&original, &snapshot(&latest).unwrap(), true).is_ok(), "last target recheck before release");
            drop(latest);
            rename_relative(&stage, "target.txt", true).unwrap();
            println!("LIMITATION ordinary replace requires releasing target handle; no inode/name CAS");
        }
    }
    let named = source_open(parent, "target.txt", SHARE_READ | SHARE_WRITE | SHARE_DELETE).unwrap();
    let published = snapshot(&named).unwrap();
    checked(published.id == stage_before.id && verify_same(&original, &published, false).is_ok()
        && read_bytes(&named, 16).unwrap() == b"new", "published exact stage ID bytes and full original DACL");
    drop(named);
    drop(stage);
    // Identity substitution before final commit must be detected. Both
    // objects created and removed under this test-only owned capability.
    create_fixture(parent, "race.txt", &sid, b"original").unwrap();
    let record = {
        let h = source_open(parent, "race.txt", SHARE_READ).unwrap();
        snapshot(&h).unwrap()
    };
    let race_stage = staged_copy(parent, "race-stage.tmp", &record).unwrap();
    write_bytes(&race_stage, b"changed").unwrap();
    let mover = relative_raw(parent, OsStr::new("race.txt"), GENERIC_READ | DELETE_ACCESS,
        SHARE_READ | SHARE_WRITE | SHARE_DELETE, false, None).unwrap();
    rename_relative(&mover, "moved-original.txt", false).unwrap();
    drop(mover);
    create_fixture(parent, "race.txt", &sid, b"other").unwrap();
    let current = source_open(parent, "race.txt", SHARE_READ).unwrap();
    checked(verify_same(&record, &snapshot(&current).unwrap(), true).is_err(), "same-DACL different-ID substitution refused before publish");
    checked(read_bytes(&current, 16).unwrap() == b"other", "substitute unchanged");
    drop(current);
    dispose(&race_stage).unwrap();
    drop(race_stage);
    checked(source_open(parent, "race-stage.tmp", SHARE_READ).is_err(), "refused stage deleted by identity");
    std::fs::hard_link(path.join("race.txt"), path.join("hardlink.txt")).unwrap();
    checked(source_open(parent, "race.txt", SHARE_READ).is_err(), "hardlinked target refused by native link count");
    std::fs::remove_file(path.join("hardlink.txt")).unwrap();
    // All remaining files belong to this isolated fixture and are deleted
    // by the real standard-user wrapper after the anchored handles close.
}
