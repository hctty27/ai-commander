//! Test-only native ACL SetSecurityInfo protocol, no production caller.
use super::*;

const GROUP_SECURITY_INFORMATION_TEST: u32 = 2;
const FULL_SD_TEST: u32 =
    OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION_TEST | DACL_SECURITY_INFORMATION;
const WRITE_DAC_TEST: u32 = 0x0004_0000;
const PROTECTED_DACL_TEST: u32 = 0x8000_0000;
const UNPROTECTED_DACL_TEST: u32 = 0x2000_0000;
const INHERITED_ACE_TEST: u8 = 0x10;
const ACL_REVISION_INFO_TEST: u32 = 1;
const SELF_RELATIVE_TEST: u16 = 0x8000;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
        descriptor: *const c_void, revision: u32, information: u32,
        string: *mut *mut u16, length: *mut u32,
    ) -> i32;
    fn IsValidAcl(acl: *const c_void) -> i32;
    fn IsValidSecurityDescriptor(sd: *const c_void) -> i32;
    fn IsValidSid(sid: *const c_void) -> i32;
    fn GetLengthSid(sid: *const c_void) -> u32;
    fn SetSecurityInfo(
        handle: Handle, object_type: u32, information: u32,
        owner: *const c_void, group: *const c_void,
        dacl: *const c_void, sacl: *const c_void,
    ) -> u32;
}
#[derive(Debug, Clone, Eq, PartialEq)]
struct AceRecord {
    kind: u8,
    flags: u8,
    mask: u32,
    sid: String,
}
struct SecurityRecord {
    _sd: LocalAllocation,
    dacl: *const c_void,
    owner: String,
    group: String,
    control: u16,
    revision: u32,
    acl_revision: u32,
    aces: Vec<AceRecord>,
    sddl: String,
    id: FileIdInfo,
}
fn read_security(h: &OwnedHandle) -> Result<SecurityRecord> {
    let meta = info(h)?;
    check(meta.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0
        && meta.links == 1, "ordinary single-link source required")?;
    let mut owner = ptr::null_mut();
    let mut group = ptr::null_mut();
    let mut dacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let result = unsafe {
        GetSecurityInfo(h.raw(), SE_FILE_OBJECT, FULL_SD_TEST,
            &mut owner, &mut group, &mut dacl, ptr::null_mut(), &mut sd)
    };
    if result != 0 { return Err(io::Error::from_raw_os_error(result as i32)); }
    let allocation = LocalAllocation(sd);
    check(!owner.is_null() && !group.is_null() && !dacl.is_null(), "complete SD required")?;
    win(unsafe { IsValidSecurityDescriptor(sd) })?;
    win(unsafe { IsValidAcl(dacl) })?;
    win(unsafe { IsValidSid(owner) })?;
    win(unsafe { IsValidSid(group) })?;
    let mut control = 0u16;
    let mut revision = 0u32;
    win(unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) })?;
    check(control & SE_DACL_PRESENT != 0, "DACL present required")?;
    let owner = sid_string(owner)?;
    let group = sid_string(group)?;
    let mut size = AclSizeInformation::default();
    win(unsafe { GetAclInformation(dacl, (&mut size as *mut AclSizeInformation).cast(),
        std::mem::size_of::<AclSizeInformation>() as u32, ACL_SIZE_INFORMATION_CLASS) })?;
    check(size.ace_count <= 256, "synthetic ACL ACE bound")?;
    let mut acl_revision = 0u32;
    win(unsafe { GetAclInformation(dacl, (&mut acl_revision as *mut u32).cast(),
        std::mem::size_of::<u32>() as u32, ACL_REVISION_INFO_TEST) })?;
    let mut aces = Vec::new();
    for idx in 0..size.ace_count {
        let mut raw = ptr::null_mut();
        win(unsafe { GetAce(dacl, idx, &mut raw) })?;
        check(!raw.is_null(), "ACE pointer missing")?;
        let a = unsafe { &*raw.cast::<AccessAllowedAce>() };
        check(matches!(a.ace_type, 0 | 1), "only simple allowed/denied ACEs tested")?;
        check(a.ace_size as usize >= 12, "short ACE")?;
        let sid_ptr = unsafe { ptr::addr_of!(a.sid_start).cast::<c_void>() };
        win(unsafe { IsValidSid(sid_ptr) })?;
        let sid_len = unsafe { GetLengthSid(sid_ptr) } as usize;
        check(a.ace_size as usize == 8 + sid_len, "unexpected ACE tail or layout")?;
        aces.push(AceRecord { kind: a.ace_type, flags: a.ace_flags,
            mask: a.mask, sid: sid_string(sid_ptr)? });
    }
    let mut string = ptr::null_mut();
    let mut len = 0u32;
    win(unsafe { ConvertSecurityDescriptorToStringSecurityDescriptorW(
        sd, 1, FULL_SD_TEST, &mut string, &mut len) })?;
    let string = LocalAllocation(string.cast());
    let text = unsafe { std::slice::from_raw_parts(string.0.cast::<u16>(), len as usize) };
    let end = text.iter().position(|x| *x == 0).unwrap_or(text.len());
    let sddl = String::from_utf16(&text[..end]).map_err(|_| bad("invalid SDDL"))?;
    Ok(SecurityRecord { _sd: allocation, dacl, owner, group, control,
        revision, acl_revision, aces, sddl, id: identity(h)? })
}

fn exact(a: &SecurityRecord, b: &SecurityRecord, check_id: bool) -> bool {
    a.owner == b.owner && a.group == b.group
        && (a.control & !SELF_RELATIVE_TEST) == (b.control & !SELF_RELATIVE_TEST)
        && a.revision == b.revision && a.acl_revision == b.acl_revision
        && a.aces == b.aces && a.sddl == b.sddl
        && (!check_id || a.id == b.id)
}

fn descriptor_for_empty_stage(source: &SecurityRecord) -> Result<(LocalAllocation, AceRecord)> {
    // This fixture has one simple owner allow ACE and no deny ACE. Do not
    // approximate a more complex effective-access computation. The initial
    // protected stage has exclusively that owner mask, with inheritance off.
    check(source.owner == current_user_sid()?, "same owner required")?;
    check(source.aces.iter().all(|a| a.kind == 0), "fixture allow-only ACL required")?;
    let owners: Vec<_> = source.aces.iter().filter(|a| a.sid == source.owner).collect();
    check(owners.len() == 1, "exact one explicit/inherited owner ACE required")?;
    let owner = owners[0];
    check(owner.flags & !INHERITED_ACE_TEST == 0, "owner ACE has special inheritance flags")?;
    let initial = AceRecord { kind: 0, flags: 0, mask: owner.mask, sid: owner.sid.clone() };
    let text = wide(OsStr::new(&format!(
        "O:{}G:{}D:P(A;;0x{:08X};;;{})",
        source.owner, source.group, owner.mask, source.owner
    )));
    let mut sd = ptr::null_mut();
    win(unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text.as_ptr(), 1, &mut sd, ptr::null_mut()) })?;
    Ok((LocalAllocation(sd), initial))
}

fn one_case(parent: &OwnedHandle, name: &str, stage_name: &str, protected: bool) -> anyhow::Result<()> {
    let source = relative_raw(parent, OsStr::new(name),
        GENERIC_READ | GENERIC_WRITE | READ_CONTROL, SHARE_READ, false, None)?;
    let old = read_security(&source)?;
    anyhow::ensure!(old.owner == current_user_sid()? && (old.control & SE_DACL_PROTECTED != 0) == protected,
        "fixture owner/protection mismatch");
    let bytes = read_bytes(&source, 128)?;
    let (sd, initial_ace) = descriptor_for_empty_stage(&old)?;
    let stage = relative_raw(parent, OsStr::new(stage_name),
        GENERIC_READ | GENERIC_WRITE | READ_CONTROL | WRITE_DAC_TEST | DELETE_ACCESS,
        SHARE_READ, false, Some(&sd))?;
    let result = (|| -> anyhow::Result<()> {
        let initial = read_security(&stage)?;
        anyhow::ensure!(initial.id != old.id && initial.owner == old.owner && initial.group == old.group
            && initial.control & SE_DACL_PROTECTED != 0 && initial.aces == vec![initial_ace],
            "empty stage not exact protected owner-only subset");
        anyhow::ensure!(read_bytes(&stage, 1)?.is_empty(), "stage was not empty before ACL");
        println!("PASS {name}: actual empty stage identity and exact owner-only protected subset, no other trustee");
        let flags = DACL_SECURITY_INFORMATION |
            if protected { PROTECTED_DACL_TEST } else { UNPROTECTED_DACL_TEST };
        let status = unsafe { SetSecurityInfo(stage.raw(), SE_FILE_OBJECT, flags,
            ptr::null(), ptr::null(), old.dacl, ptr::null()) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32).into());
        }
        let applied = read_security(&stage)?;
        println!("OBSERVATION {name}: owner_eq={} group_eq={} controls={:#06x}/{:#06x} rev_eq={} acl_rev_eq={} aces_eq={} sddl_eq={} id_eq={}",
            old.owner == applied.owner, old.group == applied.group,
            old.control & !SELF_RELATIVE_TEST, applied.control & !SELF_RELATIVE_TEST,
            old.revision == applied.revision, old.acl_revision == applied.acl_revision,
            old.aces == applied.aces, old.sddl == applied.sddl, initial.id == applied.id);
        anyhow::ensure!(initial.id == applied.id, "stage identity changed");
        anyhow::ensure!(read_bytes(&stage, 1)?.is_empty(), "stage unexpectedly contained bytes");
        anyhow::ensure!(exact(&old, &applied, false), "exact owner/group/control/DACL/ordered ACE/SDDL mismatch");
        println!("PASS {name}: exact original owner/group/control flags, ordered type/flags/masks/SIDs, ACL revision and SDDL before any contents");
        anyhow::ensure!(exact(&old, &read_security(&source)?, true)
            && read_bytes(&source, 128)? == bytes, "original source changed");
        write_bytes(&stage, b"native synthetic stage")?;
        anyhow::ensure!(read_bytes(&stage, 128)? == b"native synthetic stage"
            && exact(&old, &read_security(&stage)?, false), "stage content/ACL changed");
        anyhow::ensure!(exact(&old, &read_security(&source)?, true)
            && read_bytes(&source, 128)? == bytes, "original source changed after stage write");
        println!("PASS {name}: only verified stage populated; source exact bytes/ID/ACL unchanged");
        Ok(())
    })();
    // Never publish, even on success: this is only the stage ACL gate.
    dispose(&stage)?;
    drop(stage);
    anyhow::ensure!(relative_raw(parent, OsStr::new(stage_name), GENERIC_READ,
        SHARE_READ, false, None).is_err(), "identity-bound deleted stage remains named");
    println!("PASS {name}: stage identity disposed without publication");
    result
}

#[test]
#[ignore = "requires explicit disposable standard-user fixture"]
fn native_setsecurityinfo_acl_gate() {
    let path = PathBuf::from(std::env::var_os("AIC_TEXT_ACL_PROBE_ROOT").expect("synthetic fixture root"));
    assert!(std::env::var_os("GITHUB_ACTIONS").is_some(), "disposable CI only");
    let (drive, names) = local_path(&path).unwrap();
    let chain = walk(drive, &names).unwrap();
    let parent = chain.last();
    let protected = one_case(parent, "protected.txt", "protected-stage.tmp", true);
    let inherited = one_case(parent, "inherited.txt", "inherited-stage.tmp", false);
    let denied = relative_raw(parent, OsStr::new("denied.txt"), GENERIC_READ | READ_CONTROL,
        SHARE_READ | SHARE_WRITE | SHARE_DELETE, false, None).unwrap();
    let record = read_security(&denied).unwrap();
    let contents = read_bytes(&denied, 128).unwrap();
    let attempt = relative_raw(parent, OsStr::new("denied.txt"),
        GENERIC_READ | GENERIC_WRITE | READ_CONTROL, SHARE_READ, false, None);
    assert!(attempt.is_err(), "actual source write rights unexpectedly granted");
    assert!(exact(&record, &read_security(&denied).unwrap(), true));
    assert_eq!(read_bytes(&denied, 128).unwrap(), contents);
    println!("PASS denied actual source write access, unchanged bytes/identity/descriptor");
    if let Err(e) = &protected { println!("FAIL protected exact stage gate: {e}"); }
    if let Err(e) = &inherited { println!("FAIL inherited exact stage gate: {e}"); }
    assert!(protected.is_ok() && inherited.is_ok(), "both exact ACL gates required");
}
