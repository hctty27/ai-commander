//! Windows ordinary UTF-8 text replacement with native exact ACL staging.
//! Verified source owner subset at creation, held stage DACL set/readback.
use super::*;
use cap_std::fs::Dir;
const GROUP_SECURITY_INFORMATION: u32 = 2;
const FULL_SD: u32 =
    OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
const WRITE_DAC_TEXT: u32 = 0x0004_0000;
const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
const UNPROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x2000_0000;
const INHERITED_ACE: u8 = 0x10;
const ACL_REVISION_INFO: u32 = 1;
const SELF_RELATIVE: u16 = 0x8000;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
        descriptor: *const c_void,
        revision: u32,
        information: u32,
        string: *mut *mut u16,
        length: *mut u32,
    ) -> i32;
    fn IsValidAcl(acl: *const c_void) -> i32;
    fn IsValidSecurityDescriptor(sd: *const c_void) -> i32;
    fn IsValidSid(sid: *const c_void) -> i32;
    fn GetLengthSid(sid: *const c_void) -> u32;
    fn SetSecurityInfo(
        handle: Handle,
        object_type: u32,
        information: u32,
        owner: *const c_void,
        group: *const c_void,
        dacl: *const c_void,
        sacl: *const c_void,
    ) -> u32;
}
#[derive(Debug, Clone, Eq, PartialEq)]
struct AceRecord {
    kind: u8,
    flags: u8,
    mask: u32,
    sid: String,
}
struct Snapshot {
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
    facts: (u32, u32, u32, u32, u32, u32, u32),
}
fn snapshot(h: &OwnedHandle) -> Result<Snapshot> {
    let meta = info(h)?;
    check(
        meta.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0
            && meta.links == 1,
        "ordinary single-link source required",
    )?;
    let mut owner = ptr::null_mut();
    let mut group = ptr::null_mut();
    let mut dacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let result = unsafe {
        GetSecurityInfo(
            h.raw(),
            SE_FILE_OBJECT,
            FULL_SD,
            &mut owner,
            &mut group,
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let allocation = LocalAllocation(sd);
    check(
        !owner.is_null() && !group.is_null() && !dacl.is_null(),
        "complete SD required",
    )?;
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
    win(unsafe {
        GetAclInformation(
            dacl,
            (&mut size as *mut AclSizeInformation).cast(),
            std::mem::size_of::<AclSizeInformation>() as u32,
            ACL_SIZE_INFORMATION_CLASS,
        )
    })?;
    check(size.ace_count <= 256, "synthetic ACL ACE bound")?;
    let mut acl_revision = 0u32;
    win(unsafe {
        GetAclInformation(
            dacl,
            (&mut acl_revision as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
            ACL_REVISION_INFO,
        )
    })?;
    let mut aces = Vec::new();
    for idx in 0..size.ace_count {
        let mut raw = ptr::null_mut();
        win(unsafe { GetAce(dacl, idx, &mut raw) })?;
        check(!raw.is_null(), "ACE pointer missing")?;
        let a = unsafe { &*raw.cast::<AccessAllowedAce>() };
        check(
            matches!(a.ace_type, 0 | 1),
            "only simple allowed/denied ACEs tested",
        )?;
        check(a.ace_size as usize >= 12, "short ACE")?;
        let sid_ptr = unsafe { ptr::addr_of!(a.sid_start).cast::<c_void>() };
        win(unsafe { IsValidSid(sid_ptr) })?;
        let sid_len = unsafe { GetLengthSid(sid_ptr) } as usize;
        check(
            a.ace_size as usize == 8 + sid_len,
            "unexpected ACE tail or layout",
        )?;
        aces.push(AceRecord {
            kind: a.ace_type,
            flags: a.ace_flags,
            mask: a.mask,
            sid: sid_string(sid_ptr)?,
        });
    }
    let mut string = ptr::null_mut();
    let mut len = 0u32;
    win(unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, FULL_SD, &mut string, &mut len)
    })?;
    let string = LocalAllocation(string.cast());
    let text = unsafe { std::slice::from_raw_parts(string.0.cast::<u16>(), len as usize) };
    let end = text.iter().position(|x| *x == 0).unwrap_or(text.len());
    let sddl = String::from_utf16(&text[..end]).map_err(|_| bad("invalid SDDL"))?;
    let i = info(h)?;
    Ok(Snapshot {
        _sd: allocation,
        dacl,
        owner,
        group,
        control,
        revision,
        acl_revision,
        aces,
        sddl,
        id: identity(h)?,
        facts: (
            i.attributes,
            i.size_high,
            i.size_low,
            i.creation.high,
            i.creation.low,
            i.write.high,
            i.write.low,
        ),
    })
}

fn verify_same(expected: &Snapshot, actual: &Snapshot, check_id: bool) -> Result<()> {
    check(expected.owner == actual.owner, "source owner changed")?;
    check(expected.group == actual.group, "source group changed")?;
    check(
        (expected.control & !SELF_RELATIVE) == (actual.control & !SELF_RELATIVE)
            && expected.revision == actual.revision
            && expected.acl_revision == actual.acl_revision,
        "source full descriptor control or ACL revision changed",
    )?;
    check(
        expected.aces == actual.aces && expected.sddl == actual.sddl,
        "source full ordered DACL descriptor changed",
    )?;
    if check_id {
        check(expected.id == actual.id, "source file identity changed")?;
        check(
            expected.facts.0 == actual.facts.0,
            "source file attributes changed",
        )?;
        check(
            (expected.facts.1, expected.facts.2) == (actual.facts.1, actual.facts.2),
            "source file size changed",
        )?;
        check(
            (expected.facts.3, expected.facts.4) == (actual.facts.3, actual.facts.4),
            "source file creation timestamp changed",
        )?;
        check(
            (expected.facts.5, expected.facts.6) == (actual.facts.5, actual.facts.6),
            "source file write timestamp changed",
        )?;
    }
    Ok(())
}
fn plain_file(h: &OwnedHandle) -> Result<()> {
    let i = info(h)?;
    check(
        i.attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) == 0
            && i.links == 1,
        "ordinary single-link file required",
    )
}
fn source_open(parent: &OwnedHandle, name: &str, share: u32) -> Result<OwnedHandle> {
    let file = relative_raw(
        parent,
        OsStr::new(name),
        GENERIC_READ | READ_CONTROL,
        share,
        false,
        None,
    )?;
    plain_file(&file)?;
    Ok(file)
}
fn descriptor_for_empty_stage(source: &Snapshot) -> Result<(LocalAllocation, AceRecord)> {
    // This fixture has one simple owner allow ACE and no deny ACE. Do not
    // approximate a more complex effective-access computation. The initial
    // protected stage has exclusively that owner mask, with inheritance off.
    check(source.owner == current_user_sid()?, "same owner required")?;
    check(
        source
            .aces
            .iter()
            .all(|a| a.kind == 0 && a.sid != "S-1-3-4"),
        "unsupported complex source DACL; require simple allow-only owner ACL",
    )?;
    let owners: Vec<_> = source
        .aces
        .iter()
        .filter(|a| a.sid == source.owner)
        .collect();
    check(
        owners.len() == 1,
        "exact one explicit/inherited owner ACE required",
    )?;
    let owner = owners[0];
    check(
        owner.flags & !INHERITED_ACE == 0,
        "owner ACE has special inheritance flags",
    )?;
    let initial = AceRecord {
        kind: 0,
        flags: 0,
        mask: owner.mask,
        sid: owner.sid.clone(),
    };
    let text = wide(OsStr::new(&format!(
        "O:{}G:{}D:P(A;;0x{:08X};;;{})",
        source.owner, source.group, owner.mask, source.owner
    )));
    let mut sd = ptr::null_mut();
    win(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            1,
            &mut sd,
            ptr::null_mut(),
        )
    })?;
    Ok((LocalAllocation(sd), initial))
}

fn staged_copy(parent: &OwnedHandle, name: &str, original: &Snapshot) -> Result<OwnedHandle> {
    let (sd, initial_ace) = descriptor_for_empty_stage(original)?;
    let stage = relative_raw(
        parent,
        OsStr::new(name),
        GENERIC_READ | GENERIC_WRITE | READ_CONTROL | WRITE_DAC_TEXT | DELETE_ACCESS,
        SHARE_READ,
        false,
        Some(&sd),
    )?;
    let result = (|| -> Result<()> {
        let initial = snapshot(&stage)?;
        check(
            initial.id != original.id
                && initial.owner == original.owner
                && initial.group == original.group
                && initial.control & SE_DACL_PROTECTED != 0
                && initial.aces == vec![initial_ace],
            "empty stage is not exact protected owner-only subset",
        )?;
        check(
            read_bytes(&stage, 1)?.is_empty(),
            "text stage not empty before ACL",
        )?;
        // A source with only the identical protected owner ACE may already
        // match completely at native creation. Avoid an unnecessary setter,
        // which can normalize descriptor control flags even on the same ACL.
        // This is the same full verification, not a fallback or weaker match.
        if verify_same(original, &initial, false).is_ok() {
            return Ok(());
        }
        let flags = DACL_SECURITY_INFORMATION
            | if original.control & SE_DACL_PROTECTED != 0 {
                PROTECTED_DACL_SECURITY_INFORMATION
            } else {
                UNPROTECTED_DACL_SECURITY_INFORMATION
            };
        check(!original.dacl.is_null(), "missing source DACL")?;
        let status = unsafe {
            SetSecurityInfo(
                stage.raw(),
                SE_FILE_OBJECT,
                flags,
                ptr::null(),
                ptr::null(),
                original.dacl,
                ptr::null(),
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let applied = snapshot(&stage)?;
        check(
            initial.id == applied.id,
            "stage identity changed while applying DACL",
        )?;
        check(
            read_bytes(&stage, 1)?.is_empty(),
            "text stage not empty after ACL",
        )?;
        verify_same(original, &applied, false)?;
        Ok(())
    })();
    if let Err(err) = result {
        dispose(&stage)?;
        return Err(io::Error::new(
            err.kind(),
            format!("empty stage ACL verification: {err}"),
        ));
    }
    Ok(stage)
}

// Normal and archive only. Read-only files must not be replaced through
// directory DELETE_CHILD rights, and encrypted/compressed/special attributes
// are not silently discarded by a replacement.
const ORDINARY_FILE_ATTRIBUTES: u32 = 0x20 | 0x80;

pub(super) fn raw_id(handle: Handle) -> Result<FileIdInfo> {
    let mut id = FileIdInfo::default();
    win(unsafe {
        GetFileInformationByHandleEx(
            handle,
            FILE_ID_INFO_CLASS,
            (&mut id as *mut FileIdInfo).cast(),
            std::mem::size_of::<FileIdInfo>() as u32,
        )
    })?;
    check(id.identifier != [0; 16], "empty authorized root identity")?;
    Ok(id)
}

pub(crate) struct WindowsTextOrigin {
    chain: DirectoryChain,
    name: String,
    file: OwnedHandle,
    record: Snapshot,
}

impl WindowsTextOrigin {
    pub(crate) fn open(root: &Path, root_cap: &Dir, relative: &Path) -> anyhow::Result<Self> {
        let (drive, root_names) = local_path(root)?;
        let mut chain = walk(drive, &root_names)?;
        check(
            identity(chain.last())? == raw_id(root_cap.as_raw_handle())?,
            "authorized root identity changed",
        )?;
        let mut names = Vec::new();
        for part in relative.components() {
            match part {
                Component::CurDir => {}
                Component::Normal(name) => {
                    component(name)?;
                    names.push(name);
                }
                _ => return Err(bad("text path outside authorized directory").into()),
            }
        }
        let name = names
            .pop()
            .ok_or_else(|| bad("text path must contain a file name"))?;
        let name = name
            .to_str()
            .ok_or_else(|| bad("text path must be UTF-8"))?
            .to_owned();
        for part in names {
            let h = relative_raw(
                chain.last(),
                part,
                GENERIC_READ | FILE_TRAVERSE,
                SHARE_READ | SHARE_WRITE,
                true,
                None,
            )?;
            plain_directory(&h)?;
            chain.push(h)?;
        }
        // Prove native write access to the existing file, not just to its
        // containing directory. Hold read/write/delete sharing restrictions
        // through verification so ordinary concurrent updates cannot race.
        let file = relative_raw(
            chain.last(),
            OsStr::new(&name),
            GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
            SHARE_READ,
            false,
            None,
        )?;
        plain_file(&file)?;
        let record = snapshot(&file)?;
        check(
            record.owner == current_user_sid()?,
            "existing text file owner differs from device user",
        )?;
        check(
            record.facts.0 & !ORDINARY_FILE_ATTRIBUTES == 0,
            "existing text file has read-only or unsupported Windows attributes",
        )?;
        Ok(Self {
            chain,
            name,
            file,
            record,
        })
    }

    pub(crate) fn sample(&self, limit: usize) -> anyhow::Result<Vec<u8>> {
        let i = info(&self.file)?;
        let n = (((i.size_high as u64) << 32) | i.size_low as u64).min(limit as u64) as usize;
        check(n <= u32::MAX as usize, "text sample exceeds native bound")?;
        win(unsafe { SetFilePointerEx(self.file.raw(), 0, ptr::null_mut(), 0) })?;
        let mut bytes = vec![0; n];
        if n != 0 {
            let mut count = 0;
            win(unsafe {
                ReadFile(
                    self.file.raw(),
                    bytes.as_mut_ptr().cast(),
                    n as u32,
                    &mut count,
                    ptr::null_mut(),
                )
            })?;
            check(count as usize == n, "short text sample read")?;
        }
        Ok(bytes)
    }

    pub(crate) fn text(&self, limit: usize) -> anyhow::Result<String> {
        Ok(String::from_utf8(read_bytes(&self.file, limit)?)?)
    }

    // Structured documents use the same stable source handle and exact ACL
    // publication protocol as ordinary text, without UTF-8 decoding or
    // opening the path a second time for their bounded parser.
    pub(crate) fn bytes(&self, limit: usize) -> anyhow::Result<Vec<u8>> {
        Ok(read_bytes(&self.file, limit)?)
    }

    pub(crate) fn len(&self) -> u64 {
        (u64::from(self.record.facts.1) << 32) | u64::from(self.record.facts.2)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.record.facts.1 == 0 && self.record.facts.2 == 0
    }

    pub(crate) fn publish(self, bytes: &[u8], limit: usize) -> anyhow::Result<()> {
        check(bytes.len() <= limit, "text file exceeds write limit")?;
        let Self {
            chain,
            name,
            file,
            record,
        } = self;
        let parent = chain.last();
        verify_same(&record, &snapshot(&file)?, true)
            .map_err(|e| anyhow::anyhow!("before staging: {e}"))?;
        let temp_name = format!(".ai-commander-{}.tmp", uuid::Uuid::new_v4());
        // A verified empty stage initially has only the source owner's
        // exact ACE mask, then the full source DACL is applied by handle.
        // If NTFS cannot reproduce the complete descriptor, staged_copy
        // disposes the still-empty stage by identity. No data is written.
        let stage = staged_copy(parent, &temp_name, &record)?;
        let mut published = false;
        let result = (|| -> anyhow::Result<()> {
            let staged_id = identity(&stage)?;
            verify_same(&record, &snapshot(&stage)?, false)
                .map_err(|e| anyhow::anyhow!("before stage write: {e}"))?;
            verify_same(&record, &snapshot(&file)?, true)
                .map_err(|e| anyhow::anyhow!("source before stage write: {e}"))?;
            write_bytes(&stage, bytes)?;
            verify_same(&record, &snapshot(&stage)?, false)
                .map_err(|e| anyhow::anyhow!("after stage write: {e}"))?;
            let named = source_open(parent, &temp_name, SHARE_READ | SHARE_WRITE | SHARE_DELETE)?;
            check(
                identity(&named)? == staged_id,
                "text stage identity changed",
            )?;
            verify_same(&record, &snapshot(&named)?, false)
                .map_err(|e| anyhow::anyhow!("named stage check: {e}"))?;
            drop(named);
            let target = source_open(parent, &name, SHARE_READ | SHARE_WRITE | SHARE_DELETE)?;
            verify_same(&record, &snapshot(&file)?, true)
                .map_err(|e| anyhow::anyhow!("held source final check: {e}"))?;
            verify_same(&record, &snapshot(&target)?, true)
                .map_err(|e| anyhow::anyhow!("named source final check: {e}"))?;
            drop(target);
            // Native ordinary rename will not replace a target with an open
            // read handle, even if it shares DELETE. Retain the anchored
            // parent and stage, release the source immediately after final
            // identity/DACL check and publish. Like the Unix path, this is
            // a final recheck, not an inode/name compare-and-swap.
            drop(file);
            rename_relative(&stage, &name, true)?;
            published = true;
            let named = source_open(parent, &name, SHARE_READ | SHARE_WRITE | SHARE_DELETE)?;
            check(
                identity(&named)? == staged_id,
                "published text stage identity changed",
            )?;
            verify_same(&record, &snapshot(&named)?, false)
                .map_err(|e| anyhow::anyhow!("published stage check: {e}"))?;
            Ok(())
        })();
        if !published {
            if let Err(cleanup) = dispose(&stage) {
                return Err(cleanup.into());
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn write_fixture(parent: &OwnedHandle, name: &str, sid: &str, bytes: &[u8]) {
        let sd = descriptor(sid, false, true).unwrap();
        let f = relative_raw(
            parent,
            OsStr::new(name),
            GENERIC_READ | GENERIC_WRITE | DELETE_ACCESS,
            SHARE_READ,
            false,
            Some(&sd),
        )
        .unwrap();
        write_bytes(&f, bytes).unwrap();
    }

    #[test]
    #[ignore = "requires disposable standard-account native CI root"]
    fn native_text_acl_handle_relative() {
        let path =
            PathBuf::from(std::env::var_os("AIC_TEXT_ACL_PROBE_ROOT").expect("synthetic CI root"));
        assert!(
            std::env::var_os("GITHUB_ACTIONS").is_some(),
            "disposable CI only"
        );
        let sid = current_user_sid().unwrap();
        let (drive, names) = local_path(&path).unwrap();
        let chain = walk(drive, &names).unwrap();
        let parent = chain.last();
        let cap = Dir::open_ambient_dir(&path, cap_std::ambient_authority()).unwrap();
        write_fixture(parent, "guarded.txt", &sid, b"old");
        let guard = WindowsTextOrigin::open(&path, &cap, Path::new("guarded.txt")).unwrap();
        assert!(std::fs::rename(path.join("guarded.txt"), path.join("unexpected.txt")).is_err());
        assert_eq!(guard.text(16).unwrap(), "old");
        guard.publish(b"updated", 16).unwrap();
        assert_eq!(std::fs::read(path.join("guarded.txt")).unwrap(), b"updated");
        println!(
            "PASS actual product guard blocked source rename and published exact ordinary text"
        );
        for n in 0..3 {
            let name = format!("race-{n}.txt");
            let moved = format!("moved-{n}.txt");
            let staged = format!("race-{n}.tmp");
            write_fixture(parent, &name, &sid, b"first");
            let old = {
                let h = source_open(parent, &name, SHARE_READ).unwrap();
                snapshot(&h).unwrap()
            };
            let temp = staged_copy(parent, &staged, &old).unwrap();
            write_bytes(&temp, b"replacement").unwrap();
            let mover = relative_raw(
                parent,
                OsStr::new(&name),
                GENERIC_READ | DELETE_ACCESS,
                SHARE_READ | SHARE_WRITE | SHARE_DELETE,
                false,
                None,
            )
            .unwrap();
            rename_relative(&mover, &moved, false).unwrap();
            drop(mover);
            write_fixture(parent, &name, &sid, b"substitute");
            let current = source_open(parent, &name, SHARE_READ).unwrap();
            assert!(verify_same(&old, &snapshot(&current).unwrap(), true).is_err());
            assert_eq!(read_bytes(&current, 16).unwrap(), b"substitute");
            drop(current);
            dispose(&temp).unwrap();
            drop(temp);
            assert!(source_open(parent, &staged, SHARE_READ).is_err());
            println!(
                "PASS same-DACL substituted ID rejected by actual product final-check predicate, unchanged target and no stage: iteration {n}"
            );
        }
    }
}
