//! Windows pipe DACL and trusted system executable directory.
use super::*;
use windows_sys::Win32::{
    Foundation::{HLOCAL, LocalFree},
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SDDL_REVISION_1,
        },
        GetTokenInformation, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    System::{
        SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW},
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

struct LocalAllocation(HLOCAL);
impl Drop for LocalAllocation {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
fn current_user_sid() -> Result<String> {
    let mut h = null_mut();
    api(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut h) },
        "OpenProcessToken",
    )?;
    let token = handle(h)?;
    let mut size = 0;
    unsafe {
        GetTokenInformation(raw(&token), TokenUser, null_mut(), 0, &mut size);
    }
    ensure!(size > 0 && size <= 65536, "unexpected token user size");
    let mut buf = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
    api(
        unsafe {
            GetTokenInformation(
                raw(&token),
                TokenUser,
                buf.as_mut_ptr().cast(),
                size,
                &mut size,
            )
        },
        "GetTokenInformation",
    )?;
    let sid: PSID = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text = null_mut();
    api(
        unsafe { ConvertSidToStringSidW(sid, &mut text) },
        "ConvertSidToStringSidW",
    )?;
    let _allocation = LocalAllocation(text.cast());
    let mut len = 0;
    // Win32 owns the NUL-terminated SID string; cap to the SDDL SID limit.
    while len < 512 && unsafe { *text.add(len) } != 0 {
        len += 1;
    }
    ensure!(len < 512, "unexpected token SID string length");
    Ok(String::from_utf16(unsafe {
        std::slice::from_raw_parts(text, len)
    })?)
}
pub(super) struct PipeAcl(LocalAllocation);
impl PipeAcl {
    pub(super) fn new() -> Result<Self> {
        // A protected DACL, current user and local system only. Do not use
        // default named-pipe DACL (which may allow other user/group reads).
        let sid = current_user_sid()?;
        let sddl = wide(format!("D:P(A;;GA;;;SY)(A;;GA;;;{sid})"))?;
        let mut descriptor = null_mut();
        api(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    null_mut(),
                )
            },
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        )?;
        Ok(Self(LocalAllocation(descriptor.cast())))
    }
    pub(super) fn attributes(&self, inherit: bool) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0.cast(),
            bInheritHandle: i32::from(inherit),
        }
    }
}
fn system_path(f: unsafe extern "system" fn(*mut u16, u32) -> u32) -> Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let mut buf = vec![0u16; 32768];
    let n = unsafe { f(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    ensure!(
        n > 0 && n < buf.len(),
        "trusted system directory unavailable"
    );
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&buf[..n])))
}
pub(super) fn trusted_system() -> Result<(PathBuf, PathBuf)> {
    Ok((
        system_path(GetWindowsDirectoryW)?,
        system_path(GetSystemDirectoryW)?,
    ))
}

/// Use only the OS-provided native system directory and the verified sibling
/// of the executable we launch. A reparse point or redirected component
/// must not silently add an alternate module discovery path.
pub(super) fn trusted_modules(win: &Path, sys: &Path, exe: &Path) -> Result<PathBuf> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    fn checked(path: &Path, directory: bool) -> Result<PathBuf> {
        let metadata = std::fs::symlink_metadata(path)
            .context("trusted Windows PowerShell system path unavailable")?;
        ensure!(
            metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
                && if directory {
                    metadata.is_dir()
                } else {
                    metadata.is_file()
                },
            "trusted Windows PowerShell system path is not an ordinary expected object"
        );
        path.canonicalize()
            .context("resolve trusted Windows PowerShell system path")
    }
    fn same(actual: &Path, expected: &Path) -> Result<()> {
        ensure!(
            actual
                .to_str()
                .zip(expected.to_str())
                .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b)),
            "trusted Windows PowerShell system path was redirected"
        );
        Ok(())
    }

    let windows = checked(win, true)?;
    let system = checked(sys, true)?;
    same(&system, &windows.join("System32"))?;
    let family_path = sys.join("WindowsPowerShell");
    let family = checked(&family_path, true)?;
    same(&family, &system.join("WindowsPowerShell"))?;
    let shell_path = family_path.join("v1.0");
    let shell = checked(&shell_path, true)?;
    same(&shell, &family.join("v1.0"))?;
    ensure!(
        exe == shell_path.join("powershell.exe"),
        "unexpected trusted Windows PowerShell executable"
    );
    same(&checked(exe, false)?, &shell.join("powershell.exe"))?;
    let modules = shell_path.join("Modules");
    same(&checked(&modules, true)?, &shell.join("Modules"))?;
    ensure!(
        modules.to_str().is_some_and(|p| !p.contains(';')),
        "trusted Windows PowerShell module path is not a single Unicode directory"
    );
    Ok(modules)
}

#[cfg(test)]
pub(super) fn verify_pipe_acl(h: &OwnedHandle) -> Result<()> {
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
        Authorization::{ConvertStringSidToSidW, GetSecurityInfo, SE_KERNEL_OBJECT},
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation,
        GetSecurityDescriptorControl, SE_DACL_PROTECTED,
    };
    let mut descriptor = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let result = unsafe {
        GetSecurityInfo(
            raw(h),
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    ensure!(result == 0, "GetSecurityInfo pipe DACL failed ({result})");
    let _descriptor = LocalAllocation(descriptor.cast());
    ensure!(!dacl.is_null(), "pipe DACL is absent");
    let mut control = 0;
    let mut revision = 0;
    api(
        unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) },
        "query actual pipe descriptor control",
    )?;
    let mut info = ACL_SIZE_INFORMATION::default();
    api(
        unsafe {
            GetAclInformation(
                dacl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                size_of_val(&info) as u32,
                AclSizeInformation,
            )
        },
        "query actual pipe ACL size",
    )?;
    ensure!(
        info.AceCount == 2,
        "unexpected actual pipe ACE count {}",
        info.AceCount
    );
    fn sid(s: &str) -> Result<LocalAllocation> {
        let mut ptr = null_mut();
        let value = wide(s)?;
        api(
            unsafe { ConvertStringSidToSidW(value.as_ptr(), &mut ptr) },
            "convert reference SID",
        )?;
        Ok(LocalAllocation(ptr.cast()))
    }
    let user = sid(&current_user_sid()?)?;
    let system = sid("S-1-5-18")?;
    let same_sid = unsafe { EqualSid(user.0.cast(), system.0.cast()) } != 0;
    let mut user_count = 0;
    let mut system_count = 0;
    for index in 0..info.AceCount {
        let mut ace = null_mut();
        api(
            unsafe { GetAce(dacl, index, &mut ace) },
            "query actual pipe ACE",
        )?;
        ensure!(!ace.is_null(), "missing actual pipe ACE");
        let ace = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
        // ACCESS_ALLOWED_ACE_TYPE=0, INHERITED_ACE=0x10. No inherited,
        // deny, callback, object or other ACE type accepted by this proof.
        ensure!(
            ace.Header.AceType == 0
                && ace.Header.AceFlags & 0x10 == 0
                && usize::from(ace.Header.AceSize) >= size_of::<ACCESS_ALLOWED_ACE>()
                && ace.Mask != 0,
            "unexpected actual pipe ACE type, flags or access mask"
        );
        let sid = (&ace.SidStart as *const u32).cast_mut().cast();
        if unsafe { EqualSid(sid, user.0.cast()) } != 0 {
            user_count += 1;
        }
        if unsafe { EqualSid(sid, system.0.cast()) } != 0 {
            system_count += 1;
        }
    }
    ensure!(
        if same_sid {
            user_count == 2 && system_count == 2
        } else {
            user_count == 1 && system_count == 1
        },
        "actual pipe ACL contains unexpected principal"
    );
    // Check the actual descriptor control, not SDDL display aliases.
    ensure!(
        control & SE_DACL_PROTECTED as u16 != 0,
        "actual pipe DACL is not protected"
    );
    println!("PASS actual pipe DACL two explicit user/system ACEs, protected control=true");
    Ok(())
}
