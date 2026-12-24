//! Windows pipe DACL and trusted system executable directory.
use super::*;
use windows_sys::Win32::{
    Foundation::{LocalFree, HLOCAL},
    Security::{
        GetTokenInformation, TokenUser, TOKEN_USER, TOKEN_QUERY, PSID,
        Authorization::{ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
    },
    System::{Threading::{GetCurrentProcess, OpenProcessToken}, SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW}},
};

struct LocalAllocation(HLOCAL);
impl Drop for LocalAllocation {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0); }
    }
}
fn current_user_sid() -> Result<String> {
    let mut h = null_mut();
    api(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut h) }, "OpenProcessToken")?;
    let token = handle(h)?;
    let mut size = 0;
    unsafe { GetTokenInformation(raw(&token), TokenUser, null_mut(), 0, &mut size); }
    ensure!(size > 0 && size <= 65536, "unexpected token user size");
    let mut buf = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
    api(unsafe { GetTokenInformation(raw(&token), TokenUser, buf.as_mut_ptr().cast(), size, &mut size) }, "GetTokenInformation")?;
    let sid: PSID = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text = null_mut();
    api(unsafe { ConvertSidToStringSidW(sid, &mut text) }, "ConvertSidToStringSidW")?;
    let _allocation = LocalAllocation(text.cast());
    let mut len = 0;
    // Win32 owns the NUL-terminated SID string; cap to the SDDL SID limit.
    while len < 512 && unsafe { *text.add(len) } != 0 { len += 1; }
    ensure!(len < 512, "unexpected token SID string length");
    Ok(String::from_utf16(unsafe { std::slice::from_raw_parts(text, len) })?)
}
pub(super) struct PipeAcl(LocalAllocation);
impl PipeAcl {
    pub(super) fn new() -> Result<Self> {
        // A protected DACL, current user and local system only. Do not use
        // default named-pipe DACL (which may allow other user/group reads).
        let sid = current_user_sid()?;
        let sddl = wide(format!("D:P(A;;GA;;;SY)(A;;GA;;;{sid})"))?;
        let mut descriptor = null_mut();
        api(unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut descriptor, null_mut()) }, "ConvertStringSecurityDescriptorToSecurityDescriptorW")?;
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
fn system_path(f: unsafe extern "system" fn(*mut u16, u32)->u32) -> Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let mut buf = vec![0u16; 32768];
    let n = unsafe { f(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    ensure!(n > 0 && n < buf.len(), "trusted system directory unavailable");
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&buf[..n])))
}
pub(super) fn trusted_system() -> Result<(PathBuf, PathBuf)> {
    Ok((system_path(GetWindowsDirectoryW)?, system_path(GetSystemDirectoryW)?))
}

#[cfg(test)]
pub(super) fn verify_pipe_acl(h: &OwnedHandle) -> Result<()> {
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION,
        Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT, ConvertSecurityDescriptorToStringSecurityDescriptorW},
    };
    let mut descriptor = null_mut();
    let result = unsafe { GetSecurityInfo(raw(h), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
        null_mut(), null_mut(), null_mut(), null_mut(), &mut descriptor) };
    ensure!(result == 0, "GetSecurityInfo pipe DACL failed ({result})");
    let _descriptor = LocalAllocation(descriptor.cast());
    let mut value = null_mut();
    let mut n = 0;
    api(unsafe { ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &mut value, &mut n) }, "query actual pipe DACL")?;
    let _value = LocalAllocation(value.cast());
    ensure!(n > 0 && n <= 4096, "unexpected pipe DACL size");
    let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(value, n as usize) });
    let sid = current_user_sid()?;
    // Verify actual object security, not the descriptor passed to creation.
    // Do not print the account SID or any ACL data into diagnostic output.
    ensure!(s.starts_with("D:P") && s.matches("(A;").count() == 2
        && (s.contains(";;;SY)") || s.contains(";;;S-1-5-18)"))
        && s.contains(&format!(";;;{sid})")), "actual pipe DACL differs from current-user/system protected policy");
    Ok(())
}
