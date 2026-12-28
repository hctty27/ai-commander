//! Shared native OS-account identity and profile directory queries.
//! No relay, credentials, protocol grant or environment-based authority.
use crate::{agent_platform::require_unprivileged, local_policy::os_user::OsUserSubject};
#[cfg(windows)]
use anyhow::Context;
use anyhow::{Result, ensure};
use std::path::{Path, PathBuf};

pub(crate) fn actual_subject(linux_root: bool) -> Result<OsUserSubject> {
    #[cfg(target_os = "linux")]
    if linux_root {
        return OsUserSubject::linux_root_current();
    }
    #[cfg(not(target_os = "linux"))]
    ensure!(
        !linux_root,
        "Linux-root receipt unsupported on this platform"
    );
    require_unprivileged("full runtime requires an ordinary local account")?;
    #[cfg(target_os = "linux")]
    {
        OsUserSubject::linux_uid(unsafe { libc::geteuid() })
    }
    #[cfg(windows)]
    {
        crate::agent_state::current_os_user_subject()
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn actual_home(linux_root: bool) -> Result<PathBuf> {
    use std::{
        ffi::{CStr, OsString},
        os::unix::ffi::OsStringExt,
        ptr,
    };
    let uid = unsafe { libc::geteuid() };
    if linux_root {
        OsUserSubject::linux_root_current()?;
    } else {
        ensure!(
            uid != 0 && unsafe { libc::getegid() } != 0,
            "ordinary OS account required"
        );
    }
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = ptr::null_mut();
    let mut bytes = vec![0u8; 65536];
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            &mut entry,
            bytes.as_mut_ptr().cast(),
            bytes.len(),
            &mut found,
        )
    };
    ensure!(
        status == 0 && !found.is_null() && !entry.pw_dir.is_null(),
        "current account home unavailable"
    );
    let home = PathBuf::from(OsString::from_vec(unsafe {
        CStr::from_ptr(entry.pw_dir).to_bytes().to_vec()
    }));
    canonical_home(&home)
}

#[cfg(windows)]
pub(crate) fn actual_home(linux_root: bool) -> Result<PathBuf> {
    ensure!(!linux_root, "Linux-root mode unsupported on this platform");
    use std::{
        ffi::OsString,
        os::windows::{
            ffi::OsStringExt,
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
        },
        ptr,
    };
    use windows_sys::Win32::{
        Foundation::HANDLE,
        Security::TOKEN_QUERY,
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    #[link(name = "userenv")]
    unsafe extern "system" {
        fn GetUserProfileDirectoryW(token: HANDLE, path: *mut u16, size: *mut u32) -> i32;
    }
    let mut handle = ptr::null_mut();
    ensure!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } != 0
            && !handle.is_null(),
        "current account profile token unavailable"
    );
    let token = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut size = 0u32;
    unsafe {
        GetUserProfileDirectoryW(token.as_raw_handle(), ptr::null_mut(), &mut size);
    }
    ensure!(
        (2..=32768).contains(&size),
        "current account profile path unavailable"
    );
    let mut wide = vec![0u16; size as usize];
    ensure!(
        unsafe { GetUserProfileDirectoryW(token.as_raw_handle(), wide.as_mut_ptr(), &mut size) }
            != 0,
        "current account profile path unavailable"
    );
    let end = wide
        .iter()
        .position(|c| *c == 0)
        .context("invalid current profile path")?;
    ensure!(end > 0, "empty current account profile");
    canonical_home(&PathBuf::from(OsString::from_wide(&wide[..end])))
}

fn canonical_home(path: &Path) -> Result<PathBuf> {
    ensure!(path.is_absolute(), "current account home must be absolute");
    let home = path.canonicalize()?;
    ensure!(
        home.is_dir() && home.parent().is_some(),
        "invalid current account home"
    );
    Ok(home)
}
