//! Test-only native reparse fixture. The controller uses the exact previously
//! proven mklink invocation, and the real standard user only validates.
use super::*;
use std::os::windows::fs::MetadataExt;
use std::process::Command;
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
};

fn fixture() -> (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf) {
    let root = PathBuf::from(std::env::var_os("AIC_NATIVE_REPARSE_FIXTURE").unwrap());
    let win = root.join("Windows");
    let sys = win.join("System32");
    let shell = sys.join("WindowsPowerShell").join("v1.0");
    let exe = shell.join("powershell.exe");
    let junction = shell.join("Modules");
    let target = root.join("Other");
    (win, sys, exe, junction, target)
}

fn identity(path: &Path) -> (u32, u32, u32) {
    let open = std::fs::File::open(path).unwrap();
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    assert_ne!(unsafe { GetFileInformationByHandle(open.as_raw_handle(), &mut info) }, 0);
    (info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow)
}

#[test]
#[ignore]
fn controller_prepare_reparse_fixture() {
    let (win, sys, exe, junction, target) = fixture();
    std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
    std::fs::write(&exe, b"synthetic fixture, never executed").unwrap();
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("fixture.txt"), b"synthetic target").unwrap();
    assert!(security::trusted_modules(&win, &sys, &exe).is_err());
    println!("PASS missing synthetic module directory refused");
    // Exact already-verified native Windows state-runtime fixture method,
    // ordinary DOS components and ordinary existing runner environment.
    let output = Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(&junction)
        .arg(&target)
        .output()
        .unwrap();
    assert!(output.status.success(), "controller junction creation failed: {:?}", output.status.code());
    let attr = std::fs::symlink_metadata(&junction).unwrap().file_attributes();
    assert_ne!(attr & FILE_ATTRIBUTE_REPARSE_POINT, 0);
    assert_eq!(junction.canonicalize().unwrap(), target.canonicalize().unwrap());
    println!("PASS controller created real same-fixture directory junction");
}

#[test]
#[ignore]
fn standard_account_reparse_gate() {
    let (win, sys, exe, junction, target) = fixture();
    let attr = std::fs::symlink_metadata(&junction).unwrap().file_attributes();
    assert_ne!(attr & FILE_ATTRIBUTE_REPARSE_POINT, 0);
    // Verify the target belongs to our exact same disposable fixture before
    // any target-file handle is opened; no outside tree is touched.
    assert_eq!(junction.canonicalize().unwrap(), target.canonicalize().unwrap());
    assert_eq!(
        identity(&junction.join("fixture.txt")),
        identity(&target.join("fixture.txt"))
    );
    let err = security::trusted_modules(&win, &sys, &exe).unwrap_err();
    assert!(
        err.to_string().contains("not an ordinary expected object"),
        "actual reparse-refusal branch not exercised"
    );
    println!("PASS standard account verified reparse attribute and same target file ID; product refused redirected module path");
}

#[test]
#[ignore]
fn controller_remove_reparse_fixture() {
    let (_, _, _, junction, target) = fixture();
    match std::fs::symlink_metadata(&junction) {
        Ok(meta) => {
            assert_ne!(meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT, 0);
            assert_eq!(junction.canonicalize().unwrap(), target.canonicalize().unwrap());
            std::fs::remove_dir(&junction).unwrap();
            assert!(std::fs::symlink_metadata(&junction).is_err());
            assert_eq!(std::fs::read(target.join("fixture.txt")).unwrap(), b"synthetic target");
            println!("PASS controller removed only reparse fixture; target unchanged");
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("OBS controller no junction to remove");
        }
        Err(e) => panic!("cannot verify synthetic junction cleanup: {:?}",e.raw_os_error()),
    }
}
