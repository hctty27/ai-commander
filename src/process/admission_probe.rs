//! Read-only native terminal admission prototype. Not wired into start_process:
//! a resource snapshot is not a reservation and cannot predict arbitrary
//! child allocations. See docs/terminal-resource-admission-prototype.md.
use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

#[derive(Debug, Default)]
struct Pressure {
    /// Effective available CPU capacity in thousandths of a logical CPU.
    cpu_millis: Option<u64>,
    /// Sampled aggregate host CPU busy ratio; not an idle-shell limit.
    host_cpu_busy_permille: Option<u64>,
    host_thread_count: Option<u64>,
    /// Current physical/commit headroom, intersected with known group limits.
    memory_bytes: Option<u64>,
    /// Available task slots under known kernel/cgroup/job limits.
    task_slots: Option<u64>,
    /// Current process's measured descriptor/handle pressure.
    open_handles: Option<u64>,
    /// Known descriptor headroom; Windows has no equivalent public fixed
    /// per-process handle ceiling, so never invent one.
    descriptor_slots: Option<u64>,
    /// Per-user RLIMIT_NPROC soft ceiling, not remaining tasks (UID may
    /// exist outside the visible process namespace).
    uid_task_limit: Option<u64>,
    /// Whether current cgroup/job constraints were successfully inspected.
    group_observed: bool,
}
fn intersect(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}
fn capacity(quota: u64, period: u64) -> Option<u64> {
    if period == 0 {
        return None;
    }
    let value = (quota as u128 * 1000) / period as u128;
    u64::try_from(value).ok()
}
fn sample_cpu(
    cancel: &AtomicBool,
    mut tick: impl FnMut() -> Option<(u64, u64)>,
) -> io::Result<Option<u64>> {
    let check = || {
        if cancel.load(Ordering::Acquire) {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "admission measurement canceled",
            ))
        } else {
            Ok(())
        }
    };
    check()?;
    let first = tick();
    let until = Instant::now() + Duration::from_millis(60);
    while Instant::now() < until {
        check()?;
        std::thread::sleep(Duration::from_millis(5));
    }
    check()?;
    let second = tick();
    let value = first
        .zip(second)
        .and_then(|((total0, idle0), (total1, idle1))| {
            let t = total1.checked_sub(total0)?;
            let i = idle1.checked_sub(idle0)?;
            if t == 0 || i > t {
                return None;
            }
            capacity(t - i, t)
        });
    Ok(value)
}
fn native_cpus() -> Option<u64> {
    std::thread::available_parallelism()
        .ok()
        .and_then(|n| u64::try_from(n.get()).ok()?.checked_mul(1000))
}
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        fs,
        path::{Path, PathBuf},
    };
    fn number(path: &Path) -> Option<u64> {
        fs::read_to_string(path).ok()?.trim().parse().ok()
    }
    // cgroup v1 uses huge LONG_MAX-like values to represent "unlimited".
    // Treat only the documented very large sentinel as unknown/unbounded.
    fn finite_mem(v: u64, v1: bool) -> Option<u64> {
        if v1 && v >= (1u64 << 60) {
            None
        } else {
            Some(v)
        }
    }
    fn proc_kib(name: &str, raw: &str) -> Option<u64> {
        for line in raw.lines() {
            let (key, rest) = line.split_once(':')?;
            if key == name {
                let mut it = rest.split_whitespace();
                let size = it.next()?.parse::<u64>().ok()?;
                if it.next()? == "kB" {
                    return size.checked_mul(1024);
                }
                return None;
            }
        }
        None
    }
    #[derive(Debug, PartialEq, Eq)]
    struct Mount {
        root: PathBuf,
        point: PathBuf,
        v2: bool,
        controllers: Vec<String>,
    }
    fn unescape(s: &str) -> Option<PathBuf> {
        use std::os::unix::ffi::OsStringExt;
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'\\' {
                let oct = b.get(i + 1..i + 4)?;
                if !oct.iter().all(|c| (b'0'..=b'7').contains(c)) {
                    return None;
                }
                let v = (oct[0] - b'0') as u16 * 64
                    + (oct[1] - b'0') as u16 * 8
                    + (oct[2] - b'0') as u16;
                out.push(u8::try_from(v).ok()?);
                i += 4;
            } else {
                out.push(b[i]);
                i += 1;
            }
        }
        let p = PathBuf::from(std::ffi::OsString::from_vec(out));
        if !p.is_absolute()
            || p.components().any(|x| {
                matches!(
                    x,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
        {
            return None;
        }
        Some(p)
    }
    fn parse_mount(line: &str) -> Option<Mount> {
        let (pre, post) = line.split_once(" - ")?;
        let pre: Vec<_> = pre.split_whitespace().collect();
        let post: Vec<_> = post.split_whitespace().collect();
        let kind = *post.first()?;
        if !matches!(kind, "cgroup" | "cgroup2") {
            return None;
        }
        Some(Mount {
            root: unescape(pre.get(3)?)?,
            point: unescape(pre.get(4)?)?,
            v2: kind == "cgroup2",
            controllers: post.get(2)?.split(',').map(str::to_owned).collect(),
        })
    }
    fn cgroup_path(raw: &str, controller: &str, v2: bool) -> Option<PathBuf> {
        for line in raw.lines() {
            let mut fields = line.splitn(3, ':');
            let id = fields.next()?;
            let controllers = fields.next()?;
            let path = fields.next()?;
            if (v2 && id == "0" && controllers.is_empty())
                || (!v2 && controllers.split(',').any(|x| x == controller))
            {
                let p = PathBuf::from(path);
                if !p.is_absolute()
                    || p.components().any(|c| {
                        matches!(
                            c,
                            std::path::Component::ParentDir | std::path::Component::CurDir
                        )
                    })
                {
                    return None;
                }
                return Some(p);
            }
        }
        None
    }
    /// Only use a mount that actually contains the kernel-reported cgroup.
    /// A mismatched namespace/root is unknown, never guessed as unlimited.
    fn locate(raw: &str, mounts: &[Mount], controller: &str) -> Option<(PathBuf, PathBuf, bool)> {
        let mut candidates = Vec::new();
        for m in mounts {
            if !m.v2 && !m.controllers.iter().any(|x| x == controller) {
                continue;
            }
            let Some(path) = cgroup_path(raw, controller, m.v2) else {
                continue;
            };
            let Ok(relative) = path.strip_prefix(&m.root) else {
                continue;
            };
            candidates.push((
                m.root.components().count(),
                m.point.join(relative),
                m.point.clone(),
                m.v2,
            ));
        }
        candidates.sort_by_key(|x| x.0);
        let (_, path, root, v2) = candidates.pop()?;
        Some((path, root, v2))
    }
    fn hierarchy<'a>(path: &'a Path, root: &'a Path) -> impl Iterator<Item = &'a Path> {
        path.ancestors().take_while(move |p| p.starts_with(root))
    }
    fn group_bound(
        path: &Path,
        root: &Path,
        limit: &str,
        current: &str,
        v1_mem: bool,
    ) -> Option<u64> {
        let mut min = None;
        for p in hierarchy(path, root) {
            if let Some(l) = number(&p.join(limit)).and_then(|l| finite_mem(l, v1_mem)) {
                if let Some(c) = number(&p.join(current)) {
                    min = intersect(min, Some(l.saturating_sub(c)));
                }
            }
        }
        min
    }
    fn group_cpu(path: &Path, root: &Path, v2: bool) -> Option<u64> {
        let mut min = None;
        for p in hierarchy(path, root) {
            let value = if v2 {
                fs::read_to_string(p.join("cpu.max")).ok().and_then(|s| {
                    let mut t = s.split_whitespace();
                    capacity(t.next()?.parse().ok()?, t.next()?.parse().ok()?)
                })
            } else {
                number(&p.join("cpu.cfs_quota_us"))
                    .and_then(|q| capacity(q, number(&p.join("cpu.cfs_period_us"))?))
            };
            min = intersect(min, value);
        }
        min
    }
    fn rlimit(kind: u32) -> Option<u64> {
        let mut info: libc::rlimit = unsafe { std::mem::zeroed() };
        if unsafe { libc::getrlimit(kind as _, &mut info) } != 0
            || info.rlim_cur == libc::RLIM_INFINITY
        {
            return None;
        }
        u64::try_from(info.rlim_cur).ok()
    }
    fn cpu_ticks() -> Option<(u64, u64)> {
        let raw = fs::read_to_string("/proc/stat").ok()?;
        let mut fields = raw.lines().next()?.split_whitespace();
        if fields.next()? != "cpu" {
            return None;
        }
        let values = fields
            .take(8)
            .map(str::parse::<u64>)
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        if values.len() != 8 {
            return None;
        }
        let total = values.iter().try_fold(0u64, |a, n| a.checked_add(*n))?;
        Some((total, values[3].checked_add(values[4])?))
    }
    pub(super) fn snapshot(cancel: &AtomicBool) -> io::Result<Pressure> {
        let mem = fs::read_to_string("/proc/meminfo")?;
        let physical = proc_kib("MemAvailable", &mem);
        let strict_commit = if fs::read_to_string("/proc/sys/vm/overcommit_memory")
            .ok()
            .as_deref()
            .map(str::trim)
            == Some("2")
        {
            proc_kib("CommitLimit", &mem)
                .zip(proc_kib("Committed_AS", &mem))
                .map(|(l, c)| l.saturating_sub(c))
        } else {
            None
        };
        let fds = fs::read_dir("/proc/self/fd")
            .ok()
            .map(|it| it.count() as u64);
        let global_tasks = fs::read_to_string("/proc/loadavg").ok().and_then(|s| {
            let total = s
                .split_whitespace()
                .nth(3)?
                .split_once('/')?
                .1
                .parse::<u64>()
                .ok()?;
            Some(number(Path::new("/proc/sys/kernel/threads-max"))?.saturating_sub(total))
        });
        let cg = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
        let mounts = fs::read_to_string("/proc/self/mountinfo")
            .unwrap_or_default()
            .lines()
            .filter_map(parse_mount)
            .collect::<Vec<_>>();
        let mut out = Pressure {
            cpu_millis: native_cpus(),
            memory_bytes: intersect(physical, strict_commit),
            task_slots: global_tasks,
            open_handles: fds,
            descriptor_slots: rlimit(libc::RLIMIT_NOFILE as u32)
                .zip(fds)
                .map(|(l, c)| l.saturating_sub(c)),
            uid_task_limit: rlimit(libc::RLIMIT_NPROC as u32),
            group_observed: false,
            host_cpu_busy_permille: sample_cpu(cancel, cpu_ticks)?,
            host_thread_count: fs::read_to_string("/proc/loadavg")
                .ok()
                .and_then(|s| s.split_whitespace().nth(3)?.split_once('/')?.1.parse().ok()),
        };
        if let Some((p, r, v2)) = locate(&cg, &mounts, "memory") {
            let (limit, current) = if v2 {
                ("memory.max", "memory.current")
            } else {
                ("memory.limit_in_bytes", "memory.usage_in_bytes")
            };
            out.memory_bytes =
                intersect(out.memory_bytes, group_bound(&p, &r, limit, current, !v2));
            out.group_observed |= p.join(current).is_file();
        }
        if let Some((p, r, _)) = locate(&cg, &mounts, "pids") {
            out.task_slots = intersect(
                out.task_slots,
                group_bound(&p, &r, "pids.max", "pids.current", false),
            );
            out.group_observed |= p.join("pids.current").is_file();
        }
        if let Some((p, r, v2)) = locate(&cg, &mounts, "cpu") {
            out.cpu_millis = intersect(out.cpu_millis, group_cpu(&p, &r, v2));
            out.group_observed |= p
                .join(if v2 { "cpu.max" } else { "cpu.cfs_quota_us" })
                .is_file();
        }
        Ok(out)
    }
    #[test]
    fn exact_mount_mapping_and_ancestor_bounds() {
        let m = parse_mount("29 23 0:26 /tenant /sys/fs/cgroup rw - cgroup2 cgroup rw").unwrap();
        let (p, r, v2) = locate("0::/tenant/child", &[m], "memory").unwrap();
        assert_eq!(p, Path::new("/sys/fs/cgroup/child"));
        assert_eq!(r, Path::new("/sys/fs/cgroup"));
        assert!(v2);
        let m = parse_mount("29 23 0:26 /other /sys/fs/cgroup rw - cgroup2 cgroup rw").unwrap();
        assert!(locate("0::/tenant/child", &[m], "memory").is_none());
        assert!(unescape("/a/../b").is_none());
        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let t = Scratch(
            std::env::temp_dir().join(format!("aic-admission-probe-{}", uuid::Uuid::new_v4())),
        );
        fs::create_dir(&t.0).unwrap();
        let root = t.0.as_path();
        let child = root.join("child");
        fs::create_dir(&child).unwrap();
        for (p, max, current) in [(root, "100", "90"), (child.as_path(), "1000", "10")] {
            fs::write(p.join("pids.max"), max).unwrap();
            fs::write(p.join("pids.current"), current).unwrap();
        }
        assert_eq!(
            group_bound(&child, root, "pids.max", "pids.current", false),
            Some(10)
        );
        fs::write(root.join("pids.current"), "101").unwrap();
        assert_eq!(
            group_bound(&child, root, "pids.max", "pids.current", false),
            Some(0)
        );
        fs::write(root.join("cpu.max"), "50000 100000").unwrap();
        fs::write(child.join("cpu.max"), "max 100000").unwrap();
        assert_eq!(group_cpu(&child, root, true), Some(500));
    }
}
#[cfg(windows)]
mod windows {
    use super::*;
    use std::{mem::size_of, ptr::null_mut};
    use windows_sys::Win32::System::{
        JobObjects::{
            IsProcessInJob, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
            QueryInformationJobObject,
        },
        ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION},
        Threading::{GetCurrentProcess, GetProcessHandleCount, GetSystemTimes},
    };
    fn cpu_ticks() -> Option<(u64, u64)> {
        use windows_sys::Win32::Foundation::FILETIME;
        let mut idle: FILETIME = unsafe { std::mem::zeroed() };
        let mut kernel: FILETIME = unsafe { std::mem::zeroed() };
        let mut user: FILETIME = unsafe { std::mem::zeroed() };
        if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } == 0 {
            return None;
        }
        let ticks = |f: FILETIME| (f.dwHighDateTime as u64) << 32 | f.dwLowDateTime as u64;
        Some((ticks(kernel).checked_add(ticks(user))?, ticks(idle)))
    }
    pub(super) fn snapshot(cancel: &AtomicBool) -> io::Result<Pressure> {
        let mut performance: PERFORMANCE_INFORMATION = unsafe { std::mem::zeroed() };
        let size = size_of::<PERFORMANCE_INFORMATION>() as u32;
        performance.cb = size;
        if unsafe { GetPerformanceInfo(&mut performance, size) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let bytes = |pages: usize| {
            u64::try_from(pages)
                .ok()?
                .checked_mul(performance.PageSize as u64)
        };
        let physical = bytes(performance.PhysicalAvailable);
        let commit = bytes(
            performance
                .CommitLimit
                .saturating_sub(performance.CommitTotal),
        );
        let mut count = 0;
        let handles = (unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut count) } != 0)
            .then_some(count as u64);
        let mut out = Pressure {
            cpu_millis: native_cpus(),
            memory_bytes: intersect(physical, commit),
            open_handles: handles,
            host_cpu_busy_permille: sample_cpu(cancel, cpu_ticks)?,
            host_thread_count: Some(performance.ThreadCount as u64),
            ..Pressure::default()
        };
        let mut in_job = 0;
        if unsafe { IsProcessInJob(GetCurrentProcess(), null_mut(), &mut in_job) } != 0 {
            if in_job == 0 {
                out.group_observed = true;
            } else {
                let mut extended: JOBOBJECT_EXTENDED_LIMIT_INFORMATION =
                    unsafe { std::mem::zeroed() };
                let mut accounting: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION =
                    unsafe { std::mem::zeroed() };
                let e = unsafe {
                    QueryInformationJobObject(
                        null_mut(),
                        JobObjectExtendedLimitInformation,
                        (&mut extended as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                        size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                        null_mut(),
                    )
                };
                let a = unsafe {
                    QueryInformationJobObject(
                        null_mut(),
                        JobObjectBasicAccountingInformation,
                        (&mut accounting as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                        size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                        null_mut(),
                    )
                };
                if e != 0 && a != 0 {
                    out.group_observed = true;
                    if extended.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                        != 0
                    {
                        out.task_slots = Some(
                            extended
                                .BasicLimitInformation
                                .ActiveProcessLimit
                                .saturating_sub(accounting.ActiveProcesses)
                                as u64,
                        );
                    }
                }
            }
        }
        // Windows active-process job count is NOT a thread capacity; nested
        // ancestor Job constraints, job memory current usage and CPU hard cap
        // remain unspecified, so this cannot justify increasing admission.
        Ok(out)
    }
}
#[test]
pub(super) fn actual_native_pressure_snapshot() {
    let cancel = AtomicBool::new(false);
    #[cfg(target_os = "linux")]
    let p = linux::snapshot(&cancel).unwrap();
    #[cfg(windows)]
    let p = windows::snapshot(&cancel).unwrap();
    #[cfg(any(target_os = "linux", windows))]
    {
        assert!(p.cpu_millis.is_some());
        assert!(p.memory_bytes.is_some());
        assert!(p.open_handles.is_some());
        assert!(p.host_cpu_busy_permille.is_none_or(|v| v <= 1000));
        assert!(p.host_thread_count.is_some());
        println!(
            "NATIVE_ADMISSION_PRESSURE {:?}; descriptor_slots={:?}; uid_task_limit={:?}",
            p, p.descriptor_slots, p.uid_task_limit
        );
    }
}

#[test]
fn canceled_sampling_does_not_poll() {
    let c = AtomicBool::new(true);
    let err = sample_cpu(&c, || panic!("canceled probe must not sample")).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Interrupted);
}

#[test]
fn cancellation_after_first_sample_prevents_second_sample() {
    let c = AtomicBool::new(false);
    let mut calls = 0;
    let err = sample_cpu(&c, || {
        calls += 1;
        c.store(true, Ordering::Release);
        Some((1, 1))
    })
    .unwrap_err();
    assert_eq!(calls, 1);
    assert_eq!(err.kind(), io::ErrorKind::Interrupted);
}
