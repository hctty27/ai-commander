//! Authenticated generation-local family admission and short in-memory
//! ownership leases. No OS credentials, authority or runnable command is
//! restored from disk or supplied by a filesystem requester.
use super::*;
use ai_commander_protocol::runtime_family::{
    FAMILY_LEASE_SECS, FamilyLeaseBinding, FamilyOpenRejection, FamilyOperation, FamilyResumeOffer,
    FamilyStamp, RuntimeFamilyAuthority, RuntimeFamilyFrame,
};
use ai_commander_protocol::shared_space::SharedFamilyBinding;
use std::{
    collections::HashMap,
    sync::{Arc, Condvar, Mutex, RwLock, atomic::AtomicBool},
    thread::{self, JoinHandle},
    time::Instant as LeaseInstant,
};
use tokio::sync::oneshot;

const LEASE: Duration = Duration::from_secs(FAMILY_LEASE_SECS);

struct Owned {
    kernel: RwLock<OsUserKernel>,
    live: AtomicBool,
    working: AtomicBool,
}
impl Owned {
    fn invalidate(&self) {
        self.live.store(false, Ordering::Release);
        if let Ok(kernel) = self.kernel.try_read() {
            kernel.close_family_admission();
        }
    }
    fn close(&self) -> Result<()> {
        self.invalidate();
        self.kernel
            .read()
            .map_err(|_| anyhow::anyhow!("native family state unavailable"))?
            .disconnect_family()
    }
}
struct Entry {
    lease: FamilyLeaseBinding,
    shared: Option<SharedFamilyBinding>,
    deadline: LeaseInstant,
    last_job: u64,
    last_renewal: u64,
    // Held only while this actual authenticated family is live.
    core: Arc<Owned>,
}
// A family belongs to one exact authority path. A delegated actor can
// legitimately hold independent leases for two space/member/consent
// epochs on the same device; the lease ID itself is not a scope key.
fn same_family_scope(
    existing_authority: &RuntimeFamilyAuthority,
    existing_shared: Option<&SharedFamilyBinding>,
    authority: &RuntimeFamilyAuthority,
    shared: Option<&SharedFamilyBinding>,
) -> bool {
    existing_authority == authority
        && match (existing_shared, shared) {
            (None, None) => true,
            (Some(existing), Some(current)) => {
                existing.stamp == current.stamp
                    && existing.consent == current.consent
                    && existing.member_epoch == current.member_epoch
            }
            _ => false,
        }
}

struct State {
    entries: HashMap<Uuid, Entry>,
    owner: Option<Uuid>,
    open_sequence: u64,
    config: Arc<crate::device_config::DeviceConfig>,
    stop: bool,
}
struct Shared {
    state: Mutex<State>,
    changed: Condvar,
    failed: AtomicBool,
    job_active: AtomicBool,
}
pub(super) struct RuntimeFamilies {
    shared: Arc<Shared>,
    reaper: Option<JoinHandle<()>>,
}
fn cleanup(shared: &Shared, entry: Entry) -> Result<()> {
    let result = entry.core.close();
    if result.is_err() {
        shared.failed.store(true, Ordering::Release);
    }
    result
}
fn cleanup_all(shared: &Shared, entries: Vec<Entry>) -> Result<()> {
    let mut failure = None;
    for e in entries {
        if let Err(error) = cleanup(shared, e) {
            failure = Some(error);
        }
    }
    shared.changed.notify_all();
    if let Some(e) = failure {
        Err(e)
    } else {
        Ok(())
    }
}
// All ownership removals invalidate admission under the map lock before
// potentially blocking native resource cleanup outside that lock.
fn remove(state: &mut State, id: Uuid) -> Option<Entry> {
    let entry = state.entries.remove(&id)?;
    entry.core.invalidate();
    Some(entry)
}
fn reap(shared: Arc<Shared>) {
    loop {
        let expired = {
            let mut state = match shared.state.lock() {
                Ok(v) => v,
                Err(_) => {
                    shared.failed.store(true, Ordering::Release);
                    return;
                }
            };
            if state.stop {
                return;
            }
            let now = LeaseInstant::now();
            let ids: Vec<_> = state
                .entries
                .iter()
                .filter(|(_, e)| e.deadline <= now)
                .map(|(id, _)| *id)
                .collect();
            if ids.is_empty() {
                // One supervisor, no per-family watchdog thread. Prune
                // cursor state without ever interrupting a valid job.
                for entry in state.entries.values() {
                    if let Ok(kernel) = entry.core.kernel.try_read() {
                        kernel.prune_family_resources();
                    }
                }
                let wait = state
                    .entries
                    .values()
                    .map(|e| e.deadline.saturating_duration_since(now))
                    .min()
                    .unwrap_or(Duration::from_secs(1))
                    .min(Duration::from_secs(1));
                if shared.changed.wait_timeout(state, wait).is_err() {
                    shared.failed.store(true, Ordering::Release);
                    return;
                }
                continue;
            }
            ids.into_iter()
                .filter_map(|id| remove(&mut state, id))
                .collect::<Vec<_>>()
        };
        for entry in expired {
            let _ = cleanup(&shared, entry);
        }
    }
}

// This is a measured admission guard for newly allocated *family native
// contexts*, not a file-size or total-context quota. Preserve headroom for
// the existing page/terminal buffers and OS handles. Unknown native metrics
// fail closed rather than pretending unlimited resource availability.
#[cfg(target_os = "linux")]
fn context_headroom() -> bool {
    let memory = std::fs::read_to_string("/proc/meminfo").ok().and_then(|s| {
        let kib = |key: &str| {
            s.lines().find_map(|line| {
                let (name, tail) = line.split_once(':')?;
                if name != key {
                    return None;
                }
                let mut words = tail.split_whitespace();
                let n = words.next()?.parse::<u64>().ok()?;
                (words.next()? == "kB")
                    .then(|| n.checked_mul(1024))
                    .flatten()
            })
        };
        let physical = kib("MemAvailable").or_else(|| kib("MemFree"))?;
        let strict = std::fs::read_to_string("/proc/sys/vm/overcommit_memory")
            .ok()
            .is_some_and(|s| s.trim() == "2");
        Some(if strict {
            physical.min(kib("CommitLimit")?.saturating_sub(kib("Committed_AS")?))
        } else {
            physical
        })
    });
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    let descriptors = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE as _, &mut limit) } == 0 {
        if limit.rlim_cur == libc::RLIM_INFINITY {
            Some(u64::MAX)
        } else {
            std::fs::read_dir("/proc/self/fd")
                .ok()
                .map(|fds| (limit.rlim_cur as u64).saturating_sub(fds.count() as u64))
        }
    } else {
        None
    };
    let memory =
        memory.map(|host| linux_group::memory_headroom().map_or(host, |group| host.min(group)));
    memory.is_some_and(|m| m >= 16 * 1024 * 1024) && descriptors.is_some_and(|n| n >= 32)
}
#[cfg(target_os = "linux")]
mod linux_group {
    use std::{
        fs,
        path::{Path, PathBuf},
    };
    fn intersect(a: Option<u64>, b: Option<u64>) -> Option<u64> {
        match (a, b) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(v), None) | (None, Some(v)) => Some(v),
            (None, None) => None,
        }
    }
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
                let c = number(&p.join(current)).unwrap_or(l);
                min = intersect(min, Some(l.saturating_sub(c)));
            }
        }
        min
    }

    pub(super) fn memory_headroom() -> Option<u64> {
        let cg = fs::read_to_string("/proc/self/cgroup").ok()?;
        let mounts = fs::read_to_string("/proc/self/mountinfo")
            .ok()?
            .lines()
            .filter_map(parse_mount)
            .collect::<Vec<_>>();
        let (p, r, v2) = locate(&cg, &mounts, "memory")?;
        let (limit, current) = if v2 {
            ("memory.max", "memory.current")
        } else {
            ("memory.limit_in_bytes", "memory.usage_in_bytes")
        };
        group_bound(&p, &r, limit, current, !v2)
    }
}
#[cfg(windows)]
fn context_headroom() -> bool {
    use windows_sys::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
    let mut p: PERFORMANCE_INFORMATION = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32;
    p.cb = size;
    if unsafe { GetPerformanceInfo(&mut p, size) } == 0 {
        return false;
    }
    let pages = p
        .PhysicalAvailable
        .min(p.CommitLimit.saturating_sub(p.CommitTotal));
    (pages as u64)
        .checked_mul(p.PageSize as u64)
        .is_some_and(|n| n >= 16 * 1024 * 1024)
}

impl RuntimeFamilies {
    pub(super) fn new() -> Result<Self> {
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                entries: HashMap::new(),
                owner: None,
                open_sequence: 0,
                config: Arc::new(crate::device_config::DeviceConfig::default()),
                stop: false,
            }),
            changed: Condvar::new(),
            failed: AtomicBool::new(false),
            job_active: AtomicBool::new(false),
        });
        Ok(Self {
            shared,
            reaper: None,
        })
    }
    pub(super) fn start_supervisor(&mut self) -> Result<()> {
        if self.reaper.is_none() {
            let shared = self.shared.clone();
            self.reaper = Some(
                thread::Builder::new()
                    .name("aic-family-lease".into())
                    .spawn(move || reap(shared))?,
            );
        }
        Ok(())
    }
    fn state(&self) -> Result<std::sync::MutexGuard<'_, State>> {
        self.check()?;
        self.shared
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("native family lease state unavailable"))
    }
    pub(super) fn check(&self) -> Result<()> {
        ensure!(
            !self.shared.failed.load(Ordering::Acquire),
            "native family cleanup unconfirmed"
        );
        Ok(())
    }
    pub(super) fn busy(&self) -> bool {
        if self.shared.job_active.load(Ordering::Acquire) {
            return true;
        }
        match self.shared.state.try_lock() {
            Ok(state) => state
                .entries
                .values()
                .any(|e| match e.core.kernel.try_read() {
                    Ok(kernel) => kernel.busy_for_update(),
                    Err(_) => true,
                }),
            Err(_) => true,
        }
    }
    pub(super) fn retains_for_handoff(&self) -> bool {
        if self.shared.job_active.load(Ordering::Acquire) {
            return true;
        }
        match self.shared.state.try_lock() {
            Ok(state) => state.entries.values().any(|entry| {
                entry.core.working.load(Ordering::Acquire)
                    || entry
                        .core
                        .kernel
                        .try_read()
                        .map_or(true, |kernel| kernel.retains_for_handoff())
            }),
            Err(_) => true,
        }
    }
    pub(super) fn clear(&self) -> Result<()> {
        // Even a prior cleanup error cannot prevent attempts to drain
        // remaining exact owned contexts.
        let entries = {
            let mut state = self
                .shared
                .state
                .lock()
                .map_err(|_| anyhow::anyhow!("native family lease state unavailable"))?;
            state.open_sequence = 0;
            state.config = Arc::new(crate::device_config::DeviceConfig::default());
            state
                .entries
                .drain()
                .map(|(_, entry)| {
                    entry.core.invalidate();
                    entry
                })
                .collect::<Vec<_>>()
        };
        let mut failure = None;
        for entry in entries {
            if let Err(e) = cleanup(&self.shared, entry) {
                failure = Some(e);
            }
        }
        self.shared.changed.notify_all();
        if let Some(e) = failure {
            return Err(e);
        }
        self.check()
    }
    // An in-flight synchronous invocation is never reenqueued/resumed; its
    // irreversible outcome may be unknown. Keep only already returned jobs'
    // background ownership + exact local cursor state during transport loss.
    pub(super) fn transport_lost(&self) -> Result<()> {
        let entries = {
            let mut state = self.state()?;
            state.open_sequence = 0;
            let ids: Vec<_> = state
                .entries
                .iter()
                .filter(|(_, e)| e.shared.is_some() || e.core.working.load(Ordering::Acquire))
                .map(|(id, _)| *id)
                .collect();
            ids.into_iter()
                .filter_map(|id| remove(&mut state, id))
                .collect::<Vec<_>>()
        };
        cleanup_all(&self.shared, entries)?;
        Ok(())
    }
    pub(super) fn retained_ids(&self, stamp: &FullRuntimeStamp) -> Result<Vec<Uuid>> {
        let current = FamilyStamp::from_stamp(stamp);
        let rejects = {
            let mut state = self.state()?;
            state.open_sequence = 0;
            let ids: Vec<_> = state
                .entries
                .iter()
                .filter(|(_, e)| {
                    e.shared.is_some()
                        || !e.lease.stamp.same_device_grant(&current)
                        || e.lease.stamp.session_generation == current.session_generation
                        || e.deadline <= LeaseInstant::now()
                        || e.core.working.load(Ordering::Acquire)
                })
                .map(|(id, _)| *id)
                .collect();
            ids.into_iter()
                .filter_map(|id| remove(&mut state, id))
                .collect::<Vec<_>>()
        };
        cleanup_all(&self.shared, rejects)?;
        let mut ids: Vec<_> = self.state()?.entries.keys().copied().collect();
        ids.sort_unstable();
        Ok(ids)
    }
    pub(super) fn offer(
        &self,
        id: Uuid,
        current: &FamilyStamp,
    ) -> Result<Option<FamilyResumeOffer>> {
        let mut state = self.state()?;
        if state
            .entries
            .get(&id)
            .is_some_and(|e| e.deadline <= LeaseInstant::now())
        {
            let expired = remove(&mut state, id);
            drop(state);
            if let Some(e) = expired {
                cleanup(&self.shared, e)?;
            }
            return Ok(None);
        }
        let Some(entry) = state.entries.get(&id) else {
            return Ok(None);
        };
        ensure!(entry.shared.is_none(), "shared runtime cannot be retained");
        let offer = FamilyResumeOffer {
            previous: entry.lease.clone(),
            next_nonce: secret(),
            last_job_sequence: entry.last_job,
            last_renewal_sequence: entry.last_renewal,
        };
        ensure!(
            offer.valid_for(current),
            "native retained family stamp refused"
        );
        Ok(Some(offer))
    }
    pub(super) fn resume_batch(
        &self,
        offered: &[FamilyResumeOffer],
        accepted: &[FamilyResumeOffer],
        binding: &VerifiedCurrentAccessGrant,
        resource_streaming: bool,
    ) -> Result<()> {
        let stamp = FamilyStamp::from_stamp(binding.stamp());
        ensure!(
            accepted.iter().all(|o| offered.contains(o)),
            "runtime family decision contains unoffered binding"
        );
        let mut rejects = Vec::new();
        {
            let mut state = self.state()?;
            for offer in offered {
                let id = offer.previous.lease_id;
                if accepted.contains(offer) {
                    let e = state
                        .entries
                        .get_mut(&id)
                        .context("retained family expired before decision")?;
                    ensure!(
                        e.lease == offer.previous
                            && e.deadline > LeaseInstant::now()
                            && !e.core.working.load(Ordering::Acquire)
                            && e.last_job == offer.last_job_sequence
                            && e.last_renewal == offer.last_renewal_sequence,
                        "retained family binding or expiry changed"
                    );
                    e.core
                        .kernel
                        .try_write()
                        .map_err(|_| anyhow::anyhow!("native family not idle for resume"))?
                        .rebind_family(binding, resource_streaming)?;
                    e.lease = offer
                        .rebound(&stamp)
                        .context("invalid retained family rebound")?;
                    e.deadline = LeaseInstant::now() + LEASE;
                }
            }
            // All fallible validation/rebind operations above leave entries
            // registered for terminal cleanup. Only now remove rejected ones,
            // so an error cannot drop an uncleaned native context.
            for offer in offered {
                if !accepted.contains(offer) {
                    if let Some(e) = remove(&mut state, offer.previous.lease_id) {
                        rejects.push(e);
                    }
                }
            }
        }
        cleanup_all(&self.shared, rejects)?;
        self.shared.changed.notify_all();
        Ok(())
    }
    pub(super) fn confirm_all_current(&self, stamp: &FullRuntimeStamp) -> Result<()> {
        let mut state = self.state()?;
        if state.entries.is_empty() {
            state.config = Arc::new(crate::device_config::DeviceConfig::default());
        }
        ensure!(
            state
                .entries
                .values()
                .all(|e| e.lease.matches(stamp) && e.deadline > LeaseInstant::now()),
            "runtime family final resume contains stale generation"
        );
        Ok(())
    }
    pub(super) fn open(
        &self,
        stamp: FamilyStamp,
        authority: RuntimeFamilyAuthority,
        lease_id: Uuid,
        open_sequence: u64,
        binding: &VerifiedCurrentAccessGrant,
        local: &ValidatedOsUserLaunch,
        resource_streaming: bool,
    ) -> Result<RuntimeFamilyFrame> {
        self.open_inner(
            stamp,
            authority,
            lease_id,
            open_sequence,
            binding,
            local,
            resource_streaming,
            None,
        )
    }

    // Caller must additionally pass NativeShareState's exact local receipt
    // admission gate. The actor remains their own actual OAuth identity.
    pub(super) fn open_shared(
        &self,
        shared: SharedFamilyBinding,
        open_sequence: u64,
        binding: &VerifiedCurrentAccessGrant,
        local: &ValidatedOsUserLaunch,
        resource_streaming: bool,
    ) -> Result<RuntimeFamilyFrame> {
        ensure!(shared.valid(), "invalid delegated binding");
        self.open_inner(
            shared.stamp.clone(),
            shared.actor.clone(),
            shared.lease_id,
            open_sequence,
            binding,
            local,
            resource_streaming,
            Some(shared),
        )
    }

    fn open_inner(
        &self,
        stamp: FamilyStamp,
        authority: RuntimeFamilyAuthority,
        lease_id: Uuid,
        open_sequence: u64,
        binding: &VerifiedCurrentAccessGrant,
        local: &ValidatedOsUserLaunch,
        resource_streaming: bool,
        shared: Option<SharedFamilyBinding>,
    ) -> Result<RuntimeFamilyFrame> {
        ensure!(
            stamp.matches(binding.stamp()) && authority.valid() && !lease_id.is_nil(),
            "runtime family open refused"
        );
        let expected_owner = shared
            .as_ref()
            .map_or(authority.account_id, |proof| proof.consent.owner_account_id);
        let reject = || RuntimeFamilyFrame::OpenRejected {
            stamp: stamp.clone(),
            authority: authority.clone(),
            lease_id,
            open_sequence,
            reason: FamilyOpenRejection::Capacity,
        };
        let mut state = self.state()?;
        ensure!(
            open_sequence > state.open_sequence,
            "runtime family open replay refused"
        );
        state.open_sequence = open_sequence;
        ensure!(
            state.owner.is_none_or(|owner| owner == expected_owner),
            "runtime family account changed"
        );
        ensure!(
            !state.entries.contains_key(&lease_id)
                && !state.entries.values().any(|e| {
                    same_family_scope(
                        &e.lease.authority,
                        e.shared.as_ref(),
                        &authority,
                        shared.as_ref(),
                    )
                }),
            "duplicate runtime family lease"
        );
        // Do not hold the lease registry through filesystem/native context
        // construction. Existing owners' monotonic expiry remains autonomous.
        let config = state.config.clone();
        drop(state);
        if !context_headroom() {
            return Ok(reject());
        }
        let kernel = OsUserKernel::for_family(local, binding, resource_streaming, config)?;
        let mut state = self.state()?;
        if state.entries.try_reserve(1).is_err() {
            return Ok(reject());
        }
        ensure!(
            state.open_sequence == open_sequence
                && !state.entries.contains_key(&lease_id)
                && !state.entries.values().any(|e| {
                    same_family_scope(
                        &e.lease.authority,
                        e.shared.as_ref(),
                        &authority,
                        shared.as_ref(),
                    )
                }),
            "runtime family open admission changed"
        );
        state.owner = Some(expected_owner);
        let lease = FamilyLeaseBinding {
            stamp,
            authority,
            lease_id,
            retention_nonce: secret(),
        };
        state.entries.insert(
            lease_id,
            Entry {
                lease: lease.clone(),
                shared,
                deadline: LeaseInstant::now() + LEASE,
                last_job: 0,
                last_renewal: 0,
                core: Arc::new(Owned {
                    kernel: RwLock::new(kernel),
                    live: AtomicBool::new(true),
                    working: AtomicBool::new(false),
                }),
            },
        );
        self.shared.changed.notify_all();
        Ok(RuntimeFamilyFrame::Opened {
            lease,
            open_sequence,
        })
    }
    pub(super) fn renew(
        &self,
        lease: FamilyLeaseBinding,
        sequence: u64,
        stamp: &FullRuntimeStamp,
    ) -> Result<RuntimeFamilyFrame> {
        self.renew_inner(lease, sequence, stamp, None)
    }
    pub(super) fn renew_shared(
        &self,
        lease: FamilyLeaseBinding,
        sequence: u64,
        stamp: &FullRuntimeStamp,
        proof: &SharedFamilyBinding,
    ) -> Result<RuntimeFamilyFrame> {
        self.renew_inner(lease, sequence, stamp, Some(proof))
    }
    fn renew_inner(
        &self,
        lease: FamilyLeaseBinding,
        sequence: u64,
        stamp: &FullRuntimeStamp,
        proof: Option<&SharedFamilyBinding>,
    ) -> Result<RuntimeFamilyFrame> {
        ensure!(
            lease.matches(stamp) && sequence > 0,
            "runtime family renewal binding refused"
        );
        let mut state = self.state()?;
        let ok = if let Some(e) = state.entries.get_mut(&lease.lease_id) {
            ensure!(
                e.lease == lease && e.shared.as_ref() == proof,
                "runtime family renewal authority refused"
            );
            if e.deadline > LeaseInstant::now() && sequence > e.last_renewal {
                e.last_renewal = sequence;
                e.deadline = LeaseInstant::now() + LEASE;
                true
            } else {
                false
            }
        } else {
            false
        };
        self.shared.changed.notify_all();
        Ok(if ok {
            RuntimeFamilyFrame::Renewed {
                lease,
                renewal_sequence: sequence,
            }
        } else {
            RuntimeFamilyFrame::Unavailable {
                lease,
                operation: FamilyOperation::Renew,
                sequence: Some(sequence),
            }
        })
    }
    pub(super) fn withdraw(
        &self,
        lease: FamilyLeaseBinding,
        stamp: &FullRuntimeStamp,
    ) -> Result<RuntimeFamilyFrame> {
        self.withdraw_inner(lease, stamp, None)
    }
    pub(super) fn withdraw_shared(
        &self,
        lease: FamilyLeaseBinding,
        stamp: &FullRuntimeStamp,
        proof: &SharedFamilyBinding,
    ) -> Result<RuntimeFamilyFrame> {
        self.withdraw_inner(lease, stamp, Some(proof))
    }
    fn withdraw_inner(
        &self,
        lease: FamilyLeaseBinding,
        stamp: &FullRuntimeStamp,
        proof: Option<&SharedFamilyBinding>,
    ) -> Result<RuntimeFamilyFrame> {
        ensure!(
            lease.matches(stamp),
            "runtime family withdrawal binding refused"
        );
        let entry = {
            let mut state = self.state()?;
            if let Some(e) = state.entries.get(&lease.lease_id) {
                ensure!(
                    e.lease == lease && e.shared.as_ref() == proof,
                    "runtime family withdrawal authority refused"
                );
            }
            remove(&mut state, lease.lease_id)
        };
        let confirmed = if let Some(e) = entry {
            let core = e.core.clone();
            cleanup(&self.shared, e)?;
            !core.working.load(Ordering::Acquire)
        } else {
            false
        };
        self.shared.changed.notify_all();
        Ok(if confirmed {
            RuntimeFamilyFrame::Withdrawn { lease }
        } else {
            RuntimeFamilyFrame::Unavailable {
                lease,
                operation: FamilyOperation::Withdraw,
                sequence: None,
            }
        })
    }
    /// Remove and cancel only currently delegated handles returned from
    /// the native receipt registry. Never cancel an ordinary owner lease.
    pub(super) fn revoke_shared(&self, ids: &[Uuid]) -> Result<()> {
        let mut state = self.state()?;
        let mut entries = Vec::new();
        for id in ids {
            if state
                .entries
                .get(id)
                .is_some_and(|entry| entry.shared.is_some())
            {
                if let Some(entry) = remove(&mut state, *id) {
                    entries.push(entry);
                }
            }
        }
        drop(state);
        cleanup_all(&self.shared, entries)
    }

    pub(super) fn live_reply(&self, frame: RuntimeFamilyFrame) -> Result<RuntimeFamilyFrame> {
        if let RuntimeFamilyFrame::Reply {
            lease,
            job_sequence,
            ..
        } = &frame
        {
            let state = self.state()?;
            if !state
                .entries
                .get(&lease.lease_id)
                .is_some_and(|e| e.lease == *lease && e.deadline > LeaseInstant::now())
            {
                return Ok(RuntimeFamilyFrame::Unavailable {
                    lease: lease.clone(),
                    operation: FamilyOperation::Job,
                    sequence: Some(*job_sequence),
                });
            }
        }
        Ok(frame)
    }
    pub(super) fn job(
        &self,
        lease: FamilyLeaseBinding,
        sequence: u64,
        job: VerifiedFullJob,
        refusal: Option<&str>,
    ) -> Result<oneshot::Receiver<Result<RuntimeFamilyFrame>>> {
        self.job_inner(lease, sequence, job, refusal, None)
    }
    pub(super) fn job_shared(
        &self,
        lease: FamilyLeaseBinding,
        sequence: u64,
        job: VerifiedFullJob,
        refusal: Option<&str>,
        proof: &SharedFamilyBinding,
    ) -> Result<oneshot::Receiver<Result<RuntimeFamilyFrame>>> {
        self.job_inner(lease, sequence, job, refusal, Some(proof))
    }
    fn job_inner(
        &self,
        lease: FamilyLeaseBinding,
        sequence: u64,
        job: VerifiedFullJob,
        refusal: Option<&str>,
        proof: Option<&SharedFamilyBinding>,
    ) -> Result<oneshot::Receiver<Result<RuntimeFamilyFrame>>> {
        ensure!(
            lease.matches(job.stamp()) && sequence > 0,
            "runtime family job binding refused"
        );
        let (tx, rx) = oneshot::channel();
        let unavailable = || RuntimeFamilyFrame::Unavailable {
            lease: lease.clone(),
            operation: FamilyOperation::Job,
            sequence: Some(sequence),
        };
        let make_reply = |result: Value| RuntimeFamilyFrame::Reply {
            lease: lease.clone(),
            job_sequence: sequence,
            reply: FullRuntimeReply {
                device_id: job.stamp().device_id(),
                access_grant: job.stamp().access_grant().clone(),
                session_generation: job.stamp().session_generation(),
                id: job.id(),
                result,
            },
        };
        let mut state = self.state()?;
        let Some(e) = state.entries.get_mut(&lease.lease_id) else {
            let _ = tx.send(Ok(unavailable()));
            return Ok(rx);
        };
        ensure!(
            e.lease == lease && e.shared.as_ref() == proof,
            "runtime family job authority refused"
        );
        if e.deadline <= LeaseInstant::now() {
            let _ = tx.send(Ok(unavailable()));
            return Ok(rx);
        }
        if sequence <= e.last_job {
            let _ = tx.send(Ok(make_reply(fail(
                "duplicate family job sequence; not executed again",
            ))));
            return Ok(rx);
        }
        e.last_job = sequence;
        if proof.is_some()
            && !ai_commander_protocol::shared_tools::shared_runtime_tool(
                job.tool(),
                job.arguments(),
            )
        {
            let _ = tx.send(Ok(make_reply(fail(
                "tool unavailable in delegated runtime",
            ))));
            return Ok(rx);
        }
        if let Some(reason) = refusal {
            let _ = tx.send(Ok(make_reply(fail(reason))));
            return Ok(rx);
        }
        // One native foreground invocation per device, as before, even if a
        // disconnected invocation is still completing. No delayed admission.
        if self.shared.job_active.load(Ordering::Acquire) {
            let _ = tx.send(Ok(make_reply(fail(
                "previous native invocation still finishing; job not executed",
            ))));
            return Ok(rx);
        }
        let core = e.core.clone();
        let slot = match job.tool() {
            "start_process" => Some(0),
            "start_search" => Some(1),
            "read_file" | "list_directory"
                if job.arguments().get("streaming").and_then(Value::as_bool) == Some(true)
                    && job.arguments().get("cursor").is_none() =>
            {
                Some(2)
            }
            _ => None,
        };
        if let Some(i) = slot {
            let mut usage = [0usize; 3];
            let limits = OsUserKernel::family_limits();
            for entry in state.entries.values() {
                let sample = entry
                    .core
                    .kernel
                    .try_read()
                    .map(|k| k.family_usage())
                    .unwrap_or(limits);
                for i in 0..3 {
                    usage[i] = usage[i].saturating_add(sample[i]);
                }
            }

            if usage[i] >= limits[i] || !context_headroom() {
                let _ = tx.send(Ok(make_reply(fail(
                    "native active resource budget busy; job not executed",
                ))));
                return Ok(rx);
            }
        }
        ensure!(
            self.shared
                .job_active
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok(),
            "native family admission race"
        );
        core.working.store(true, Ordering::Release);
        drop(state);
        let shared = self.shared.clone();
        tokio::task::spawn_blocking(move || {
            struct Finish(Arc<Shared>, Arc<Owned>);
            impl Drop for Finish {
                fn drop(&mut self) {
                    self.1.working.store(false, Ordering::Release);
                    self.0.job_active.store(false, Ordering::Release);
                    self.0.changed.notify_all();
                }
            }
            let _finish = Finish(shared.clone(), core.clone());
            let result = (|| -> Result<RuntimeFamilyFrame> {
                let result = if core.live.load(Ordering::Acquire) {
                    core.kernel
                        .read()
                        .map_err(|_| anyhow::anyhow!("native family kernel unavailable"))?
                        .invoke(&job)
                } else {
                    fail("runtime family no longer live")
                };
                if !core.live.load(Ordering::Acquire) {
                    // An already-admitted synchronous operation can have
                    // committed effects; do not disclose or replay its result.
                    if let Err(e) = core.close() {
                        shared.failed.store(true, Ordering::Release);
                        return Err(e);
                    }
                    return Ok(RuntimeFamilyFrame::Unavailable {
                        lease,
                        operation: FamilyOperation::Job,
                        sequence: Some(sequence),
                    });
                }
                Ok(RuntimeFamilyFrame::Reply {
                    lease,
                    job_sequence: sequence,
                    reply: FullRuntimeReply {
                        device_id: job.stamp().device_id(),
                        access_grant: job.stamp().access_grant().clone(),
                        session_generation: job.stamp().session_generation(),
                        id: job.id(),
                        result,
                    },
                })
            })();
            drop(_finish);
            let _ = tx.send(result);
        });
        Ok(rx)
    }
}
impl Drop for RuntimeFamilies {
    fn drop(&mut self) {
        let _ = self.clear();
        if let Ok(mut state) = self.shared.state.lock() {
            state.stop = true;
            self.shared.changed.notify_all();
        }
        if let Some(reaper) = self.reaper.take() {
            let _ = reaper.join();
        }
    }
}

#[cfg(test)]
mod shared_scope_tests {
    use super::*;
    use crate::shared_space_local::NativeShareState;
    use ai_commander_protocol::{
        shared_space::{
            SharedDeviceConsent, SharedSpaceConsentDecision, SharedSpaceConsentRequest,
        },
        wire::{AccessGrant, AccessMode},
    };

    fn pair() -> OsUserPairRecord {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        serde_json::from_value(serde_json::json!({
            "version": 1,
            "local_receipt": {
                "access_mode": "os-user",
                "consent_version": 1,
                "consent_subject": "uid:1000",
                "cwd": "/tmp",
                "relay_origin": "https://example.invalid"
            },
            "device_id": Uuid::new_v4(),
            "device_token": URL_SAFE_NO_PAD.encode([7; 32]),
            "access_grant": {
                "mode": "full_current_account_v1",
                "grant_id": Uuid::new_v4(),
                "epoch": 1,
                "client_id_digest": "a".repeat(64)
            }
        }))
        .unwrap()
    }

    fn authority() -> RuntimeFamilyAuthority {
        RuntimeFamilyAuthority {
            account_id: Uuid::new_v4(),
            client_id_digest: [8; 32],
            oauth_family_id: Uuid::new_v4(),
        }
    }

    fn grant() -> AccessGrant {
        AccessGrant::new(
            AccessMode::FullCurrentAccountV1,
            Uuid::new_v4(),
            1,
            "a".repeat(64),
        )
        .unwrap()
    }

    #[test]
    fn exact_scope_is_not_actor_only_or_lease_id() {
        let actor = authority();
        let stamp = FamilyStamp {
            device_id: Uuid::new_v4(),
            access_grant: grant(),
            session_generation: Uuid::new_v4(),
        };
        let first = SharedFamilyBinding {
            stamp: stamp.clone(),
            consent: SharedDeviceConsent {
                device_id: stamp.device_id,
                access_grant: stamp.access_grant.clone(),
                owner_account_id: Uuid::new_v4(),
                space_id: Uuid::new_v4(),
                share_epoch: Uuid::new_v4(),
                local_consent_id: Uuid::new_v4(),
            },
            actor: actor.clone(),
            member_epoch: Uuid::new_v4(),
            lease_id: Uuid::new_v4(),
        };
        let same = |other: &SharedFamilyBinding| {
            same_family_scope(&actor, Some(&first), &other.actor, Some(other))
        };
        let mut second = first.clone();
        second.lease_id = Uuid::new_v4();
        assert!(same(&second));

        second = first.clone();
        second.consent.space_id = Uuid::new_v4();
        assert!(!same(&second));
        second = first.clone();
        second.consent.share_epoch = Uuid::new_v4();
        assert!(!same(&second));
        second = first.clone();
        second.consent.local_consent_id = Uuid::new_v4();
        assert!(!same(&second));
        second = first.clone();
        second.member_epoch = Uuid::new_v4();
        assert!(!same(&second));
        second = first.clone();
        second.actor.oauth_family_id = Uuid::new_v4();
        assert!(!same(&second));
        second = first.clone();
        second.actor.client_id_digest = [4; 32];
        assert!(!same(&second));
        second = first.clone();
        second.actor.account_id = Uuid::new_v4();
        assert!(!same(&second));
        assert!(!same_family_scope(&actor, Some(&first), &actor, None));
        assert!(!same_family_scope(&actor, None, &actor, Some(&first)));
        assert!(same_family_scope(&actor, None, &actor, None));
    }

    #[test]
    fn same_actor_two_native_receipts_revoke_only_exact_lease() -> Result<()> {
        let pair = pair();
        let stamp = FamilyStamp {
            device_id: pair.device_id(),
            access_grant: pair.access_grant().clone(),
            session_generation: Uuid::new_v4(),
        };
        let owner = Uuid::new_v4();
        let actor = authority();
        let mut registry = NativeShareState::default();
        registry.start(stamp.clone())?;
        let mut authorize = || -> Result<SharedFamilyBinding> {
            let request = SharedSpaceConsentRequest {
                request_id: Uuid::new_v4(),
                owner_account_id: owner,
                space_id: Uuid::new_v4(),
                space_name: "Synthetic sibling".into(),
                share_epoch: Uuid::new_v4(),
                stamp: stamp.clone(),
            };
            let SharedSpaceConsentDecision::Approved { consent, .. } =
                registry.approve_locally(&pair, &request, |_| Ok(()))?
            else {
                anyhow::bail!("expected exact synthetic local receipt");
            };
            Ok(SharedFamilyBinding {
                stamp: stamp.clone(),
                consent,
                actor: actor.clone(),
                member_epoch: Uuid::new_v4(),
                lease_id: Uuid::new_v4(),
            })
        };
        let first = authorize()?;
        let second = authorize()?;
        assert!(!same_family_scope(
            &first.actor,
            Some(&first),
            &second.actor,
            Some(&second),
        ));
        registry.open(&pair, first.clone(), 1)?;
        registry.open(&pair, second.clone(), 2)?;
        assert!(registry.permits(&first) && registry.permits(&second));
        assert_eq!(
            registry.revoke_member(&first.consent, &stamp, actor.account_id, first.member_epoch,)?,
            vec![first.lease_id],
        );
        assert!(!registry.permits(&first));
        assert!(registry.permits(&second));

        let mut stale = first.clone();
        stale.lease_id = Uuid::new_v4();
        assert!(registry.open(&pair, stale, 3).is_err());

        let mut new_generation = stamp.clone();
        new_generation.session_generation = Uuid::new_v4();
        assert_eq!(registry.start(new_generation)?, vec![second.lease_id]);
        assert!(!registry.permits(&second));
        Ok(())
    }
}
