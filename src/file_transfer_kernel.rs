//! Bounded binary transfer using existing locally-consented OS path guard.
//! Each kernel owns exactly one transfer independently from normal MCP tools.
use crate::{
    full_runtime_client::ValidatedOsUserLaunch,
    os_user_path::{OsUserPathContext, OsUserPathIntent, ResolvedOsUserPath, TransferTemp},
};
use anyhow::{Context, Result, bail, ensure};
#[cfg(test)]
use sha2::{Digest, Sha256};
use std::{
    fs::{File, Metadata},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};
const MAX_BYTES: u64 = 1024 * 1024 * 1024;
const CHUNK_BYTES: usize = 1024 * 1024;
const LIFETIME: Duration = Duration::from_secs(600);
const UNSET: u64 = u64::MAX;
const EXTENDED_MAX_BYTES: u64 = i64::MAX as u64;
// SHA-256 encodes its bit length in an unsigned 64-bit suffix. This is
// a cryptographic intrinsic bound, not a configured transfer size cap.
const SHA256_MAX_BYTES: u64 = u64::MAX / 8;

/// Lock-free bounded progress and expiry observation, separate from the
/// worker's kernel mutex. A hash report exists only while hashing; reset
/// never renews the transfer. Only real, newly processed bytes renew v2.
pub(crate) struct TransferProgress {
    epoch: Instant,
    extended: bool,
    legacy_start: AtomicU64,
    last_activity: AtomicU64,
    hash_total: AtomicU64,
    hash_processed: AtomicU64,
}
impl TransferProgress {
    fn new(extended: bool) -> Self {
        Self {
            epoch: Instant::now(),
            extended,
            legacy_start: AtomicU64::new(UNSET),
            last_activity: AtomicU64::new(0),
            hash_total: AtomicU64::new(UNSET),
            hash_processed: AtomicU64::new(0),
        }
    }
    fn now(&self) -> u64 {
        self.epoch.elapsed().as_nanos().min((UNSET - 1) as u128) as u64
    }
    fn max_bytes(&self) -> u64 {
        if self.extended {
            EXTENDED_MAX_BYTES
        } else {
            MAX_BYTES
        }
    }
    fn start_legacy(&self, start: Instant) {
        if !self.extended {
            let tick = start
                .saturating_duration_since(self.epoch)
                .as_nanos()
                .min((UNSET - 1) as u128) as u64;
            self.legacy_start.store(tick, Ordering::Release);
        }
    }
    fn clear_legacy(&self) {
        if !self.extended {
            self.legacy_start.store(UNSET, Ordering::Release);
        }
    }
    fn note_bytes(&self, bytes: u64) {
        if self.extended && bytes != 0 {
            self.last_activity.fetch_max(self.now(), Ordering::Release);
        }
    }
    fn expired_at(&self, now: u64) -> bool {
        let stamp = if self.extended {
            self.last_activity.load(Ordering::Acquire)
        } else {
            self.legacy_start.load(Ordering::Acquire)
        };
        stamp != UNSET && now.saturating_sub(stamp) > LIFETIME.as_nanos() as u64
    }
    pub(crate) fn expired(&self) -> bool {
        self.expired_at(self.now())
    }
    pub(crate) fn snapshot(&self) -> Option<(u64, u64)> {
        let total = self.hash_total.load(Ordering::Acquire);
        if total == UNSET {
            return None;
        }
        let processed = self.hash_processed.load(Ordering::Acquire);
        if processed <= total && self.hash_total.load(Ordering::Acquire) == total {
            Some((processed, total))
        } else {
            None
        }
    }
    pub(crate) fn reset(&self) {
        self.hash_total.store(UNSET, Ordering::Release);
    }
    fn begin_hash(&self, total: u64) -> HashProgress<'_> {
        self.reset();
        self.hash_processed.store(0, Ordering::Relaxed);
        self.hash_total.store(total, Ordering::Release);
        HashProgress(self)
    }
    fn operation_expired(&self, deadline: Option<Instant>) -> bool {
        deadline.map_or_else(|| self.expired(), |end| Instant::now() > end)
    }
}
struct HashProgress<'a>(&'a TransferProgress);
impl HashProgress<'_> {
    fn advanced(&self, processed: u64, bytes: u64) {
        self.0.hash_processed.store(processed, Ordering::Release);
        self.0.note_bytes(bytes);
    }
}
impl Drop for HashProgress<'_> {
    fn drop(&mut self) {
        self.0.reset();
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TransferMetadata {
    pub(crate) size: u64,
    pub(crate) sha256: String,
    pub(crate) offset: u64,
}
#[derive(Eq, PartialEq)]
struct SourceVersion {
    length: u64,
    modified: SystemTime,
    #[cfg(target_os = "linux")]
    ctime: (i64, i64),
}
fn version(m: Metadata) -> Result<SourceVersion> {
    #[cfg(target_os = "linux")]
    use std::os::unix::fs::MetadataExt;
    Ok(SourceVersion {
        length: m.len(),
        modified: m.modified()?,
        #[cfg(target_os = "linux")]
        ctime: (m.ctime(), m.ctime_nsec()),
    })
}
fn hash_file(
    file: &mut File,
    size: u64,
    cancelled: &AtomicBool,
    deadline: Option<Instant>,
    progress: &TransferProgress,
    fixture_open: bool,
) -> Result<String> {
    ensure!(
        size <= SHA256_MAX_BYTES,
        "transfer exceeds intrinsic SHA-256 message length"
    );
    ensure!(
        size <= progress.max_bytes() && file.metadata()?.len() == size,
        "transfer size changed or exceeds limit"
    );
    file.seek(SeekFrom::Start(0))?;
    let stage = progress.begin_hash(size);
    // Disposable debug-only real-I/O pacing; never invent progress or
    // enable from a release binary/ordinary public TLS connection.
    #[cfg(debug_assertions)]
    let fixture_start = (fixture_open
        && progress.extended
        && size >= 512 * 1024
        && crate::tls_client::explicit_ca()
        && std::env::var("AIC_TEST_FAMILY_SLOW_HASH").ok().as_deref() == Some("1"))
    .then(Instant::now);
    #[cfg(not(debug_assertions))]
    let _ = fixture_open;
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    let mut remaining = size;
    let mut bytes = [0u8; 256 * 1024];
    while remaining > 0 {
        ensure!(
            !cancelled.load(Ordering::Acquire) && !progress.operation_expired(deadline),
            "transfer cancelled or expired while hashing"
        );
        let n = remaining.min(bytes.len() as u64) as usize;
        file.read_exact(&mut bytes[..n])?;
        digest.update(&bytes[..n]);
        if progress.extended {
            ensure!(
                !cancelled.load(Ordering::Acquire) && !progress.expired(),
                "transfer cancelled or inactive while hashing"
            );
        }
        remaining -= n as u64;
        stage.advanced(size - remaining, n as u64);
        #[cfg(debug_assertions)]
        if let Some(start) = fixture_start {
            // Pace *actual verified read bytes* across 36 seconds. The
            // ordinary hash loop and real cancellation/expiry remain active.
            let elapsed = (36_000u128 * (size - remaining) as u128) / (size as u128);
            let until = start + Duration::from_millis(elapsed as u64);
            while Instant::now() < until {
                ensure!(
                    !cancelled.load(Ordering::Acquire) && !progress.operation_expired(deadline),
                    "transfer cancelled or expired while hashing"
                );
                std::thread::sleep(
                    until
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(10)),
                );
            }
        }
    }
    ensure!(
        file.read(&mut bytes[..1])? == 0 && file.metadata()?.len() == size,
        "transfer file length changed"
    );
    ensure!(
        !cancelled.load(Ordering::Acquire) && !progress.operation_expired(deadline),
        "transfer cancelled or expired while hashing"
    );
    let digest = digest.finish();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(64);
    for &byte in digest.as_ref() {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 15) as usize] as char);
    }
    Ok(encoded)
}
fn valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn path_valid(path: &str) -> Result<()> {
    ensure!(
        !path.is_empty() && path.len() <= 4096 && !path.contains('\0'),
        "invalid transfer path"
    );
    Ok(())
}
enum Transfer {
    Read {
        resolved: ResolvedOsUserPath,
        file: File,
        version: SourceVersion,
        meta: TransferMetadata,
    },
    Write {
        resolved: ResolvedOsUserPath,
        temp: TransferTemp,
        meta: TransferMetadata,
    },
    Finished {
        meta: TransferMetadata,
        destination: bool,
    },
    Cancelled {
        meta: TransferMetadata,
        destination: bool,
    },
}
pub(crate) struct TransferKernel {
    local: ValidatedOsUserLaunch,
    context: OsUserPathContext,
    opened: Option<Instant>,
    transfer: Option<Transfer>,
    cancelled: Arc<AtomicBool>,
    progress: Arc<TransferProgress>,
}
impl TransferKernel {
    pub(crate) fn new(local: &ValidatedOsUserLaunch) -> Result<Self> {
        Self::new_with_capacity(local, false)
    }
    pub(crate) fn new_with_capacity(local: &ValidatedOsUserLaunch, extended: bool) -> Result<Self> {
        local.validate_current()?;
        #[cfg(target_os = "linux")]
        let context = if local.receipt().is_linux_root() {
            OsUserPathContext::new_linux_root(local.cwd(), local.home(), local.protected_paths())?
        } else {
            OsUserPathContext::new(local.cwd(), local.home(), local.protected_paths())?
        };
        #[cfg(windows)]
        let context = OsUserPathContext::new(local.cwd(), local.home(), local.protected_paths())?;
        Ok(Self {
            local: local.clone(),
            context,
            opened: None,
            transfer: None,
            cancelled: Arc::new(AtomicBool::new(false)),
            progress: Arc::new(TransferProgress::new(extended)),
        })
    }
    pub(crate) fn progress_handle(&self) -> Arc<TransferProgress> {
        Arc::clone(&self.progress)
    }
    pub(crate) fn expired(&self) -> bool {
        if self.progress.extended {
            self.progress.expired()
        } else {
            self.opened.is_some_and(|start| start.elapsed() > LIFETIME)
        }
    }
    fn live(&self) -> Result<()> {
        self.local.validate_current()?;
        ensure!(
            !self.cancelled.load(Ordering::Acquire),
            "transfer cancelled"
        );
        ensure!(!self.expired(), "transfer lifetime exceeded");
        Ok(())
    }
    pub(crate) fn open_read(&mut self, path: &str) -> Result<TransferMetadata> {
        self.live()?;
        path_valid(path)?;
        ensure!(self.transfer.is_none(), "transfer already opened");
        let resolved = self
            .context
            .resolve(Path::new(path), OsUserPathIntent::Entry)?;
        let mut file = self.context.open_transfer_source(&resolved)?;
        let source_version = version(file.metadata()?)?;
        ensure!(
            source_version.length <= self.progress.max_bytes(),
            "transfer source exceeds limit"
        );
        ensure!(
            source_version.length <= SHA256_MAX_BYTES,
            "transfer exceeds intrinsic SHA-256 message length"
        );
        let start = Instant::now();
        self.progress.start_legacy(start);
        let deadline = (!self.progress.extended).then_some(start + LIFETIME);
        let result = (|| -> Result<TransferMetadata> {
            let sha256 = hash_file(
                &mut file,
                source_version.length,
                &self.cancelled,
                deadline,
                &self.progress,
                true,
            )?;
            self.context.verify_transfer_source(&resolved, &file)?;
            ensure!(
                version(file.metadata()?)? == source_version,
                "transfer source changed while hashing"
            );
            if self.progress.extended {
                self.live()?;
            }
            let meta = TransferMetadata {
                size: source_version.length,
                sha256,
                offset: 0,
            };
            self.transfer = Some(Transfer::Read {
                resolved,
                file,
                version: source_version,
                meta: meta.clone(),
            });
            self.opened = Some(start);
            Ok(meta)
        })();
        if result.is_err() {
            self.progress.clear_legacy();
        }
        result
    }
    pub(crate) fn open_write(
        &mut self,
        path: &str,
        size: u64,
        sha256: &str,
        overwrite: bool,
    ) -> Result<TransferMetadata> {
        self.live()?;
        path_valid(path)?;
        ensure!(self.transfer.is_none(), "transfer already opened");
        ensure!(
            size <= self.progress.max_bytes() && valid_hash(sha256),
            "invalid transfer size or digest"
        );
        ensure!(
            size <= SHA256_MAX_BYTES,
            "transfer exceeds intrinsic SHA-256 message length"
        );
        // Conditional atomic replacement of an exact destination identity is
        // not verified. Never weaken to check-then-replace or delete first.
        ensure!(
            !overwrite,
            "transfer overwrite unsupported; use unoccupied destination"
        );
        let resolved = self
            .context
            .resolve(Path::new(path), OsUserPathIntent::Entry)?;
        let temp = self.context.create_transfer_temp(&resolved)?;
        if self.progress.extended {
            self.live()?;
        }
        let meta = TransferMetadata {
            size,
            sha256: sha256.to_owned(),
            offset: 0,
        };
        self.transfer = Some(Transfer::Write {
            resolved,
            temp,
            meta: meta.clone(),
        });
        let start = Instant::now();
        self.opened = Some(start);
        self.progress.start_legacy(start);
        Ok(meta)
    }
    pub(crate) fn read(&mut self, offset: u64, limit: u32) -> Result<Vec<u8>> {
        self.live()?;
        ensure!(
            limit > 0 && limit as usize <= CHUNK_BYTES,
            "invalid transfer chunk limit"
        );
        let Some(Transfer::Read {
            resolved,
            file,
            version: expected,
            meta,
        }) = self.transfer.as_mut()
        else {
            bail!("transfer source not active")
        };
        ensure!(
            offset <= meta.offset && offset <= meta.size,
            "invalid transfer read offset"
        );
        self.context.verify_transfer_source(resolved, file)?;
        ensure!(
            version(file.metadata()?)? == *expected,
            "transfer source changed"
        );
        let mut bytes = vec![0; ((meta.size - offset).min(limit as u64)) as usize];
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut bytes)?;
        self.context.verify_transfer_source(resolved, file)?;
        ensure!(
            version(file.metadata()?)? == *expected,
            "transfer source changed"
        );
        self.local.validate_current()?;
        ensure!(
            !self.cancelled.load(Ordering::Acquire),
            "transfer cancelled during read"
        );
        if self.progress.extended {
            ensure!(!self.progress.expired(), "transfer inactive during read");
        }
        let end = offset
            .checked_add(bytes.len() as u64)
            .context("transfer chunk offset overflow")?;
        let advanced = end.saturating_sub(meta.offset);
        meta.offset = meta.offset.max(end);
        self.progress.note_bytes(advanced);
        Ok(bytes)
    }
    pub(crate) fn write(&mut self, offset: u64, data: &[u8]) -> Result<u64> {
        self.live()?;
        ensure!(
            !data.is_empty() && data.len() <= CHUNK_BYTES,
            "invalid transfer chunk length"
        );
        let Some(Transfer::Write {
            resolved,
            temp,
            meta,
        }) = self.transfer.as_mut()
        else {
            bail!("transfer destination not active")
        };
        self.context.revalidate(resolved)?;
        let end = offset
            .checked_add(data.len() as u64)
            .context("transfer chunk offset overflow")?;
        ensure!(
            offset <= meta.offset && end <= meta.size,
            "invalid transfer write offset"
        );
        let file = &mut temp.file;
        file.seek(SeekFrom::Start(offset))?;
        if offset < meta.offset {
            ensure!(end <= meta.offset, "overlapping transfer write refused");
            let mut old = vec![0; data.len()];
            file.read_exact(&mut old)?;
            ensure!(old == data, "duplicate transfer chunk data differs");
            if self.progress.extended {
                ensure!(
                    !self.cancelled.load(Ordering::Acquire) && !self.progress.expired(),
                    "transfer cancelled or inactive during replay"
                );
            }
            return Ok(meta.offset);
        }
        file.write_all(data)?;
        self.context.revalidate(resolved)?;
        self.local.validate_current()?;
        ensure!(
            !self.cancelled.load(Ordering::Acquire),
            "transfer cancelled during write"
        );
        if self.progress.extended {
            ensure!(!self.progress.expired(), "transfer inactive during write");
        }
        meta.offset = end;
        self.progress.note_bytes(data.len() as u64);
        Ok(end)
    }
    pub(crate) fn finish(&mut self) -> Result<TransferMetadata> {
        self.local.validate_current()?;
        if let Some(Transfer::Finished { meta, .. }) = &self.transfer {
            return Ok(meta.clone());
        }
        self.live()?;
        let opened = self.opened.context("transfer opening time missing")?;
        let deadline = (!self.progress.extended).then_some(opened + LIFETIME);
        match self.transfer.as_mut().context("transfer not opened")? {
            Transfer::Finished { meta, .. } => return Ok(meta.clone()),
            Transfer::Cancelled { .. } => bail!("transfer cancelled"),
            Transfer::Read {
                resolved,
                file,
                version: expected,
                meta,
            } => {
                ensure!(meta.offset == meta.size, "transfer source incomplete");
                self.context.verify_transfer_source(resolved, file)?;
                ensure!(
                    version(file.metadata()?)? == *expected,
                    "transfer source changed"
                );
                ensure!(
                    hash_file(
                        file,
                        meta.size,
                        &self.cancelled,
                        deadline,
                        &self.progress,
                        false
                    )? == meta.sha256,
                    "transfer source digest changed"
                );
                self.context.verify_transfer_source(resolved, file)?;
                ensure!(
                    version(file.metadata()?)? == *expected,
                    "transfer source changed"
                );
                self.local.validate_current()?;
            }
            Transfer::Write {
                resolved,
                temp,
                meta,
            } => {
                ensure!(meta.offset == meta.size, "transfer destination incomplete");
                self.context.revalidate(resolved)?;
                ensure!(
                    hash_file(
                        &mut temp.file,
                        meta.size,
                        &self.cancelled,
                        deadline,
                        &self.progress,
                        false,
                    )? == meta.sha256,
                    "transfer destination digest mismatch"
                );
                temp.file.sync_all()?;
                self.local.validate_current()?;
                ensure!(
                    !self.cancelled.load(Ordering::Acquire)
                        && !self.progress.operation_expired(deadline),
                    "transfer cancelled or expired before publication"
                );
                self.context.publish_transfer_temp(resolved, temp)?;
            }
        }
        let meta = self.status().context("transfer metadata missing")?;
        let destination = self.is_destination();
        self.transfer = Some(Transfer::Finished {
            meta: meta.clone(),
            destination,
        });
        Ok(meta)
    }
    pub(crate) fn cancel(&mut self) -> Result<()> {
        if self.is_finished() || self.is_cancelled() {
            return Ok(());
        }
        self.cancelled.store(true, Ordering::Release);
        if let Some(meta) = self.status() {
            let destination = self.is_destination();
            if let Some(Transfer::Write { temp, .. }) = self.transfer.as_mut() {
                temp.cancel()?;
            }
            self.transfer = Some(Transfer::Cancelled { meta, destination });
        }
        Ok(())
    }
    pub(crate) fn cancellation_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancelled)
    }
    pub(crate) fn status(&self) -> Option<TransferMetadata> {
        self.transfer.as_ref().map(|state| match state {
            Transfer::Read { meta, .. }
            | Transfer::Write { meta, .. }
            | Transfer::Finished { meta, .. }
            | Transfer::Cancelled { meta, .. } => meta.clone(),
        })
    }
    pub(crate) fn is_destination(&self) -> bool {
        match &self.transfer {
            Some(Transfer::Write { .. }) => true,
            Some(
                Transfer::Finished { destination, .. } | Transfer::Cancelled { destination, .. },
            ) => *destination,
            _ => false,
        }
    }
    pub(crate) fn is_finished(&self) -> bool {
        matches!(self.transfer, Some(Transfer::Finished { .. }))
    }
    pub(crate) fn is_cancelled(&self) -> bool {
        matches!(self.transfer, Some(Transfer::Cancelled { .. }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        local_policy::os_user::{LegacyScope, OsUserReceiptV3},
        os_user_identity::actual_subject,
    };
    use std::{fs, path::PathBuf};
    struct Fixture {
        root: PathBuf,
        local: ValidatedOsUserLaunch,
    }
    impl Fixture {
        fn new() -> Result<Self> {
            let subject = actual_subject(false)?;
            let root =
                std::env::temp_dir().join(format!("aic-binary-transfer-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&root)?;
            let root = root.canonicalize()?;
            let protected = root.join("protected");
            fs::create_dir(&protected)?;
            fs::write(protected.join("secret"), b"not a transfer source")?;
            let origin = "https://synthetic.invalid";
            let receipt = OsUserReceiptV3::from_confirmed_local_install(&subject, &root, origin)?;
            let local = ValidatedOsUserLaunch::from_installed(
                receipt.launch_version(),
                &receipt,
                &root,
                origin,
                LegacyScope::default(),
                &protected,
            )?;
            Ok(Self { root, local })
        }
        fn kernel(&self) -> Result<TransferKernel> {
            TransferKernel::new(&self.local)
        }
        fn partials(&self) -> Result<usize> {
            Ok(fs::read_dir(&self.root)?
                .filter_map(|e| e.ok())
                .filter(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .starts_with(".aic-transfer-")
                })
                .count())
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
    #[test]
    fn actual_native_binary_transfer_guarded() -> Result<()> {
        if actual_subject(false).is_err() {
            eprintln!("ordinary native fixture account required");
            return Ok(());
        }
        let f = Fixture::new()?;
        let data: Vec<u8> = (0..CHUNK_BYTES + 37).map(|n| (n % 256) as u8).collect();
        fs::write(f.root.join("source.bin"), &data)?;
        let expected = format!("{:x}", Sha256::digest(&data));
        let mut source = f.kernel()?;
        let opened = source.open_read("source.bin")?;
        assert_eq!(opened.sha256, expected);
        let mut dest = f.kernel()?;
        dest.open_write("sink.bin", opened.size, &opened.sha256, false)?;
        assert!(dest.write(10, b"not sequential").is_err());
        let first = source.read(0, CHUNK_BYTES as u32)?;
        assert_eq!(dest.write(0, &first)?, first.len() as u64);
        assert_eq!(dest.write(0, &first)?, first.len() as u64);
        assert!(dest.write(0, b"wrong duplicate").is_err());
        assert_eq!(source.read(0, 5)?, first[..5]);
        let tail = source.read(first.len() as u64, CHUNK_BYTES as u32)?;
        assert_eq!(dest.write(first.len() as u64, &tail)?, opened.size);
        assert!(!f.root.join("sink.bin").exists());
        assert_eq!(source.finish()?.sha256, expected);
        assert_eq!(dest.finish()?.sha256, expected);
        assert_eq!(dest.finish()?.size, opened.size);
        assert_eq!(fs::read(f.root.join("sink.bin"))?, data);
        assert_eq!(f.partials()?, 0);
        fs::write(f.root.join("mutable.bin"), b"before")?;
        let mut mutable = f.kernel()?;
        mutable.open_read("mutable.bin")?;
        #[cfg(target_os = "linux")]
        {
            fs::write(f.root.join("mutable.bin"), b"longer-after")?;
            assert!(mutable.read(0, 4).is_err());
        }
        #[cfg(windows)]
        assert!(fs::write(f.root.join("mutable.bin"), b"after").is_err());
        mutable.cancel()?;
        fs::write(f.root.join("replace.bin"), b"old")?;
        let mut replaced = f.kernel()?;
        replaced.open_read("replace.bin")?;
        #[cfg(target_os = "linux")]
        {
            fs::rename(f.root.join("replace.bin"), f.root.join("formerly.bin"))?;
            fs::write(f.root.join("replace.bin"), b"new")?;
            assert!(replaced.read(0, 3).is_err());
        }
        #[cfg(windows)]
        assert!(fs::rename(f.root.join("replace.bin"), f.root.join("formerly.bin")).is_err());
        replaced.cancel()?;
        let mut conflict = f.kernel()?;
        assert!(
            conflict
                .open_write("too-large.bin", MAX_BYTES + 1, &expected, false)
                .is_err()
        );
        assert!(
            conflict
                .open_write("bad-digest.bin", 1, "bad", false)
                .is_err()
        );
        assert!(
            conflict
                .open_write("sink.bin", 0, &format!("{:x}", Sha256::digest([])), false)
                .is_err()
        );
        assert!(conflict.open_write("sink.bin", 0, &expected, true).is_err());
        assert!(conflict.open_read("protected/secret").is_err());
        assert!(
            conflict
                .open_write("protected/new", 0, &expected, false)
                .is_err()
        );
        fs::hard_link(f.root.join("protected/secret"), f.root.join("alias"))?;
        assert!(conflict.open_read("alias").is_err());
        #[cfg(target_os = "linux")]
        {
            std::os::unix::fs::symlink(f.root.join("source.bin"), f.root.join("link"))?;
            assert!(conflict.open_read("link").is_err());
        }
        fs::hard_link(f.root.join("source.bin"), f.root.join("source-alias"))?;
        assert!(conflict.open_read("source-alias").is_err());
        let mut wrong = f.kernel()?;
        wrong.open_write("wrong.bin", 1, &format!("{:x}", Sha256::digest([0])), false)?;
        wrong.write(0, &[1])?;
        assert!(wrong.finish().is_err());
        wrong.cancel()?;
        assert!(!f.root.join("wrong.bin").exists());
        assert_eq!(f.partials()?, 0);
        let mut race = f.kernel()?;
        race.open_write("race.bin", 1, &format!("{:x}", Sha256::digest([0])), false)?;
        race.write(0, &[0])?;
        fs::write(f.root.join("race.bin"), b"existing")?;
        assert!(race.finish().is_err());
        race.cancel()?;
        assert_eq!(fs::read(f.root.join("race.bin"))?, b"existing");
        assert_eq!(f.partials()?, 0);
        let mut empty = f.kernel()?;
        empty.open_write("empty.bin", 0, &format!("{:x}", Sha256::digest([])), false)?;
        empty.finish()?;
        assert_eq!(fs::metadata(f.root.join("empty.bin"))?.len(), 0);
        let mut dropped = f.kernel()?;
        dropped.open_write(
            "dropped.bin",
            1,
            &format!("{:x}", Sha256::digest([0])),
            false,
        )?;
        drop(dropped);
        assert!(!f.root.join("dropped.bin").exists());
        assert_eq!(f.partials()?, 0);
        let mut stopped = f.kernel()?;
        stopped.open_write(
            "stopped.bin",
            1,
            &format!("{:x}", Sha256::digest([0])),
            false,
        )?;
        stopped.write(0, &[0])?;
        stopped.cancellation_flag().store(true, Ordering::Release);
        assert!(stopped.finish().is_err());
        stopped.cancel()?;
        assert!(!f.root.join("stopped.bin").exists());
        assert_eq!(f.partials()?, 0);
        fn assert_send<T: Send>() {}
        assert_send::<TransferKernel>();
        Ok(())
    }
    #[test]
    fn capacity_progress_idle_and_hash_snapshot() -> Result<()> {
        let p = TransferProgress::new(true);
        let window = LIFETIME.as_nanos() as u64;
        assert_eq!(p.snapshot(), None);
        assert!(!p.expired_at(window));
        assert!(p.expired_at(window + 1));
        {
            let stage = p.begin_hash(123);
            assert_eq!(p.snapshot(), Some((0, 123)));
            stage.advanced(17, 17);
            assert_eq!(p.snapshot(), Some((17, 123)));
            let renewed = p.last_activity.load(Ordering::Acquire);
            assert!(!p.expired_at(renewed + window));
            assert!(p.expired_at(renewed + window + 1));
            p.reset();
            assert_eq!(p.snapshot(), None);
            assert_eq!(p.last_activity.load(Ordering::Acquire), renewed);
        }
        assert_eq!(p.snapshot(), None);
        let old = TransferProgress::new(false);
        assert!(!old.expired_at(u64::MAX - 1));
        let start = Instant::now();
        old.start_legacy(start);
        let fixed = old.legacy_start.load(Ordering::Acquire);
        old.note_bytes(1024);
        old.reset();
        assert_eq!(old.legacy_start.load(Ordering::Acquire), fixed);
        assert!(!old.expired_at(fixed + window));
        assert!(old.expired_at(fixed + window + 1));
        old.clear_legacy();
        assert!(!old.expired_at(u64::MAX - 1));
        Ok(())
    }

    #[test]
    fn actual_v2_capacity_offsets_cancel_and_replay() -> Result<()> {
        if actual_subject(false).is_err() {
            eprintln!("ordinary native fixture account required");
            return Ok(());
        }
        let f = Fixture::new()?;
        let expected = format!("{:x}", Sha256::digest(b"abc"));
        let mut sink = TransferKernel::new_with_capacity(&f.local, true)?;
        assert!(
            sink.open_write(
                "beyond-signed.bin",
                EXTENDED_MAX_BYTES + 1,
                &expected,
                false
            )
            .is_err()
        );
        assert!(
            sink.open_write("protected/new", 3, &expected, false)
                .is_err()
        );
        assert!(sink.open_read("protected/secret").is_err());
        assert!(
            sink.open_write("overwrite.bin", 3, &expected, true)
                .is_err()
        );
        // SHA-256's intrinsic maximum accepted without giant allocation;
        // metadata above digest limit is refused, including signed offset max.
        assert!(
            sink.open_write("beyond-digest.bin", SHA256_MAX_BYTES + 1, &expected, false)
                .is_err()
        );
        assert!(
            sink.open_write("signed-max.bin", EXTENDED_MAX_BYTES, &expected, false)
                .is_err()
        );
        let meta = sink.open_write("large-declared.bin", SHA256_MAX_BYTES, &expected, false)?;
        assert_eq!(meta.size, SHA256_MAX_BYTES);
        assert!(sink.write(u64::MAX - 1, b"abc").is_err());
        assert!(sink.write(EXTENDED_MAX_BYTES, b"abc").is_err());
        sink.cancel()?;
        assert!(!f.root.join("large-declared.bin").exists());
        assert_eq!(f.partials()?, 0);
        let mut sink = TransferKernel::new_with_capacity(&f.local, true)?;
        sink.open_write("replay.bin", 3, &expected, false)?;
        let progress = sink.progress_handle();
        assert_eq!(sink.write(0, b"ab")?, 2);
        let last = progress.last_activity.load(Ordering::Acquire);
        assert_eq!(sink.write(0, b"ab")?, 2);
        assert!(sink.write(0, b"xx").is_err());
        assert!(sink.status().is_some());
        progress.reset();
        assert_eq!(progress.last_activity.load(Ordering::Acquire), last);
        assert_eq!(sink.write(2, b"c")?, 3);
        sink.cancellation_flag().store(true, Ordering::Release);
        assert!(sink.finish().is_err());
        sink.cancel()?;
        assert!(!f.root.join("replay.bin").exists());
        assert_eq!(f.partials()?, 0);
        fs::write(f.root.join("small.bin"), b"abc")?;
        let mut source = TransferKernel::new_with_capacity(&f.local, true)?;
        let opened = source.open_read("small.bin")?;
        assert_eq!(opened.sha256, expected);
        assert_eq!(source.read(0, 2)?, b"ab");
        let progress = source.progress_handle();
        let last = progress.last_activity.load(Ordering::Acquire);
        assert_eq!(source.read(0, 2)?, b"ab");
        assert_eq!(progress.last_activity.load(Ordering::Acquire), last);
        assert_eq!(source.read(1, 2)?, b"bc");
        assert_eq!(source.finish()?.sha256, expected);
        Ok(())
    }

    #[test]
    #[ignore = "explicit capacity proof reads and writes a real file larger than 1GiB"]
    fn actual_v2_binary_over_one_gib() -> Result<()> {
        let f = Fixture::new()?;
        let size = MAX_BYTES + 37;
        // A deliberately sparse-capable regular source with distinct first
        // and last markers. Sink performs real sequential writes of all bytes.
        {
            let mut file = File::create(f.root.join("large.source"))?;
            file.set_len(size)?;
            file.write_all(b"BEG")?;
            file.seek(SeekFrom::Start(size - 3))?;
            file.write_all(b"END")?;
            file.sync_all()?;
        }
        let mut expected = ring::digest::Context::new(&ring::digest::SHA256);
        expected.update(b"BEG");
        let zeros = vec![0u8; CHUNK_BYTES];
        let mut remaining = size - 6;
        while remaining > 0 {
            let n = remaining.min(zeros.len() as u64) as usize;
            expected.update(&zeros[..n]);
            remaining -= n as u64;
        }
        expected.update(b"END");
        let expected = expected
            .finish()
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let mut old = f.kernel()?;
        assert!(old.open_read("large.source").is_err());
        assert!(
            old.open_write("legacy.sink", size, &expected, false)
                .is_err()
        );
        let mut source = TransferKernel::new_with_capacity(&f.local, true)?;
        let opened = source.open_read("large.source")?;
        assert_eq!(opened.size, size);
        assert_eq!(opened.sha256, expected);
        assert!(source.read(u64::MAX, 1).is_err());
        let mut sink = TransferKernel::new_with_capacity(&f.local, true)?;
        sink.open_write("large.sink", size, &expected, false)?;
        let start = Instant::now();
        let mut offset = 0;
        while offset < size {
            let data = source.read(offset, CHUNK_BYTES as u32)?;
            assert!(!data.is_empty());
            offset = sink.write(offset, &data)?;
        }
        assert_eq!(offset, size);
        assert!(!f.root.join("large.sink").exists());
        assert_eq!(source.finish()?.sha256, expected);
        assert_eq!(sink.finish()?.sha256, expected);
        assert_eq!(sink.finish()?.size, size);
        let mut actual = File::open(f.root.join("large.sink"))?;
        assert_eq!(actual.metadata()?.len(), size);
        let mut marker = [0; 3];
        actual.read_exact(&mut marker)?;
        assert_eq!(&marker, b"BEG");
        actual.seek(SeekFrom::Start(size - 3))?;
        actual.read_exact(&mut marker)?;
        assert_eq!(&marker, b"END");
        assert_eq!(f.partials()?, 0);
        println!(
            "V2_CAPACITY bytes={size} transfer_seconds={:.3} verified=true logical_zero_source=true",
            start.elapsed().as_secs_f64()
        );
        Ok(())
    }

    #[test]
    #[ignore = "explicit local benchmark; writes up to 1GiB disposable fixture"]
    fn benchmark_native_binary_10_100_1024_mib() -> Result<()> {
        let f = Fixture::new()?;
        for mib in [10u64, 100, 1024] {
            let size = mib * 1024 * 1024;
            let input = f.root.join("bench.source");
            // Real allocated regular file, deterministic non-sparse binary.
            // Generate outside the measured interval with bounded memory.
            {
                use rand::{RngCore, SeedableRng};
                let mut rng = rand::rngs::StdRng::seed_from_u64(mib);
                let mut file = File::create(&input)?;
                let mut buf = vec![0; CHUNK_BYTES];
                let mut remaining = size;
                while remaining != 0 {
                    let n = remaining.min(buf.len() as u64) as usize;
                    rng.fill_bytes(&mut buf[..n]);
                    file.write_all(&buf[..n])?;
                    remaining -= n as u64;
                }
                file.sync_all()?;
            }
            let start = Instant::now();
            let mut source = f.kernel()?;
            let metadata = source.open_read("bench.source")?;
            let open_ms = start.elapsed().as_secs_f64() * 1000.0;
            let mut sink = f.kernel()?;
            sink.open_write("bench.sink", size, &metadata.sha256, false)?;
            let mut offset = 0;
            let mut chunk_ms = Vec::new();
            while offset < size {
                let chunk_start = Instant::now();
                let bytes = source.read(offset, CHUNK_BYTES as u32)?;
                offset = sink.write(offset, &bytes)?;
                chunk_ms.push(chunk_start.elapsed().as_secs_f64() * 1000.0);
            }
            chunk_ms.sort_by(f64::total_cmp);
            let p50 = chunk_ms[(chunk_ms.len() - 1) / 2];
            let p95 = chunk_ms[((chunk_ms.len() - 1) * 95) / 100];
            source.finish()?;
            sink.finish()?;
            assert_eq!(fs::metadata(f.root.join("bench.sink"))?.len(), size);
            println!(
                "NATIVE_BENCH {mib}MiB {:.3}s {:.2}MiB/s open_ms={open_ms:.3} chunk_p50_ms={p50:.3} chunk_p95_ms={p95:.3}",
                start.elapsed().as_secs_f64(),
                mib as f64 / start.elapsed().as_secs_f64()
            );
            fs::remove_file(input)?;
            fs::remove_file(f.root.join("bench.sink"))?;
        }
        Ok(())
    }
}
