//! Ephemeral native terminal scrollback. Only held private file handles are
//! used; the MCP transport never receives a pathname. In-memory retention
//! remains independent of this optional disk archive.
use super::{MAX_LINE, MAX_PAGE, platform};
use anyhow::{Context, Result, ensure};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    sync::Mutex,
};

const RECORD: usize = 16;
const WRITE_BATCH: usize = 64 * 1024;
// Reserve space for the OS and other applications, rather than imposing a
// total output quota. Serialize the check+write within this Agent so its own
// concurrent sessions cannot all spend the same observed free space.
static DISK_WRITE: Mutex<()> = Mutex::new(());

struct Archive {
    data: File,
    index: File,
    lines: u64,
    bytes: u64,
}
impl Archive {
    fn new() -> Result<Self> {
        Ok(Self {
            data: platform::scrollback_file()?,
            index: platform::scrollback_file()?,
            lines: 0,
            bytes: 0,
        })
    }

    fn append(&mut self, lines: &[String]) -> Result<()> {
        let mut data = Vec::with_capacity(WRITE_BATCH);
        let mut index = Vec::with_capacity(WRITE_BATCH);
        for line in lines {
            ensure!(line.len() <= MAX_LINE, "invalid scrollback line");
            if !index.is_empty()
                && (data.len() + line.len() > WRITE_BATCH || index.len() + RECORD > WRITE_BATCH)
            {
                self.write_batch(&data, &index)?;
                data.clear();
                index.clear();
            }
            let offset = self
                .bytes
                .checked_add(data.len() as u64)
                .context("scrollback offset overflow")?;
            index.extend_from_slice(&offset.to_le_bytes());
            index.extend_from_slice(&(line.len() as u64).to_le_bytes());
            data.extend_from_slice(line.as_bytes());
        }
        self.write_batch(&data, &index)
    }

    fn write_batch(&mut self, data: &[u8], index: &[u8]) -> Result<()> {
        if index.is_empty() {
            return Ok(());
        }
        ensure!(index.len() % RECORD == 0, "invalid scrollback index");
        let new_bytes = self
            .bytes
            .checked_add(data.len() as u64)
            .context("scrollback size overflow")?;
        let new_lines = self
            .lines
            .checked_add((index.len() / RECORD) as u64)
            .context("scrollback line overflow")?;
        let index_offset = self
            .lines
            .checked_mul(RECORD as u64)
            .context("scrollback index overflow")?;
        let _disk = DISK_WRITE
            .lock()
            .map_err(|_| anyhow::anyhow!("scrollback capacity unavailable"))?;
        // Each handle may be on its own volume if another local process
        // rearranges mounts between opens. Reserve the entire batch on both.
        let needed = (data.len() + index.len()) as u64 + 8192;
        for file in [&self.data, &self.index] {
            let (available, capacity) = platform::scrollback_space(file)?;
            let reserve = (capacity / 20).max(64 * 1024 * 1024);
            ensure!(
                available.saturating_sub(reserve) >= needed,
                "scrollback disk pressure"
            );
        }
        // Commit logical bounds only after both writes succeed. A partial
        // failed append is unreachable; earlier indexed records remain valid.
        self.data.seek(SeekFrom::Start(self.bytes))?;
        self.data.write_all(data)?;
        self.index.seek(SeekFrom::Start(index_offset))?;
        self.index.write_all(index)?;
        self.bytes = new_bytes;
        self.lines = new_lines;
        Ok(())
    }

    fn read(&mut self, from: u64, length: usize) -> Result<(String, u64)> {
        ensure!(
            from <= self.lines && length <= 10_000,
            "invalid scrollback page"
        );
        let wanted = (self.lines - from).min(length as u64) as usize;
        if wanted == 0 {
            return Ok((String::new(), 0));
        }
        // Fixed-size on-disk index supports random pagination without an
        // in-memory per-line or per-file index. Two bounded sequential reads.
        let mut index = vec![0u8; wanted * RECORD];
        self.index.seek(SeekFrom::Start(
            from.checked_mul(RECORD as u64)
                .context("scrollback index overflow")?,
        ))?;
        self.index.read_exact(&mut index)?;
        let mut count = 0usize;
        let mut bytes = 0usize;
        let mut first = None;
        let mut lengths = Vec::with_capacity(wanted);
        for record in index.chunks_exact(RECORD) {
            let offset = u64::from_le_bytes(record[..8].try_into().unwrap());
            let n = u64::from_le_bytes(record[8..].try_into().unwrap());
            let start = *first.get_or_insert(offset);
            ensure!(
                n <= MAX_LINE as u64
                    && offset
                        == start
                            .checked_add(bytes as u64)
                            .context("scrollback offset overflow")?
                    && offset.checked_add(n).is_some_and(|end| end <= self.bytes),
                "invalid scrollback record"
            );
            let n = n as usize;
            if bytes + n + count > MAX_PAGE {
                break;
            }
            lengths.push(n);
            bytes += n;
            count += 1;
        }
        let mut raw = vec![0; bytes];
        self.data
            .seek(SeekFrom::Start(first.context("missing scrollback record")?))?;
        self.data.read_exact(&mut raw)?;
        let raw = std::str::from_utf8(&raw).context("invalid scrollback text")?;
        let mut text = String::with_capacity(bytes + count.saturating_sub(1));
        let mut at = 0;
        for (i, n) in lengths.into_iter().enumerate() {
            if i > 0 {
                text.push('\n');
            }
            text.push_str(
                raw.get(at..at + n)
                    .context("invalid scrollback line boundary")?,
            );
            at += n;
        }
        Ok((text, count as u64))
    }
}

#[derive(Default)]
pub(super) struct Scrollback {
    enabled: bool,
    blocked: bool,
    archive: Option<Archive>,
}
impl Scrollback {
    pub(super) fn native() -> Self {
        Self {
            enabled: true,
            ..Self::default()
        }
    }
    pub(super) fn capture(&self) -> bool {
        self.enabled && !self.blocked
    }
    pub(super) fn enabled(&self) -> bool {
        self.enabled
    }
    pub(super) fn lines(&self) -> u64 {
        self.archive.as_ref().map_or(0, |archive| archive.lines)
    }
    pub(super) fn status(&self) -> &'static str {
        if !self.enabled {
            "disabled"
        } else if self.blocked {
            "unavailable"
        } else {
            "available"
        }
    }
    pub(super) fn append(&mut self, lines: &[String]) {
        if lines.is_empty() || !self.capture() {
            return;
        }
        let result = (|| -> Result<()> {
            if self.archive.is_none() {
                self.archive = Some(Archive::new()?);
            }
            self.archive.as_mut().unwrap().append(lines)
        })();
        if result.is_err() {
            // Preserve the already committed prefix; never fill a gap with
            // later lines under falsely contiguous indexes or retry a write.
            self.blocked = true;
        }
    }
    pub(super) fn read(&mut self, from: u64, length: usize) -> Option<(String, u64)> {
        let result = self.archive.as_mut()?.read(from, length);
        match result {
            Ok(page) => Some(page),
            Err(_) => {
                // Unreadable archive is no longer advertised as available.
                self.archive = None;
                self.blocked = true;
                None
            }
        }
    }
    #[cfg(test)]
    pub(super) fn simulate_pressure(&mut self) {
        self.blocked = true;
    }
}
