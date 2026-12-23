use crate::wire::{fail, ok};
use anyhow::{Context, Result, bail, ensure};
use cap_std::{ambient_authority, fs::Dir};
use serde_json::{Value, json};
use std::{
    io::Read,
    path::{Component, Path, PathBuf},
};
const MAX_BYTES: u64 = 1024 * 1024;
const MAX_ENTRIES: usize = 1000;
pub const READ_ONLY: &[&str] = &[
    "read_file",
    "read_multiple_files",
    "list_directory",
    "get_file_info",
    "get_config",
];
pub struct Executor {
    root: PathBuf,
    dir: Dir,
}
impl Executor {
    pub fn new(root: &Path) -> Result<Self> {
        let root = root.canonicalize()?;
        ensure!(
            root != Path::new("/"),
            "preview requires a dedicated directory"
        );
        let dir = Dir::open_ambient_dir(&root, ambient_authority())?;
        Ok(Self { root, dir })
    }
    fn relative(&self, p: &str) -> Result<PathBuf> {
        let p = Path::new(p);
        let rel = if p.is_absolute() {
            p.strip_prefix(&self.root)
                .context("path outside allowedDirectories")?
        } else {
            p
        };
        ensure!(
            !rel.components().any(|c| matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )),
            "path traversal denied"
        );
        Ok(if rel.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            rel.to_owned()
        })
    }
    fn read(&self, path: &str, offset: i64, length: u64) -> Result<String> {
        let p = self.relative(path)?;
        let meta = self.dir.metadata(&p)?;
        ensure!(
            meta.is_file() && meta.len() <= MAX_BYTES,
            "requires a regular text file at most 1 MiB"
        );
        let file = self.dir.open(&p)?;
        ensure!(file.metadata()?.is_file(), "not a regular file");
        let mut buf = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut buf)?;
        ensure!(buf.len() as u64 <= MAX_BYTES, "file too large");
        let text = String::from_utf8(buf).context("preview supports UTF-8 text only")?;
        let lines: Vec<_> = text.lines().collect();
        let start = if offset < 0 {
            lines
                .len()
                .saturating_sub(offset.unsigned_abs().min(usize::MAX as u64) as usize)
        } else {
            (offset as usize).min(lines.len())
        };
        let end = if offset < 0 {
            lines.len()
        } else {
            (start + length.min(10000) as usize).min(lines.len())
        };
        Ok(lines[start..end].join("\n"))
    }
    fn walk(&self, base: &Path, p: &Path, depth: u64, out: &mut Vec<String>) -> Result<()> {
        for e in self.dir.read_dir(p)? {
            if out.len() >= MAX_ENTRIES {
                break;
            }
            let e = e?;
            let path = p.join(e.file_name());
            let ty = e.file_type()?;
            let rel = path.strip_prefix(base).unwrap_or(&path);
            out.push(format!(
                "{} {}",
                if ty.is_dir() {
                    "[DIR]"
                } else if ty.is_symlink() {
                    "[LINK]"
                } else {
                    "[FILE]"
                },
                rel.display()
            ));
            if ty.is_dir() && !ty.is_symlink() && depth > 1 {
                self.walk(base, &path, depth - 1, out)?
            }
        }
        Ok(())
    }
    pub fn invoke(&self, name: &str, a: &Value) -> Value {
        match self.execute(name, a) {
            Ok(v) => ok(v),
            Err(e) => fail(format!("{e:#}")),
        }
    }
    fn execute(&self, name: &str, a: &Value) -> Result<String> {
        if name == "get_config" {
            return Ok(json!({"allowedDirectories":[self.root],"blockedCommands":["ALL in isolated preview"],"fileReadLineLimit":1000}).to_string());
        }
        if name == "read_multiple_files" {
            let paths = a["paths"].as_array().context("paths must be an array")?;
            ensure!(paths.len() <= 10, "preview limit 10 files");
            let mut results = vec![];
            for p in paths {
                let p = p.as_str().context("path must be string")?;
                results.push(format!(
                    "{p}:\n{}",
                    self.read(p, 0, 1000)
                        .unwrap_or_else(|e| format!("Error: {e}"))
                ));
            }
            return Ok(results.join("\n\n"));
        }
        let path = a["path"].as_str().context("missing path")?;
        match name {
            "read_file" => {
                ensure!(
                    !a["isUrl"].as_bool().unwrap_or(false),
                    "URL reads not yet ported"
                );
                self.read(
                    path,
                    a["offset"].as_i64().unwrap_or(0),
                    a["length"].as_u64().unwrap_or(1000),
                )
            }
            "list_directory" => {
                let p = self.relative(path)?;
                let mut out = vec![];
                self.walk(
                    &p,
                    &p,
                    a["depth"].as_u64().unwrap_or(2).clamp(1, 5),
                    &mut out,
                )?;
                Ok(out.join("\n"))
            }
            "get_file_info" => {
                let p = self.relative(path)?;
                let m = self.dir.metadata(p)?;
                Ok(
                    json!({"size":m.len(),"isDirectory":m.is_dir(),"isFile":m.is_file()})
                        .to_string(),
                )
            }
            _ => bail!("tool not implemented in read-only preview"),
        }
    }
}
