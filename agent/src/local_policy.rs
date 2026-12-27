//! Staged local policy schema and path selector. This module deliberately does
//! not change the live single-root executor or expose policy editing over MCP.
//! Protected Store persistence and per-operation capability dispatch are later
//! integration gates; a selected path is not itself a filesystem capability.
#[path = "local_policy_os_user.rs"]
pub mod os_user;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

const VERSION: u8 = 1;
const MAX_ROOTS: usize = 32;
const MAX_COMMANDS: usize = 128;
const MAX_POLICY_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RootGrant {
    path: PathBuf,
    writable: bool,
}
impl RootGrant {
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn writable(&self) -> bool {
        self.writable
    }
}

/// Ordered roots: the first root anchors relative paths and terminal cwd
/// when integrated. Commands retain the existing exact-string policy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LocalPolicy {
    version: u8,
    roots: Vec<RootGrant>,
    allowed_commands: Vec<String>,
    review_commands: Vec<String>,
}

// Deserialize into a private record first; no public API can construct an
// unvalidated LocalPolicy through serde alone.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyRecord {
    version: u8,
    roots: Vec<RootGrant>,
    allowed_commands: Vec<String>,
    review_commands: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    Read,
    Write,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Selection {
    root_index: usize,
    relative: PathBuf,
}
impl Selection {
    pub fn root_index(&self) -> usize {
        self.root_index
    }
    pub fn relative(&self) -> &Path {
        &self.relative
    }
}

fn canonical_directory(path: &Path) -> Result<PathBuf> {
    ensure!(path.is_absolute(), "policy directories must be absolute");
    let path = path.canonicalize()?;
    ensure!(path.is_dir(), "policy path must be a directory");
    ensure!(
        path.to_str().is_some(),
        "policy directory requires UTF-8 spelling"
    );
    #[cfg(windows)]
    {
        use std::path::Prefix;
        ensure!(
            matches!(
                path.components().next(),
                Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::VerbatimDisk(_))
            ),
            "policy directory requires a local DOS drive"
        );
    }
    Ok(path)
}

// Canonical directory names are checked before selection. Windows also
// conservatively rejects case-fold-equivalent root spellings. Future live
// integration must additionally run the existing native Store identity-chain
// overlap checks and cap-std/Windows ACL mutation guards for all roots.
fn contains(parent: &Path, child: &Path) -> bool {
    #[cfg(windows)]
    {
        let mut children = child.components();
        parent.components().all(|part| {
            children.next().is_some_and(|next| {
                part.as_os_str().to_string_lossy().to_lowercase()
                    == next.as_os_str().to_string_lossy().to_lowercase()
            })
        })
    }
    #[cfg(not(windows))]
    child.starts_with(parent)
}
fn overlap(a: &Path, b: &Path) -> bool {
    if contains(a, b) || contains(b, a) {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fn same_ancestor(path: &Path, target: &Path) -> bool {
            let Ok(target) = target.metadata() else {
                return true;
            };
            path.ancestors().any(|ancestor| {
                ancestor.metadata().map_or(true, |meta| {
                    meta.dev() == target.dev() && meta.ino() == target.ino()
                })
            })
        }
        same_ancestor(a, b) || same_ancestor(b, a)
    }
    #[cfg(not(unix))]
    false
}
fn relative(root: &Path, request: &Path) -> Option<PathBuf> {
    let path = request.strip_prefix(root);
    #[cfg(windows)]
    let path = path.or_else(|e| crate::tools::ordinary_dos_relative(root, request).ok_or(e));
    path.ok().map(Path::to_owned)
}
fn checked_relative(path: &Path) -> Result<PathBuf> {
    ensure!(
        !path.components().any(|component| matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )),
        "path traversal denied"
    );
    Ok(if path.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        path.to_owned()
    })
}

impl LocalPolicy {
    /// Explicit local selection; never called by an MCP parameter or remote
    /// configuration tool. Protected directories must already exist.
    pub fn selected(
        roots: Vec<(PathBuf, bool)>,
        allowed_commands: Vec<String>,
        review_commands: Vec<String>,
        protected: &[PathBuf],
    ) -> Result<Self> {
        ensure!(
            (1..=MAX_ROOTS).contains(&roots.len()),
            "select one or more policy directories"
        );
        let mut grants = Vec::with_capacity(roots.len());
        for (path, writable) in roots {
            grants.push(RootGrant {
                path: canonical_directory(&path)?,
                writable,
            });
        }
        let policy = Self {
            version: VERSION,
            roots: grants,
            allowed_commands,
            review_commands,
        };
        policy.validate(protected)?;
        Ok(policy)
    }

    /// Legacy CLI migration representation. A relative legacy root is resolved
    /// exactly as Executor::new does; no new directory or permission is added.
    pub fn from_legacy(
        root: &Path,
        writable: bool,
        allowed_commands: Vec<String>,
        review_commands: Vec<String>,
        protected: &[PathBuf],
    ) -> Result<Self> {
        Self::selected(
            vec![(root.canonicalize()?, writable)],
            allowed_commands,
            review_commands,
            protected,
        )
    }

    /// Load strictly from already protected local state bytes; not an
    /// ambient file reader. Caller must hold the existing Store lock.
    pub fn decode(bytes: &[u8], protected: &[PathBuf]) -> Result<Self> {
        ensure!(bytes.len() <= MAX_POLICY_BYTES, "policy exceeds size limit");
        let record: PolicyRecord = serde_json::from_slice(bytes)?;
        let policy = Self {
            version: record.version,
            roots: record.roots,
            allowed_commands: record.allowed_commands,
            review_commands: record.review_commands,
        };
        policy.validate(protected)?;
        Ok(policy)
    }

    /// Return validated bytes for the existing owner-only atomic Store save.
    pub fn encode(&self, protected: &[PathBuf]) -> Result<Vec<u8>> {
        self.validate(protected)?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(bytes.len() <= MAX_POLICY_BYTES, "policy exceeds size limit");
        Ok(bytes)
    }

    pub fn roots(&self) -> &[RootGrant] {
        &self.roots
    }
    pub fn allowed_commands(&self) -> &[String] {
        &self.allowed_commands
    }
    pub fn review_commands(&self) -> &[String] {
        &self.review_commands
    }

    fn validate(&self, protected: &[PathBuf]) -> Result<()> {
        ensure!(self.version == VERSION, "unsupported local policy version");
        ensure!(
            (1..=MAX_ROOTS).contains(&self.roots.len()),
            "select one or more policy directories"
        );
        ensure!(!protected.is_empty(), "protected state directory required");
        ensure!(
            self.allowed_commands.len() + self.review_commands.len() <= MAX_COMMANDS,
            "too many exact commands"
        );
        for command in self.allowed_commands.iter().chain(&self.review_commands) {
            ensure!(
                !command.trim().is_empty() && command.len() <= 65536,
                "invalid exact command"
            );
        }
        let protected = protected
            .iter()
            .map(|path| canonical_directory(path))
            .collect::<Result<Vec<_>>>()?;
        for (index, grant) in self.roots.iter().enumerate() {
            ensure!(
                canonical_directory(&grant.path)? == grant.path,
                "stored policy directory is not canonical"
            );
            ensure!(
                grant.path.parent().is_some(),
                "filesystem root is not an eligible policy directory"
            );
            ensure!(
                !protected.iter().any(|path| overlap(path, &grant.path)),
                "policy and protected state/install directory overlap"
            );
            ensure!(
                !self.roots[..index]
                    .iter()
                    .any(|other| overlap(&other.path, &grant.path)),
                "policy directories overlap"
            );
        }
        Ok(())
    }

    /// Select a root lexically; the eventual caller still must use that root's
    /// held directory capability, never an ambient pathname.
    pub fn select(&self, request: &Path, access: Access) -> Result<Selection> {
        let (root_index, relative) = if request.is_absolute() {
            self.roots
                .iter()
                .enumerate()
                .find_map(|(index, grant)| relative(&grant.path, request).map(|p| (index, p)))
                .context("path outside allowedDirectories")?
        } else {
            (0, request.to_owned())
        };
        let relative = checked_relative(&relative)?;
        ensure!(
            access == Access::Read || self.roots[root_index].writable,
            "file write is not allowed in this directory"
        );
        Ok(Selection {
            root_index,
            relative,
        })
    }

    /// Cross-root mutation is deliberately unavailable until all platform
    /// no-clobber, file identity and ACL guards are integrated and verified.
    pub fn select_move(&self, from: &Path, to: &Path) -> Result<(Selection, Selection)> {
        let from = self.select(from, Access::Write)?;
        let to = self.select(to, Access::Write)?;
        ensure!(
            from.root_index == to.root_index,
            "cross-root move is not supported"
        );
        Ok((from, to))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Result<Self> {
            let path =
                std::env::temp_dir().join(format!("aic-local-policy-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&path)?;
            let path = path.canonicalize()?;
            let fixture = Self(path);
            for name in [
                "first",
                "second",
                "third",
                "first/child",
                "first-sibling",
                "state",
                "install",
            ] {
                fs::create_dir(fixture.0.join(name))?;
            }
            Ok(fixture)
        }
        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
        fn protected(&self) -> Vec<PathBuf> {
            vec![self.path("state"), self.path("install")]
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn local_policy_migration_and_selector_not_runtime() -> Result<()> {
        let f = Fixture::new()?;
        let protected = f.protected();
        let legacy = LocalPolicy::from_legacy(
            &f.path("first"),
            false,
            vec!["echo exact".into()],
            vec!["echo reviewed".into()],
            &protected,
        )?;
        assert_eq!(legacy.roots().len(), 1);
        assert!(!legacy.roots()[0].writable());
        assert_eq!(legacy.allowed_commands(), &["echo exact"]);
        assert_eq!(legacy.review_commands(), &["echo reviewed"]);
        assert!(
            legacy
                .select(Path::new("hello.txt"), Access::Write)
                .is_err()
        );
        assert!(
            legacy
                .select(&f.path("second/a.txt"), Access::Read)
                .is_err()
        );
        let bytes = legacy.encode(&protected)?;
        assert_eq!(LocalPolicy::decode(&bytes, &protected)?, legacy);

        let policy = LocalPolicy::selected(
            vec![
                (f.path("first"), true),
                (f.path("second"), false),
                (f.path("third"), true),
            ],
            vec![],
            vec![],
            &protected,
        )?;
        for (request, access, root_index, expected) in [
            (PathBuf::from("hello.txt"), Access::Write, 0, "hello.txt"),
            (f.path("second/a.txt"), Access::Read, 1, "a.txt"),
            (f.path("third/new.txt"), Access::Write, 2, "new.txt"),
            (f.path("second"), Access::Read, 1, "."),
        ] {
            let selected = policy.select(&request, access)?;
            assert_eq!(selected.root_index(), root_index);
            assert_eq!(selected.relative(), Path::new(expected));
        }
        assert!(
            policy
                .select(&f.path("second/a.txt"), Access::Write)
                .is_err()
        );
        for request in [
            f.path("first-sibling/a.txt"),
            f.path("state/credential.json"),
            f.path("install/agent"),
            f.path("first/../state/credential.json"),
            PathBuf::from("../second/a.txt"),
        ] {
            assert!(policy.select(&request, Access::Read).is_err());
        }
        assert!(
            policy
                .select_move(Path::new("old"), Path::new("new"))
                .is_ok()
        );
        assert!(
            policy
                .select_move(Path::new("old"), &f.path("second/new"))
                .is_err()
        );
        assert!(
            policy
                .select_move(Path::new("old"), &f.path("third/new"))
                .is_err()
        );
        assert_eq!(
            LocalPolicy::decode(&policy.encode(&protected)?, &protected)?,
            policy
        );
        Ok(())
    }

    #[test]
    fn local_policy_rejects_unrestricted_overlap_and_invalid_storage() -> Result<()> {
        let f = Fixture::new()?;
        let protected = f.protected();
        for roots in [
            vec![],
            vec![(f.path("first"), false), (f.path("first/child"), true)],
            vec![(f.path("first"), false), (f.path("first"), true)],
            vec![(f.path("state"), true)],
            vec![(f.path("install"), false)],
            vec![(f.0.clone(), true)],
            vec![(PathBuf::from("relative"), true)],
            vec![(f.path("missing"), false)],
        ] {
            assert!(LocalPolicy::selected(roots, vec![], vec![], &protected).is_err());
        }
        let mut top = f.0.as_path();
        while let Some(parent) = top.parent() {
            top = parent;
        }
        assert!(
            LocalPolicy::selected(vec![(top.to_owned(), true)], vec![], vec![], &protected)
                .is_err()
        );
        assert!(
            LocalPolicy::selected(vec![(f.path("first"), false)], vec![], vec![], &[]).is_err()
        );
        let policy = LocalPolicy::from_legacy(&f.path("first"), false, vec![], vec![], &protected)?;
        let mut record = serde_json::to_value(&policy)?;
        for (key, value) in [
            ("version", serde_json::json!(2)),
            ("roots", serde_json::json!([])),
            ("extra", serde_json::json!(true)),
        ] {
            let mut copy = record.clone();
            copy[key] = value;
            assert!(LocalPolicy::decode(&serde_json::to_vec(&copy)?, &protected).is_err());
        }
        record["roots"][0]["path"] = serde_json::json!(f.path("state"));
        assert!(LocalPolicy::decode(&serde_json::to_vec(&record)?, &protected).is_err());
        assert!(LocalPolicy::decode(b"{", &protected).is_err());
        assert!(LocalPolicy::decode(&vec![b' '; MAX_POLICY_BYTES + 1], &protected).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(f.path("first"), f.path("alias"))?;
            assert!(
                LocalPolicy::selected(
                    vec![(f.path("first"), false), (f.path("alias"), true)],
                    vec![],
                    vec![],
                    &protected
                )
                .is_err()
            );
            std::os::unix::fs::symlink(f.path("state"), f.path("state-alias"))?;
            assert!(
                LocalPolicy::selected(
                    vec![(f.path("state-alias"), true)],
                    vec![],
                    vec![],
                    &protected
                )
                .is_err()
            );
        }
        Ok(())
    }
}
