//! Scoped selector proof overlay. This does not run or expand an agent.
use ai_commander::local_policy::{Access, LocalPolicy};
use anyhow::Result;
use std::{
    fs,
    path::{Path, PathBuf},
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Result<Self> {
        let p = std::env::temp_dir().join(format!("aic-policy-platform-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&p)?;
        let s = Self(p.canonicalize()?);
        for name in ["first", "second", "state", "first-sibling"] {
            fs::create_dir(s.0.join(name))?;
        }
        Ok(s)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn local_policy_platform_spelling_and_alias() -> Result<()> {
    let f = Fixture::new()?;
    let first = f.0.join("first");
    let second = f.0.join("second");
    let state = f.0.join("state");
    let policy = LocalPolicy::selected(
        vec![(first.clone(), true), (second.clone(), false)],
        vec![],
        vec![],
        &[state.clone()],
    )?;
    assert_eq!(
        policy
            .select(&first.join("future.txt"), Access::Write)?
            .root_index(),
        0
    );
    assert_eq!(
        policy
            .select(&second.join("future.txt"), Access::Read)?
            .root_index(),
        1
    );
    assert!(
        policy
            .select(&f.0.join("first-sibling").join("future.txt"), Access::Read)
            .is_err()
    );
    #[cfg(windows)]
    {
        let ordinary = first.to_str().unwrap().strip_prefix(r"\\?\").unwrap();
        // Construct directly rather than Path::join on a verbatim path:
        // normalization-sensitive ordinary DOS spellings must remain visible.
        let raw = PathBuf::from(format!("{ordinary}\\future.txt"));
        let picked = policy.select(&raw, Access::Write)?;
        assert_eq!(picked.root_index(), 0);
        assert_eq!(picked.relative(), Path::new("future.txt"));
        for suffix in [
            "..\\state\\credential.json",
            "CON",
            "future.txt:stream",
            "future. ",
            ".\\future.txt",
        ] {
            let raw = PathBuf::from(format!("{ordinary}\\{suffix}"));
            assert!(policy.select(&raw, Access::Read).is_err(), "{raw:?}");
        }
        println!("PASS Windows ordinary DOS spelling; normalization-sensitive aliases refused");
    }
    #[cfg(unix)]
    {
        let alias = f.0.join("alias");
        std::os::unix::fs::symlink(&first, &alias)?;
        assert!(
            policy
                .select(&alias.join("future.txt"), Access::Read)
                .is_err()
        );
        assert!(
            LocalPolicy::selected(
                vec![(first.clone(), true), (alias, false)],
                vec![],
                vec![],
                &[state.clone()],
            )
            .is_err()
        );
        let traversal = PathBuf::from(format!("{}/../state/credential.json", first.display()));
        assert!(policy.select(&traversal, Access::Read).is_err());
        println!("PASS Unix canonical alias overlap and lexical traversal refused");
    }
    // The selector does not resolve an in-root link or claim to authorize its target.
    assert!(
        policy
            .select(Path::new("../state/credential.json"), Access::Read)
            .is_err()
    );
    Ok(())
}
