use super::*;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};

// CI launches this exact ignored probe under a disposable real standard
// account. Compare engine-generated module search paths before and after
// the environment change without persisting or logging any path values.
#[test]
#[ignore]
fn native_standard_account_effective_module_path_observation() {
    use std::collections::BTreeSet;
    use std::io::Read;

    let root =
        PathBuf::from(std::env::var_os("AIC_NATIVE_PROBE_ROOT").unwrap())
            .canonicalize()
            .unwrap();
    let (win, sys) = security::trusted_system().unwrap();
    let exe = sys.join("WindowsPowerShell/v1.0/powershell.exe");
    let modules = security::trusted_modules(&win, &sys, &exe).unwrap();
    let block = environment(&root, &win, &sys, &exe).unwrap();

    fn normalized(path: &str) -> String {
        path.trim()
            .trim_start_matches(r"\\?\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    }

    let effective = |fixed: bool| -> Vec<String> {
        let mut command = Command::new(&exe);
        command
            .args([
                "-NoProfile",
                "-Command",
                "[Console]::WriteLine($env:PSModulePath)",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .current_dir(&root)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for value in block.split(|u| *u == 0).filter(|e| !e.is_empty()) {
            let entry = String::from_utf16(value).unwrap();
            let (key, value) = entry.split_once('=').unwrap();
            if fixed || key != "PSMODULEPATH" {
                command.env(key, value);
            }
        }
        let mut child = command.spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("bounded module path observation timed out");
            }
            thread::sleep(Duration::from_millis(20));
        };
        assert!(status.success(), "module path observation failed");
        let mut output = String::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut output)
            .unwrap();
        output
            .trim()
            .split(';')
            .map(normalized)
            .filter(|p| !p.is_empty())
            .collect()
    };

    let baseline_order = effective(false);
    let candidate_order = effective(true);
    let baseline: BTreeSet<_> = baseline_order.iter().cloned().collect();
    let candidate: BTreeSet<_> = candidate_order.iter().cloned().collect();
    let exact = normalized(modules.to_str().unwrap());
    let allowed = normalized(root.to_str().unwrap()) + "\\";
    let outside = |path: &str| path != exact && !path.starts_with(&allowed);
    assert!(baseline.contains(&exact) && candidate.contains(&exact), "system module path absent");
    let baseline_builtin = baseline_order.iter().position(|p| p == &exact).unwrap();
    let fixed_builtin = candidate_order.iter().position(|p| p == &exact).unwrap();
    let new_shadow = candidate_order[..fixed_builtin]
        .iter()
        .filter(|p| outside(p) && !baseline_order[..baseline_builtin].contains(p))
        .count();
    assert_eq!(new_shadow, 0, "new outside search precedence before builtin modules");
    let new_outside = candidate
        .difference(&baseline)
        .filter(|p| outside(p))
        .count();
    println!(
        "OBS effective module path counts: baseline={}, fixed={}, baseline_nonbuiltin_outside_root={}, fixed_nonbuiltin_outside_root={}, new_outside={new_outside}, new_shadow={new_shadow}",
        baseline.len(),
        candidate.len(),
        baseline.iter().filter(|p| outside(p)).count(),
        candidate.iter().filter(|p| outside(p)).count(),
    );
    assert_eq!(new_outside, 0, "new external module path discovered");
    println!("PASS fixed child module environment introduces no new outside path");
}

