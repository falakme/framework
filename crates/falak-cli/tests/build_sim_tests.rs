//! Atomic generation-based build, stale-artifact cleanup, simulation exit code,
//! and offline replay CLI tests (§3.3, §3.4, §3.5).

#![cfg(feature = "flow")]

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn falak_bin() -> &'static str {
    env!("CARGO_BIN_EXE_falak")
}

fn copy_dir_all(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap().filter_map(Result::ok) {
        let ty = entry.file_type().unwrap();
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn temp_triage_app(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dst = std::env::temp_dir().join(format!(
        "falak-buildsim-{tag}-{}-{nanos}",
        std::process::id()
    ));
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/apps/support_triage");
    copy_dir_all(&src, &dst);
    dst
}

#[test]
fn atomic_build_preserves_last_good_generation_and_cleans_stale_flows() {
    let dir = temp_triage_app("atomic");

    // 1. Valid build writes falak.lock, falak-flow.lock, .falak/ir.json, .falak/flows/triage.json, .falak/current.
    let status = Command::new(falak_bin())
        .args(["build", dir.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(status.success());
    let good_lock = fs::read_to_string(dir.join("falak.lock")).unwrap();
    let good_flow_lock = fs::read_to_string(dir.join("falak-flow.lock")).unwrap();
    let good_gen = fs::read_to_string(dir.join(".falak/current")).unwrap();
    assert!(dir.join(".falak/flows/triage.json").is_file());

    // 2. Broken flow build MUST fail and leave previous valid generation untouched.
    fs::write(
        dir.join("flows/broken.yaml"),
        "flow_version: 1\nname: broken\nrevision: 1\ntrigger: { kind: manual, input: x }\nstart: ghost\nsteps: {}\n",
    )
    .unwrap();
    let bad = Command::new(falak_bin())
        .args(["build", dir.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(!bad.success());
    assert_eq!(
        fs::read_to_string(dir.join("falak.lock")).unwrap(),
        good_lock
    );
    assert_eq!(
        fs::read_to_string(dir.join("falak-flow.lock")).unwrap(),
        good_flow_lock
    );
    assert_eq!(
        fs::read_to_string(dir.join(".falak/current")).unwrap(),
        good_gen
    );
    assert!(dir.join(".falak/flows/triage.json").is_file());

    // 3. Remove all flows -> rebuild removes stale falak-flow.lock and .falak/flows/.
    fs::remove_dir_all(dir.join("flows")).unwrap();
    let clean = Command::new(falak_bin())
        .args(["build", dir.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(clean.success());
    assert!(!dir.join("falak-flow.lock").exists());
    assert!(!dir.join(".falak/flows").exists());

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn concurrent_builds_serialize_cleanly() {
    let dir = temp_triage_app("conc");
    let mut children = Vec::new();
    for _ in 0..4 {
        children.push(
            Command::new(falak_bin())
                .args(["build", dir.to_str().unwrap()])
                .spawn()
                .unwrap(),
        );
    }
    for mut c in children {
        assert!(c.wait().unwrap().success());
    }
    assert!(dir.join("falak.lock").is_file());
    assert!(dir.join("falak-flow.lock").is_file());
    assert!(dir.join(".falak/flows/triage.json").is_file());
    assert!(!dir.join(".falak/.build.lock").exists());
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn simulate_exit_codes_and_replay_missing_run() {
    let dir = temp_triage_app("sim");
    let fixture = dir.join("fixtures/ticket.json");

    // Approved -> exit 0
    let ok = Command::new(falak_bin())
        .args([
            "flow",
            "simulate",
            "triage",
            dir.to_str().unwrap(),
            "--input",
            fixture.to_str().unwrap(),
            "--decision",
            "approved",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        ok.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(parsed["hit_step_limit"], false);
    assert_eq!(parsed["exit_code"], 0);

    // Waiting -> exit 2
    let wait = Command::new(falak_bin())
        .args([
            "flow",
            "simulate",
            "triage",
            dir.to_str().unwrap(),
            "--input",
            fixture.to_str().unwrap(),
            "--decision",
            "wait",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        wait.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&wait.stderr)
    );

    // Step limit exceeded -> exit 4 (never silently reports success!)
    let limit = Command::new(falak_bin())
        .args([
            "flow",
            "simulate",
            "triage",
            dir.to_str().unwrap(),
            "--input",
            fixture.to_str().unwrap(),
            "--decision",
            "approved",
            "--max-steps",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        limit.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&limit.stderr)
    );
    let lparsed: serde_json::Value = serde_json::from_slice(&limit.stdout).unwrap();
    assert_eq!(lparsed["hit_step_limit"], true);

    // Replay missing run -> non-zero error
    let rep = Command::new(falak_bin())
        .args([
            "flow",
            "replay",
            "nonexistent-run-id",
            dir.to_str().unwrap(),
            "--offline",
        ])
        .output()
        .unwrap();
    assert!(!rep.status.success());

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn cli_flow_model_connector_and_module_commands() {
    let dir = temp_triage_app("cli-full");

    // flow init
    let init = Command::new(falak_bin())
        .args(["flow", "init", "smoke_flow", dir.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(init.success());
    assert!(dir.join("flows/smoke_flow.yaml").is_file());

    // flow list --json
    let list = Command::new(falak_bin())
        .args(["flow", "list", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(list.status.success());
    let flows: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    assert!(flows.as_array().unwrap().len() >= 2);

    // flow check --json
    let check = Command::new(falak_bin())
        .args(["flow", "check", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(check.status.success());

    // flow test --json
    let ftest = Command::new(falak_bin())
        .args(["flow", "test", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(ftest.status.success());

    // model list & test
    let mlist = Command::new(falak_bin())
        .args(["model", "list", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(mlist.status.success());
    let mtest = Command::new(falak_bin())
        .args(["model", "test", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(mtest.status.success());

    // connector list
    let clist = Command::new(falak_bin())
        .args(["connector", "list", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(clist.status.success());

    // module init, list, check
    assert!(
        Command::new(falak_bin())
            .args(["module", "init", "billing_mod", dir.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    let mod_list = Command::new(falak_bin())
        .args(["module", "list", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(mod_list.status.success());
    assert!(String::from_utf8_lossy(&mod_list.stdout).contains("billing_mod"));
    assert!(
        Command::new(falak_bin())
            .args(["module", "check", dir.to_str().unwrap(), "--json"])
            .status()
            .unwrap()
            .success()
    );

    fs::remove_dir_all(&dir).ok();
}
