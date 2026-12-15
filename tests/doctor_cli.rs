use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const LEGACY_AWS_STUB: &str = include_str!("../src/isotopes/hardeners/aws.legacy");
const HOMEBREW_AWS_STUB: &str = include_str!("../src/isotopes/hardeners/aws.homebrew");

#[test]
fn doctor_does_not_report_package_update_status() {
    let root = gh_fixture();
    let output = gh_doctor(&root)
        .env("AUTOMIC_VAULT_TEST_ISOTOPE_FORMULA", "invalid manifest")
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    for result in report["results"].as_array().unwrap() {
        for issue in result["issues"].as_array().unwrap() {
            let kind = issue["kind"].as_str().unwrap();
            assert!(!kind.starts_with("isotope_update") && !kind.starts_with("aws_update"));
        }
    }
    assert!(gh_git_issue(&output).is_none());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn gh_doctor_does_not_require_git_routing_or_a_reviewed_git_build() {
    let root = gh_fixture();
    let output = gh_doctor(&root)
        .env("AUTOMIC_VAULT_TEST_GIT_VERSION", "git version unreviewed\n")
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        report["results"][0]["issues"]
            .as_array()
            .unwrap()
            .iter()
            .all(|issue| !issue["kind"].as_str().unwrap().starts_with("gh_git_"))
    );
    assert!(!root.join("home/.gitconfig").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn gh_doctor_reports_deprecated_routing_even_with_legacy_manual_preference() {
    for key in ["insteadOf", "pushInsteadOf"] {
        let root = gh_fixture();
        let config = root.join("home/.gitconfig");
        let routing = format!("[url \"av::https://github.com/\"]\n {key} = https://github.com/\n");
        fs::write(&config, &routing).unwrap();
        for manual in [false, true] {
            if manual {
                fs::write(root.join("gh/av-git-configuration"), "manual\n").unwrap();
            }
            let output = gh_doctor(&root).output().unwrap();
            assert_eq!(output.status.code(), Some(1));
            let issue = gh_git_issue(&output).expect("existing routes must report deprecation");
            assert!(issue["message"].as_str().unwrap().contains("deprecated"));
            let remediation = issue["remediation"].as_str().unwrap();
            assert!(remediation.contains("SSH agent"));
            assert!(!remediation.contains("av harden gh"));
            assert_eq!(fs::read_to_string(&config).unwrap(), routing);
        }
        fs::remove_dir_all(root).unwrap();
    }
}

fn gh_fixture() -> PathBuf {
    let root = temp_dir();
    for directory in ["home", "bin", "gh"] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    executable(&root.join("bin/gh"));
    root
}

fn gh_doctor(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_av"));
    command
        .env_clear()
        .args(["doctor", "gh", "--json"])
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("home/.config"))
        .env("GH_CONFIG_DIR", root.join("gh"))
        .env("PATH", root.join("bin"))
        .env("AUTOMIC_VAULT_TEST_GH_CLI_PATH", root.join("bin/gh"))
        .env(
            "AUTOMIC_VAULT_TEST_GIT_VERSION",
            "git version 2.50.1 (Apple Git-155)\n",
        )
        .current_dir(root.join("home"));
    command
}

fn gh_git_issue(output: &Output) -> Option<serde_json::Value> {
    assert!(output.stderr.is_empty(), "{}", stderr(output));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["results"][0]["name"], "gh");
    report["results"][0]["issues"]
        .as_array()
        .unwrap()
        .iter()
        .find(|issue| issue["kind"] == "gh_git_transport_deprecated")
        .cloned()
}

#[test]
fn av_doctor_omits_unhardened_tools_and_reports_hardened_stubs() {
    let root = temp_dir();
    let targets = root.join("targets");
    let stubs = root.join("stubs");
    fs::create_dir_all(&targets).unwrap();
    fs::create_dir_all(&stubs).unwrap();
    executable(&targets.join("npm"));

    let aggregate = av(&root).args(["doctor", "--json"]).output().unwrap();
    let aggregate: serde_json::Value = serde_json::from_slice(&aggregate.stdout).unwrap();
    assert!(
        aggregate["results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|result| result["name"] != "node")
    );

    let harden = av(&root)
        .args(["harden", "node", "--yes"])
        .output()
        .unwrap();
    assert!(harden.status.success(), "{}", stderr(&harden));

    let healthy = av(&root)
        .args(["doctor", "npm", "--json"])
        .env("PATH", std::env::join_paths([&stubs, &targets]).unwrap())
        .output()
        .unwrap();
    assert!(healthy.status.success(), "{}", stderr(&healthy));
    let healthy: serde_json::Value = serde_json::from_slice(&healthy.stdout).unwrap();
    assert_eq!(healthy["results"][0]["name"], "node");
    assert_eq!(healthy["results"][0]["commands"][0], "npm");
    assert_eq!(healthy["results"][0]["issues"].as_array().unwrap().len(), 0);

    let shadowed = av(&root)
        .args(["doctor", "npm", "--json"])
        .env("PATH", std::env::join_paths([&targets, &stubs]).unwrap())
        .output()
        .unwrap();
    assert_eq!(shadowed.status.code(), Some(1));
    let shadowed: serde_json::Value = serde_json::from_slice(&shadowed.stdout).unwrap();
    assert_eq!(
        shadowed["results"][0]["issues"][0]["kind"],
        "stub_not_first_on_path"
    );
    assert_eq!(
        shadowed["results"][0]["issues"][0]["resolved_path"],
        targets.join("npm").display().to_string()
    );

    let remediation = shadowed["results"][0]["issues"][0]["remediation"]
        .as_str()
        .unwrap();
    assert!(remediation.contains("does not retarget"));
    assert!(remediation.contains("retains an existing executable Target"));
    assert!(remediation.contains(&targets.join("npm").display().to_string()));

    let _ = fs::remove_dir_all(root);
}

#[test]
fn av_doctor_rejects_unknown_commands() {
    let output = Command::new(env!("CARGO_BIN_EXE_av"))
        .args(["doctor", "definitely-not-a-hardener"])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        stderr(&output),
        "av doctor: unknown command `definitely-not-a-hardener`\n"
    );
}

#[test]
fn av_doctor_reports_unsigned_agent_clis() {
    let root = temp_dir();
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    executable(&bin.join("codex"));

    let output = av(&root)
        .args(["doctor", "codex", "--json"])
        .env("PATH", &bin)
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["results"][0]["name"], "codex");
    assert_eq!(
        report["results"][0]["issues"][0]["kind"],
        "agent_cli_signature_invalid"
    );
    assert_eq!(
        report["results"][0]["issues"][0]["resolved_path"],
        bin.join("codex").display().to_string()
    );
    assert!(
        report["results"][0]["issues"][0]["remediation"]
            .as_str()
            .unwrap()
            .contains("OpenAI's standalone installer or the Homebrew cask")
    );

    let aggregate = av(&root)
        .args(["doctor", "--json"])
        .env("PATH", &bin)
        .output()
        .unwrap();
    assert_eq!(aggregate.status.code(), Some(1));
    let aggregate: serde_json::Value = serde_json::from_slice(&aggregate.stdout).unwrap();
    assert!(
        aggregate["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|result| {
                result["name"] == "codex"
                    && result["issues"][0]["kind"] == "agent_cli_signature_invalid"
            })
    );

    let _ = fs::remove_dir_all(root);
}

#[test]
fn av_doctor_requires_rehardening_for_each_exact_legacy_aws_launcher() {
    for launcher in [LEGACY_AWS_STUB, HOMEBREW_AWS_STUB] {
        assert_aws_rehardening_required(launcher);
    }
}

fn assert_aws_rehardening_required(launcher: &str) {
    let root = temp_dir();
    let stub = root.join("aws");
    fs::create_dir_all(&root).unwrap();
    fs::write(&stub, launcher).unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_av"))
        .args(["doctor", "aws", "--json"])
        .env("AUTOMIC_VAULT_TEST_AWS_STUB_PATH", &stub)
        .env("PATH", &root)
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let issue = report["results"][0]["issues"]
        .as_array()
        .unwrap()
        .iter()
        .find(|issue| issue["kind"] == "stub_upgrade_required")
        .unwrap();
    let remediation = issue["remediation"].as_str().unwrap();
    assert!(!remediation.contains("waiting"));
    assert!(remediation.contains("Run `av harden aws`"));

    let _ = fs::remove_dir_all(root);
}

fn av(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_av"));
    command.env(
        "AUTOMIC_VAULT_TEST_ENV_WRAPPER_TARGET_DIR",
        root.join("targets"),
    );
    command.env(
        "AUTOMIC_VAULT_TEST_ENV_WRAPPER_STUB_DIR",
        root.join("stubs"),
    );
    command.env("AUTOMIC_VAULT_TEST_EUID", "0");
    command.env("HOME", root.join("home"));
    command.env_remove("NPM_CONFIG_USERCONFIG");
    command
}

fn executable(path: &Path) {
    fs::write(path, "#!/bin/sh\n").unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("av-doctor-cli-{nanos}"))
}

#[test]
fn doctor_checks_the_node_interpreter_even_when_the_npm_launcher_is_first() {
    let root = temp_dir();
    let stubs = root.join("stubs");
    let pinned = root.join("versions/node/v24.20.0/bin");
    let active = root.join("versions/node/v22.16.0/bin");
    fs::create_dir_all(&stubs).unwrap();
    for dir in [&pinned, &active] {
        fs::create_dir_all(dir).unwrap();
        executable(&dir.join("npm"));
        executable(&dir.join("node"));
    }
    let harden = av(&root)
        .env("AUTOMIC_VAULT_TEST_ENV_WRAPPER_TARGET_DIR", &pinned)
        .args(["harden", "node", "--yes"])
        .output()
        .unwrap();
    assert!(harden.status.success(), "{}", stderr(&harden));
    let original = fs::read(stubs.join("npm")).unwrap();
    let check = |dirs: &[&Path]| {
        let output = av(&root)
            .env("PATH", std::env::join_paths(dirs).unwrap())
            .env("NVM_BIN", &pinned)
            .args(["doctor", "node", "--json"])
            .output()
            .unwrap();
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let issues = &report["results"][0]["issues"];
        assert_eq!(
            output.status.code(),
            Some(if issues.as_array().unwrap().is_empty() {
                0
            } else {
                1
            })
        );
        issues.clone()
    };
    let shadowed = check(&[&active, &stubs]);
    assert_eq!(shadowed[0]["kind"], "stub_not_first_on_path");
    assert!(
        shadowed[0]["remediation"]
            .as_str()
            .unwrap()
            .contains("nvm use v24.20.0")
    );
    let mixed = check(&[&stubs, &active]);
    assert_eq!(mixed[0]["kind"], "npm_node_mismatch");
    assert_eq!(
        mixed[0]["resolved_path"],
        active.join("node").display().to_string()
    );
    assert_eq!(
        mixed[0]["target_path"],
        pinned.join("npm").display().to_string()
    );
    assert_eq!(check(&[&stubs])[0]["kind"], "npm_node_mismatch");
    assert_eq!(check(&[&stubs, &pinned]), serde_json::json!([]));
    assert_eq!(fs::read(stubs.join("npm")).unwrap(), original);
    fs::remove_dir_all(root).unwrap();
}
