use super::native_paths::{no_acl, prepare_directory, protected, verify_directory, verify_stub};
use super::{
    HardenerDetection, HardenerDiagnostic, RequiredExecutable, RequiredIdentity,
    SecretGateDescriptor, SecretGateRoute, StubRequirements, isotope,
};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

pub(crate) const VERSION: &str = "2.69.0";
pub(crate) const ROOT: &str = "/opt/av/scw";
pub(crate) const TARGET: &str = "/opt/av/scw/2.69.0/scw";
pub(crate) const LAUNCHER: &str = "/usr/local/bin/scw";
pub(crate) const STUB: &str = "#!/usr/local/bin/av __scw\n";

pub(crate) const KEY: &str = "SCW_CREDENTIALS";
const HASH: &str = "e7edbc76a0c41c334b0978d10e2fcb73dca19eab7d9afb75d6b8cdc9cd5afbfd";
const ARCHIVE_HASH: &str = "a3fe109243cdf6ab8a83621b280e11936dab178de12bea40e66d5d3b2b2e4a8f";
const MAX_ARCHIVE: u64 = 32 * 1024 * 1024;
const MAX_BINARY: u64 = 64 * 1024 * 1024;

fn require_supported_arch(arch: &str) -> Result<(), String> {
    if arch != "aarch64" {
        return Err("The signed scw release requires Apple Silicon".into());
    }
    Ok(())
}

pub(crate) fn run(stdout: &mut dyn Write, yes: bool) -> Result<(), String> {
    require_supported_arch(std::env::consts::ARCH)?;
    super::PrivilegeMode::Mixed.require_user("scw", false)?;
    super::env_wrapper::validate_privileged_av(Path::new("/usr/local/bin/av"))?;
    writeln!(
        stdout,
        "Install signed scw {VERSION} under {ROOT} and migrate a flat default configuration."
    )
    .ok();
    if !yes {
        write!(stdout, "Continue? [y/N] ").map_err(|e| e.to_string())?;
        stdout.flush().map_err(|e| e.to_string())?;
        let mut input = String::new();
        std::io::stdin()
            .read_line(&mut input)
            .map_err(|e| e.to_string())?;
        if !matches!(input.trim(), "y" | "Y" | "yes") {
            return Ok(());
        }
    }
    let config = read_config()?;
    let installed = verify_installation().is_ok();
    if !installed {
        let staging = isotope::TemporaryDirectory::new("scw-release")?;
        let archive = staging.path.join("cli.tgz");
        let url = format!(
            "https://github.com/automic-vault/scaleway-cli/releases/download/v{VERSION}/cli-{VERSION}.tgz"
        );
        isotope::download(&url, &archive, MAX_ARCHIVE)?;
        let binary = staging.path.join("scw");
        unpack(&archive, &binary)?;
        let status = Command::new("/usr/bin/sudo")
            .args(["--", "/usr/local/bin/av", "__install-scw-release"])
            .arg(&binary)
            .status()
            .map_err(|e| e.to_string())?;
        if !status.success() {
            return Err("scw installation failed; credentials retained".into());
        }
        verify_installation()?;
    }
    if let Some((path, original)) = config {
        migrate(&path, &original, |value| {
            crate::secrets::store_secret_if_absent_or_equal(KEY, value)
        })?;
    } else {
        writeln!(
            stdout,
            "No default credentials imported. The launcher requires SCW_CREDENTIALS."
        )
        .ok();
    }
    writeln!(
        stdout,
        "Hardened scw. Run `hash -r` to refresh command lookup."
    )
    .ok();
    super::write_secret_gate_notice(stdout, "scw");
    Ok(())
}

// Only the unprivileged client processes archives. Stream one member to a
// new file, then validate the executable both here and after root copies it.
fn unpack(archive: &Path, binary: &Path) -> Result<(), String> {
    if isotope::sha256_file(archive)? != ARCHIVE_HASH {
        return Err("downloaded scw archive checksum mismatch".into());
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(binary)
        .map_err(|e| e.to_string())?;
    let mut child = Command::new("/usr/bin/tar")
        .env_clear()
        .args(["-xzOf", "-", "bin/scw"])
        .stdin(fs::File::open(archive).map_err(|e| e.to_string())?)
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let copied = std::io::copy(
        &mut child.stdout.take().unwrap().take(MAX_BINARY + 1),
        &mut file,
    );
    if !matches!(copied, Ok(1..=MAX_BINARY)) {
        let _ = child.kill();
        let _ = child.wait();
        return Err("failed to extract a bounded scw executable".into());
    }
    if !child.wait().map_err(|e| e.to_string())?.success() {
        return Err("scw extraction failed".into());
    }
    drop(file);
    verify_binary(binary)
}

pub(crate) fn install_privileged(binary: &Path) -> Result<(), String> {
    require_supported_arch(std::env::consts::ARCH)?;
    if unsafe { libc::geteuid() } != 0 {
        return Err("scw installation requires root".into());
    }
    if std::env::vars_os().any(|(key, _)| key.to_string_lossy().starts_with("AUTOMIC_VAULT_TEST_"))
    {
        return Err("test overrides are forbidden during scw installation".into());
    }
    prepare_directory(Path::new(ROOT))?;
    let staging = isotope::TemporaryDirectory::new_in(Path::new(ROOT), "install")?;
    let trusted = staging.path.join("payload");
    let mut input = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(binary)
        .map_err(|e| e.to_string())?;
    if !input
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= MAX_BINARY)
    {
        return Err("invalid scw binary file".into());
    }
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&trusted)
        .map_err(|e| e.to_string())?;
    if std::io::copy(
        &mut Read::by_ref(&mut input).take(MAX_BINARY + 1),
        &mut output,
    )
    .map_err(|e| e.to_string())?
        > MAX_BINARY
    {
        return Err("scw binary grew during copy".into());
    }
    output.sync_all().map_err(|e| e.to_string())?;
    if isotope::sha256_file(&trusted)? != HASH {
        return Err("privileged scw binary checksum mismatch".into());
    }
    drop(output);
    let staged_binary = trusted;
    fs::set_permissions(&staged_binary, fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    verify_binary(&staged_binary)?;
    prepare_directory(Path::new(TARGET).parent().unwrap())?;
    prepare_directory(Path::new("/usr/local/bin"))?;
    for directory in Path::new(TARGET)
        .parent()
        .unwrap()
        .ancestors()
        .chain(Path::new(LAUNCHER).parent().unwrap().ancestors())
    {
        verify_directory(directory)?;
    }
    let old = match fs::symlink_metadata(LAUNCHER) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.to_string()),
        Ok(_) => {
            protected(Path::new(LAUNCHER), 0o755, false)?;
            no_acl(Path::new(LAUNCHER))?;
            let bytes = fs::read(LAUNCHER).map_err(|e| e.to_string())?;
            if bytes != STUB.as_bytes() {
                return Err("refusing to replace an unmanaged scw command".into());
            }
            Some(bytes)
        }
    };
    // A failed launcher activation may leave an unused verified generation, never an unsigned fallback.
    fs::rename(&staged_binary, TARGET).map_err(|e| e.to_string())?;
    write_launcher(STUB.as_bytes())?;
    if let Err(error) = verify_installation() {
        let rollback = match old {
            Some(bytes) => write_launcher(&bytes),
            None => fs::remove_file(LAUNCHER).map_err(|e| e.to_string()),
        };
        return Err(match rollback {
            Ok(()) => error,
            Err(e) => format!("{error}; launcher rollback failed: {e}"),
        });
    }
    Ok(())
}

fn write_launcher(bytes: &[u8]) -> Result<(), String> {
    let staging = isotope::TemporaryDirectory::new_in(Path::new("/usr/local/bin"), "scw-launcher")?;
    let path = staging.path.join("scw");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .open(&path)
        .map_err(|e| e.to_string())?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| e.to_string())?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    fs::rename(path, LAUNCHER).map_err(|e| e.to_string())
}

pub(crate) fn verify_binary(path: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !metadata.is_file() || metadata.len() > MAX_BINARY {
        return Err("invalid scw executable".into());
    }
    let identifier = "scw";
    if isotope::sha256_file(path)? != HASH {
        return Err("scw binary does not match the reviewed release".into());
    }
    let requirement = format!(
        "=identifier \"{identifier}\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"ZU76A67LGU\""
    );
    let status = Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict", "-R", &requirement])
        .arg(path)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err("scw Developer ID signature is invalid".into());
    }
    // The pinned digest also binds the reviewed Hardened Runtime flags and empty entitlements.
    Ok(())
}

pub(crate) fn verify_installation() -> Result<(), String> {
    for directory in Path::new(TARGET)
        .parent()
        .unwrap()
        .ancestors()
        .chain(Path::new(LAUNCHER).parent().unwrap().ancestors())
    {
        verify_directory(directory)?;
    }
    protected(Path::new(TARGET), 0o755, false)?;
    no_acl(Path::new(TARGET))?;
    verify_binary(Path::new(TARGET))?;
    verify_stub(Path::new(LAUNCHER), STUB)?;
    no_acl(Path::new(LAUNCHER))
}

pub(crate) fn detect() -> HardenerDetection {
    let verification = verify_installation();
    let mut detection = HardenerDetection::command(
        verification.is_ok(),
        "scw",
        Some(LAUNCHER.into()),
        TARGET.into(),
    );
    if verification.is_err() {
        detection.commands[0].stub_valid =
            verify_stub(Path::new(LAUNCHER), STUB).is_ok() && no_acl(Path::new(LAUNCHER)).is_ok();
    }
    detection.commands[0].injected_keys = vec![KEY.into()];
    detection.commands[0].required_paths = vec![RequiredExecutable {
        name: "Automic Vault CLI",
        path: "/usr/local/bin/av".into(),
    }];
    detection.commands[0].stub_requirements = Some(StubRequirements {
        mode: 0o755,
        owner: RequiredIdentity {
            name: "root",
            id: Some(0),
        },
        group: RequiredIdentity {
            name: "wheel",
            id: Some(0),
        },
    });
    if let Err(error) = verification {
        detection.diagnostics.push(HardenerDiagnostic {
            kind: "scw-release",
            message: error,
            remediation: "Run `av harden scw` to install the verified signed release.".into(),
            path: Some(TARGET.into()),
        });
    }
    detection
}

pub(crate) fn secret_gate() -> SecretGateDescriptor {
    SecretGateDescriptor {
        id: "scw",
        key_patterns: vec![KEY.into()],
        routes: vec![SecretGateRoute {
            operation: "inject",
            script_path: None,
            target_path: TARGET.into(),
            caller_identifiers: vec!["com.automicvault.av"],
            key_patterns: vec![KEY.into()],
            replace_existing_env: false,
            allow_missing_keys: false,
        }],
    }
}

fn uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

// scw v2.69.0. Never pass config, debug, plugins, argument files or shell
// expansion into a process with credentials. Keep in sync with scwOperation.
pub(crate) fn routes(args: &[OsString]) -> bool {
    let Some(mut a) = args.iter().map(|a| a.to_str()).collect::<Option<Vec<_>>>() else {
        return false;
    };
    if a.last()
        .and_then(|a| a.strip_prefix("zone="))
        .is_some_and(zone_valid)
    {
        a.pop();
    }
    match a.as_slice() {
        ["instance", "server", "list"] => true,
        ["instance", "server", "get" | "delete", id] => uuid(id),
        _ => false,
    }
}

fn zone_valid(value: &str) -> bool {
    matches!(
        value.strip_suffix(['1', '2', '3']),
        Some("fr-par-" | "nl-ams-" | "pl-waw-" | "it-mil-")
    )
}

const INVALID: &str = "scw requires a flat default configuration with access_key, secret_key, and default_organization_id. Profiles, overrides and complex YAML are unsupported.";
// Parse only a closed subset of the CLI's own output. Store one validated
// record, so denied writes cannot pair a new key with an old secret.
fn parse(text: &str) -> Result<(BTreeMap<String, String>, String), String> {
    // YAML can end a comment at separators that split_inclusive would retain.
    if text
        .lines()
        .any(|line| line.contains(['\r', '\u{85}', '\u{2028}', '\u{2029}']))
    {
        return Err(INVALID.into());
    }
    let mut fields = BTreeMap::new();
    let mut clean = String::new();
    for line in text.split_inclusive('\n') {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            // The pinned SDK writes this example even without named profiles.
            if line.trim_end() == "#     secret_key: 11111111-1111-1111-1111-111111111111" {
                continue;
            }
            if line.contains("secret_key") {
                return Err("Remove commented scw secret_key entries before hardening".into());
            }
            clean.push_str(line);
            continue;
        }
        let (key, value) = line.split_once(':').ok_or(INVALID)?;
        let value = value.trim();
        let valid = match key {
            "access_key" => {
                value.starts_with("SCW")
                    && value.len() == 20
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            }
            "secret_key" | "default_project_id" | "default_organization_id" => uuid(value),
            "default_zone" => zone_valid(value),
            "default_region" => matches!(value, "fr-par" | "nl-ams" | "pl-waw" | "it-mil"),
            "send_telemetry" => matches!(value, "true" | "false"),
            _ => false,
        };
        if !valid || fields.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(INVALID.into());
        }
        if key != "secret_key" {
            clean.push_str(line);
        }
    }
    if !["access_key", "default_organization_id"]
        .iter()
        .all(|k| fields.contains_key(*k))
    {
        return Err(INVALID.into());
    }
    if let (Some(zone), Some(region)) = (fields.get("default_zone"), fields.get("default_region"))
        && !zone.starts_with(region)
    {
        return Err(INVALID.into());
    }
    Ok((fields, clean))
}

fn read_file(path: &Path) -> Result<Zeroizing<String>, String> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| e.to_string())?;
    let meta = f.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.nlink() != 1
        || meta.mode() & 0o022 != 0
    {
        return Err("unsafe scw configuration".into());
    }
    let mut s = Zeroizing::new(String::new());
    f.take(65537).read_to_string(&mut s).map_err(|_| INVALID)?;
    if s.len() > 65536 {
        return Err(INVALID.into());
    }
    Ok(s)
}

fn read_config() -> Result<Option<(std::path::PathBuf, Zeroizing<String>)>, String> {
    if std::env::vars_os().any(|(k, _)| k.as_encoded_bytes().starts_with(b"SCW_")) {
        return Err("Unset SCW_* overrides before hardening scw".into());
    }
    let base = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(p) => std::path::PathBuf::from(p),
        None => std::path::PathBuf::from(std::env::var_os("HOME").ok_or("HOME is unset")?)
            .join(".config"),
    };
    if !base.is_absolute() {
        return Err("scw configuration directory must be absolute".into());
    }
    let path = base.join("scw/config.yaml");
    for ancestor in path.ancestors().skip(1) {
        if ancestor.is_symlink() {
            return Err("symlinked scw configuration directory".into());
        }
    }
    if !path.try_exists().map_err(|e| e.to_string())? && !path.is_symlink() {
        return Ok(None);
    }
    let s = read_file(&path)?;
    if !parse(&s)?.0.contains_key("secret_key") {
        return Ok(None);
    }
    Ok(Some((path, s)))
}

fn migrate(
    path: &Path,
    text: &str,
    save: impl FnOnce(&str) -> Result<(), String>,
) -> Result<(), String> {
    let (fields, clean) = parse(text)?;
    if !fields.contains_key("secret_key") {
        return Err(INVALID.into());
    }
    let mut record = Zeroizing::new(String::new());
    for (k, v) in fields {
        if k != "send_telemetry" {
            record.push_str(&k);
            record.push_str(": ");
            record.push_str(&v);
            record.push('\n');
        }
    }
    save(&record)?;
    let temp = isotope::TemporaryDirectory::new_in(path.parent().ok_or(INVALID)?, "scw")?;
    let next = temp.path.join("config.yaml");
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&next)
        .map_err(|e| e.to_string())?;
    out.write_all(clean.as_bytes())
        .and_then(|_| out.sync_all())
        .map_err(|e| e.to_string())?;
    if read_file(path)?.as_str() != text {
        return Err("scw configuration changed during Approval; plaintext retained".into());
    }
    fs::rename(next, path).map_err(|e| e.to_string())
}

pub(crate) fn environment(record: Option<&str>) -> Result<BTreeMap<OsString, OsString>, String> {
    // dispatchPlugin runs before built-ins. Never inherit PATH, HOME, proxy,
    // CA, profile, API or debugging options from the invoking process.
    let mut env = BTreeMap::from([
        ("HOME".into(), "/var/empty".into()),
        ("PATH".into(), "/usr/bin:/bin".into()),
        ("SCW_CONFIG_PATH".into(), "/var/empty/av-scw.yaml".into()),
        ("SCW_DISABLE_CHECK_VERSION".into(), "true".into()),
        ("SCW_API_URL".into(), "https://api.scaleway.com".into()),
    ]);
    if let Some(record) = record {
        let (fields, _) = parse(record)?;
        if !fields.contains_key("secret_key") {
            return Err(INVALID.into());
        }
        for (key, value) in fields {
            if key != "send_telemetry" {
                env.insert(
                    format!("SCW_{}", key.to_ascii_uppercase()).into(),
                    value.into(),
                );
            }
        }
    }
    Ok(env)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;
    const CONFIG: &str = "access_key: SCWXXXXXXXXXXXXXXXXX\nsecret_key: 11111111-1111-1111-1111-111111111111\ndefault_organization_id: 99999999-9999-4999-8999-999999999999\ndefault_zone: fr-par-1\ndefault_region: fr-par\nsend_telemetry: true\n";

    #[test]
    fn only_install_on_apple_silicon() {
        assert!(require_supported_arch("aarch64").is_ok());
        assert!(require_supported_arch("x86_64").is_err());
    }

    #[test]
    fn reject_commented_secret_keys() {
        assert!(parse(&format!("{CONFIG}  # secret_key: hidden")).is_err());
        assert!(parse(&format!("{CONFIG}# normal comment")).is_ok());
        let example = format!(
            "{CONFIG}# profiles:\n#   myProfile:\n#     secret_key: 11111111-1111-1111-1111-111111111111\n"
        );
        let (fields, clean) = parse(&example).unwrap();
        assert_eq!(fields, parse(CONFIG).unwrap().0);
        assert!(!clean.contains("secret_key"));
        assert!(parse(&example.replace("#     secret_key: 1", "#     secret_key: 2")).is_err());
    }

    #[test]
    fn corrupt_archive_is_rejected_before_extraction() {
        let stage = isotope::TemporaryDirectory::new("scw-corrupt").unwrap();
        let input = stage.path.join("cli.tgz");
        let output = stage.path.join("scw");
        fs::write(&input, b"corrupt").unwrap();
        assert!(unpack(&input, &output).unwrap_err().contains("checksum"));
        assert!(!output.exists());
    }

    #[test]
    #[ignore = "requires the exact published scw archive"]
    fn published_archive_verifies() {
        let stage = isotope::TemporaryDirectory::new("scw-fixture").unwrap();
        let archive = std::env::var_os("AV_SCW_ARCHIVE_FIXTURE").unwrap();
        unpack(Path::new(&archive), &stage.path.join("scw")).unwrap();
    }

    #[test]
    fn closed_command_catalog() {
        for command in [
            "instance server list",
            "instance server get 11111111-1111-1111-1111-111111111111",
            "instance server delete 11111111-1111-1111-1111-111111111111",
        ] {
            let mut args: Vec<_> = command.split_whitespace().map(OsString::from).collect();
            assert!(routes(&args));
            args.push("zone=fr-par-1".into());
            assert!(routes(&args));
            args.push(OsString::from_vec(vec![255]));
            assert!(!routes(&args));
        }
        for command in [
            "",
            "help",
            "--help",
            "version",
            "--version",
            "config dump",
            "init",
            "plugin",
            "k8s pool get",
            "--profile instance server list",
            "instance server list --",
            "instance server list --debug",
            "instance server list zone=bad",
            "instance server get @file",
            "instance server delete",
            "instance server future",
            "--config instance server list",
            "instance server list -o json",
        ] {
            assert!(
                !routes(
                    &command
                        .split_whitespace()
                        .map(OsString::from)
                        .collect::<Vec<_>>()
                ),
                "{command}"
            );
        }
    }
    #[test]
    fn route_requires_exact_executable_and_complete_secret() {
        let gate = secret_gate();
        assert_eq!(gate.routes.len(), 1);
        let route = &gate.routes[0];
        assert_eq!(route.target_path, TARGET);
        assert_eq!(route.key_patterns, [KEY]);
        assert_eq!(route.caller_identifiers, ["com.automicvault.av"]);
        assert!(!route.allow_missing_keys && !route.replace_existing_env);
        assert!(route.script_path.is_none());
        let env = environment(Some(CONFIG)).unwrap();
        assert_eq!(env[std::ffi::OsStr::new("PATH")], "/usr/bin:/bin");
        assert_eq!(
            env[std::ffi::OsStr::new("SCW_API_URL")],
            "https://api.scaleway.com"
        );
        assert!(!env.contains_key(std::ffi::OsStr::new("SCW_SEND_TELEMETRY")));
        for extra in [
            "api_url: http://localhost",
            "profiles:",
            "active_profile: other",
            "secret_key: value",
            "default_zone: fr-par-1",
            "insecure: true",
            "  nested: foo",
            "other: &a",
        ] {
            assert!(environment(Some(&format!("{CONFIG}{extra}"))).is_err());
        }
        assert!(environment(Some(&CONFIG.replace("secret_key", "ignored"))).is_err());
    }
    #[test]
    fn reject_profiles_hidden_after_yaml_line_breaks() {
        for sep in ['\r', '\u{85}', '\u{2028}', '\u{2029}'] {
            let mixed =
                format!("{CONFIG}# note{sep}profiles:{sep}  work:{sep}    secret_key: hidden\n");
            assert!(parse(&mixed).is_err());
        }
        let crlf = CONFIG.replace('\n', "\r\n");
        assert_eq!(
            parse(&crlf).unwrap().1,
            parse(CONFIG).unwrap().1.replace('\n', "\r\n")
        );
    }

    #[test]
    fn only_remove_after_success_and_unchanged_source() {
        let tmp = isotope::TemporaryDirectory::new_in(&std::env::temp_dir(), "scw-config").unwrap();
        let p = tmp.path.join("config.yaml");
        fs::write(&p, CONFIG).unwrap();
        assert!(migrate(&p, CONFIG, |_| Err("denied".into())).is_err());
        assert_eq!(fs::read_to_string(&p).unwrap(), CONFIG);
        assert!(
            migrate(&p, CONFIG, |_| {
                fs::write(&p, "changed").unwrap();
                Ok(())
            })
            .is_err()
        );
        assert_eq!(fs::read_to_string(&p).unwrap(), "changed");
        fs::write(&p, CONFIG).unwrap();
        migrate(&p, CONFIG, |s| {
            environment(Some(s))?;
            Ok(())
        })
        .unwrap();
        let after = fs::read_to_string(&p).unwrap();
        assert!(!after.contains("secret_key"));
        assert!(after.contains("send_telemetry: true"));
        assert_eq!(fs::metadata(&p).unwrap().mode() & 0o777, 0o600);
        let link = tmp.path.join("link");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(read_file(&link).is_err());
        assert!(verify_binary(&p).is_err());
        assert_eq!(fs::read_dir(&tmp.path).unwrap().count(), 2);
    }
}
