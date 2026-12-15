use crate::{AffectedFile, Finding};
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub(crate) fn findings(home: &Path) -> Vec<Finding> {
    let mut paths = vec![home.join(".config/scw/config.yaml")];
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| Path::new(v).is_absolute()) {
        paths.push(PathBuf::from(dir).join("scw/config.yaml"));
    }
    if let Some(path) = std::env::var_os("SCW_CONFIG_PATH").filter(|v| !v.is_empty()) {
        paths.push(PathBuf::from(path));
    }
    // Inactive configurations still expose credentials.
    paths.sort();
    paths.dedup();
    paths.iter().filter_map(|path| inspect(path)).collect()
}

fn inspect(path: &Path) -> Option<Finding> {
    // An environment override can name a pipe, device or unbounded input.
    if !path.is_file() {
        return None;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut config = Zeroizing::new(Vec::new());
    file.take(1024 * 1024).read_to_end(&mut config).ok()?;
    // A bounded read may end partway through a multibyte character.
    let prefix = match std::str::from_utf8(&config) {
        Ok(text) => text,
        Err(error) => std::str::from_utf8(&config[..error.valid_up_to()]).ok()?,
    };
    if !contains_secret(prefix) {
        return None;
    }
    Some(Finding {
        source: "scw",
        severity: "high",
        explanation: "Scaleway CLI configuration contains a plaintext secret key.".into(),
        affected: vec![AffectedFile {
            path: path.display().to_string(),
            line: None,
        }],
        homepage: super::radioisotope::DETECTORS_URL,
        docs_url: super::radioisotope::DETECTORS_URL,
        solution: String::new(),
    })
}

// The CLI writes one mapping entry per line, including inside named profiles.
// An access_key alone identifies the key but cannot authenticate.
fn contains_secret(config: &str) -> bool {
    config.trim_start_matches('\u{feff}').lines().any(|line| {
        let Some((key, value)) = line.split_once(':') else {
            return false;
        };
        if !matches!(key.trim(), "secret_key" | "\"secret_key\"" | "'secret_key'") {
            return false;
        }
        let value = value.trim();
        if value.starts_with('#') {
            return false;
        }
        let scalar = value.split_whitespace().next().unwrap_or_default();
        !matches!(scalar, "" | "''" | "\"\"" | "~" | "null" | "Null" | "NULL")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_default_and_named_profile_secrets() {
        assert!(contains_secret("secret_key: example\n"));
        assert!(contains_secret(
            "profiles:\n  dev:\n    'secret_key': 'example'\n"
        ));
        assert!(contains_secret("  \"secret_key\" : \"example\" # comment"));
    }

    #[test]
    fn ignores_identifiers_comments_and_empty_fields() {
        for value in [
            "access_key: EXAMPLE",
            "# secret_key: example",
            "secret_key: # empty",
            "secret_key: '' # empty",
            "secret_key: \"\"",
            "secret_key: null",
            "secret_key: ~",
            "other_secret_key: example",
        ] {
            assert!(!contains_secret(value), "{value}");
        }
    }
}
