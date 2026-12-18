//! Path invariants shared by native, pinned Isotope launchers.
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

pub(super) fn protected(path: &Path, mode: u32, directory: bool) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if metadata.uid() != 0
        || metadata.gid() != 0
        || metadata.mode() & 0o7777 != mode
        || if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file() || metadata.nlink() != 1
        }
    {
        return Err(format!(
            "unsafe native installation entry: {}",
            path.display()
        ));
    }
    Ok(())
}

pub(super) fn verify_stub(path: &Path, contents: &str) -> Result<(), String> {
    protected(path, 0o755, false)?;
    if fs::read(path).ok().as_deref() != Some(contents.as_bytes()) {
        return Err("native launcher contents changed".into());
    }
    Ok(())
}

pub(super) fn prepare_directory(path: &Path) -> Result<(), String> {
    for directory in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        match fs::symlink_metadata(directory) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(directory).map_err(|e| e.to_string())?;
                fs::set_permissions(directory, fs::Permissions::from_mode(0o755))
                    .map_err(|e| e.to_string())?;
            }
            Err(error) => return Err(error.to_string()),
            Ok(_) => {}
        }
        verify_directory(directory)?;
    }
    Ok(())
}

pub(super) fn verify_directory(path: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(format!("unsafe native directory: {}", path.display()));
    }
    no_acl(path)
}

pub(super) fn no_acl(path: &Path) -> Result<(), String> {
    // Reject ACLs rather than treating mode bits as proof against same-user writes.
    let result = Command::new("/bin/ls")
        .args(["-lde", "--"])
        .arg(path)
        .env_clear()
        .output()
        .map_err(|e| e.to_string())?;
    if !result.status.success()
        || result
            .stdout
            .split(|b| *b == b'\n')
            .filter(|line| !line.is_empty())
            .count()
            != 1
    {
        return Err(format!(
            "ACLs are not supported on native installation paths: {}",
            path.display()
        ));
    }
    Ok(())
}
