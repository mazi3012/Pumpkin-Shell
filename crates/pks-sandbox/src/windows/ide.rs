//! The IDE copy that the sandbox account runs (Phase 16b step 16.7).
//!
//! Kiro started from a folder under the user's profile exits at once when it runs as
//! the sandbox account (docs/poc/windows-kiro.md). A copy of the same files under
//! `C:\Program Files` runs. Program Files is writable only by administrators, so the
//! sandboxed copy also cannot be changed by the user or by a program running as the user
//! (PRD §1 row 12, the tamperable IDE install).

use std::fs;
use std::path::{Path, PathBuf};

/// Why an IDE copy could not be made.
#[derive(Debug, thiserror::Error)]
pub enum IdeError {
    /// A file or folder could not be read, created or copied.
    #[error("cannot copy {path}: {message}")]
    Io { path: String, message: String },
    /// The destination already exists. A copy never overwrites an existing folder.
    #[error("{0} already exists; remove it before copying again")]
    Exists(String),
    /// The source holds a link or junction, which the copy refuses to follow.
    #[error("{0} is a link; the copy does not follow links")]
    Link(String),
}

/// Copies the IDE folder `source` to `dest`, which must not exist. Missing parent folders
/// of `dest` are created. Returns the number of files copied. If the copy fails, `dest`
/// is removed again, so no partial copy stays.
///
/// # Errors
/// Fails when `dest` exists, when the source holds a link, or when a file cannot be
/// copied.
pub fn copy_ide(source: &Path, dest: &Path) -> Result<usize, IdeError> {
    if dest.exists() {
        return Err(IdeError::Exists(dest.display().to_string()));
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| io_error(parent, &e))?;
    }
    let mut copied = 0;
    let result = copy_tree(source, dest, &mut copied);
    if result.is_err() {
        let _ = fs::remove_dir_all(dest);
    }
    result.map(|()| copied)
}

/// Replaces an older copy at `dest` with a new copy of `source`. The old copy is removed
/// first. A link at `dest` is never followed: the link itself is removed. Returns the
/// number of files copied.
///
/// # Errors
/// Fails when the old copy cannot be removed (for example while Kiro runs from it), or
/// when the copy fails as `copy_ide` does.
pub fn replace_ide(source: &Path, dest: &Path) -> Result<usize, IdeError> {
    match fs::symlink_metadata(dest) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            fs::remove_dir_all(dest).map_err(|e| io_error(dest, &e))?;
        }
        Ok(_) => fs::remove_file(dest).map_err(|e| io_error(dest, &e))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_error(dest, &error)),
    }
    copy_ide(source, dest)
}

fn copy_tree(source: &Path, dest: &Path, copied: &mut usize) -> Result<(), IdeError> {
    fs::create_dir(dest).map_err(|e| io_error(dest, &e))?;
    let entries = fs::read_dir(source).map_err(|e| io_error(source, &e))?;
    for entry in entries {
        let entry = entry.map_err(|e| io_error(source, &e))?;
        let from = entry.path();
        let to: PathBuf = dest.join(entry.file_name());
        let kind = entry.file_type().map_err(|e| io_error(&from, &e))?;
        if kind.is_symlink() {
            return Err(IdeError::Link(from.display().to_string()));
        }
        if kind.is_dir() {
            copy_tree(&from, &to, copied)?;
        } else {
            fs::copy(&from, &to).map_err(|e| io_error(&from, &e))?;
            *copied += 1;
        }
    }
    Ok(())
}

fn io_error(path: &Path, error: &std::io::Error) -> IdeError {
    IdeError::Io {
        path: path.display().to_string(),
        message: error.to_string(),
    }
}
