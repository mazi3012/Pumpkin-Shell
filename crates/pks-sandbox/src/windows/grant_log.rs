//! The record of folders the service has granted to the sandbox account (Phase 16a,
//! step 16.3: crash repair).
//!
//! The service writes this file before it grants a folder, and removes the line when
//! it revokes the folder. If the service stops or the machine crashes while a session
//! is open, the next service start finds the lines and revokes those folders (see
//! `pipe::repair`).
//!
//! The file lives under Program Files (see `production`), which only administrators can
//! change, so the sandbox account cannot edit the record.

use std::io;
use std::path::{Path, PathBuf};

/// The grant record file.
pub struct GrantLog {
    path: PathBuf,
}

impl GrantLog {
    /// A record at this path. Tests use a file in a temp folder.
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// The record the running service uses: `grants.txt` in the folder of the service
    /// binary. The installer puts that binary under Program Files, so the record is
    /// administrator-only too.
    ///
    /// # Errors
    /// Fails when the running program's own path is not known.
    pub fn beside_binary() -> io::Result<Self> {
        let exe = std::env::current_exe()?;
        let folder = exe
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "the program has no folder"))?;
        Ok(Self::new(folder.join("grants.txt")))
    }

    /// The folders recorded as granted.
    ///
    /// # Errors
    /// Fails when the file exists but cannot be read. A missing file is an empty list.
    pub fn list(&self) -> io::Result<Vec<PathBuf>> {
        match std::fs::read_to_string(&self.path) {
            Ok(text) => Ok(text
                .lines()
                .filter(|line| !line.is_empty())
                .map(PathBuf::from)
                .collect()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(error),
        }
    }

    /// Adds a folder to the record (once).
    ///
    /// # Errors
    /// Fails when the file cannot be written.
    pub fn record(&self, folder: &Path) -> io::Result<()> {
        let mut folders = self.list()?;
        if folders.iter().any(|existing| existing == folder) {
            return Ok(());
        }
        folders.push(folder.to_path_buf());
        self.write(&folders)
    }

    /// Removes a folder from the record.
    ///
    /// # Errors
    /// Fails when the file cannot be written.
    pub fn remove(&self, folder: &Path) -> io::Result<()> {
        let folders: Vec<PathBuf> = self
            .list()?
            .into_iter()
            .filter(|existing| existing != folder)
            .collect();
        self.write(&folders)
    }

    fn write(&self, folders: &[PathBuf]) -> io::Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut text = String::new();
        for folder in folders {
            text.push_str(&folder.display().to_string());
            text.push('\n');
        }
        std::fs::write(&self.path, text)
    }
}
