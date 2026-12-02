//! Paths the sandbox account may read but never write (PRD FR-WS, protected list).
//! These are the files that run later on the host or that change how tools behave:
//! git hooks, IDE hooks and settings, environment and package config, and the
//! Pumpkin-Shell policy file.
//!
//! Paths that do not exist yet are not covered (a documented limit): a deny entry
//! needs an existing object to attach to. Step 16.4 covers the paths that exist when
//! the session starts.

use std::path::{Path, PathBuf};

/// Relative to the repo root, with `/` separators.
pub const PROTECTED: &[&str] = &[
    ".git/hooks",
    ".git/config",
    ".envrc",
    ".yarnrc.yml",
    ".npmrc",
    ".vscode",
    ".cursor",
    ".windsurf",
    ".kiro/settings",
    ".kiro/hooks",
    ".mcp.json",
    "pumpkin-shell.toml",
];

/// The protected paths under `root` that exist now.
pub fn existing(root: &Path) -> Vec<PathBuf> {
    PROTECTED
        .iter()
        .map(|relative| root.join(relative))
        .filter(|path| path.exists())
        .collect()
}
