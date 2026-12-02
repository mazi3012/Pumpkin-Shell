//! Phase 16a, step 16.3 (first part): grant and revoke the sandbox account's
//! access on a folder. These tests change the access list of a throwaway folder
//! in the temp directory, never a real repo. They read the account's SID only.
//! Run from an administrator shell. Without it they fail with a message.
#![cfg(windows)]

mod common;

use std::path::PathBuf;
use std::process::Command;

use pks_sandbox::windows::account::{self, SANDBOX_ACCOUNT};
use pks_sandbox::windows::repo::{self, RepoError};

/// A throwaway folder, removed when the test ends.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        // Unique enough for one test run: time and process id.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "pks-repo-test-{:08x}",
            (nanos as u32) ^ std::process::id() ^ unique_seq()
        ));
        if let Err(error) = std::fs::create_dir_all(&path) {
            panic!("create the test folder: {error}");
        }
        if let Err(error) = std::fs::write(path.join("kept.txt"), "x") {
            panic!("write a test file: {error}");
        }
        Self(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `icacls` output for a folder: what Windows stores in the access list.
fn access_list(path: &PathBuf) -> String {
    let output = match Command::new("icacls").arg(path).output() {
        Ok(output) => output,
        Err(error) => panic!("run icacls: {error}"),
    };
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn require_administrator() {
    let elevated = match account::is_elevated() {
        Ok(value) => value,
        Err(error) => panic!("read the process token: {error}"),
    };
    assert!(
        elevated,
        "these tests change access lists: run them from an administrator shell"
    );
}

#[test]
fn a_grant_adds_an_inheritable_entry_and_keeps_the_others() {
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let folder = Folder::new();
    let before = access_list(&folder.0);
    let owner = std::env::var("USERNAME").unwrap_or_default();

    repo::grant(&folder.0, SANDBOX_ACCOUNT).expect("grant the sandbox account");

    let after = access_list(&folder.0);
    assert!(
        after.to_ascii_lowercase().contains(&format!(
            "{}:(oi)(ci)",
            SANDBOX_ACCOUNT.to_ascii_lowercase()
        )),
        "the sandbox account should have an inheritable entry:\n{after}"
    );
    assert!(
        after
            .to_ascii_lowercase()
            .contains(&owner.to_ascii_lowercase()),
        "the owner's entry must be kept:\n{after}"
    );
    assert!(
        !before
            .to_ascii_lowercase()
            .contains(&SANDBOX_ACCOUNT.to_ascii_lowercase()),
        "the account must not have an entry before the grant:\n{before}"
    );
}

#[test]
fn a_revoke_removes_the_sandbox_account_and_keeps_the_others() {
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let folder = Folder::new();
    let owner = std::env::var("USERNAME").unwrap_or_default();

    repo::grant(&folder.0, SANDBOX_ACCOUNT).expect("grant the sandbox account");
    repo::revoke(&folder.0, SANDBOX_ACCOUNT).expect("revoke the sandbox account");

    let after = access_list(&folder.0).to_ascii_lowercase();
    assert!(
        !after.contains(&SANDBOX_ACCOUNT.to_ascii_lowercase()),
        "the sandbox account must have no entry after revoke:\n{after}"
    );
    assert!(
        after.contains(&owner.to_ascii_lowercase()),
        "the owner's entry must be kept after revoke:\n{after}"
    );
}

#[test]
fn a_grant_for_a_missing_account_is_refused() {
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let folder = Folder::new();
    let result = repo::grant(&folder.0, "pks-no-such-account");
    assert!(
        matches!(result, Err(RepoError::NoAccount(_))),
        "a missing account must not get access: {result:?}"
    );
}

/// A number that is different for every call in this test process.
fn unique_seq() -> u32 {
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
}
