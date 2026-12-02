//! Phase 16a, step 16.3 (ownership reset and crash repair), tested as the real
//! sandbox account. A file the sandbox creates in the repo must come back to the owner
//! after a revoke, and after a crash the service's repair must do the same. The
//! sandbox account logs on with a network logon (see windows_protected.rs). These tests
//! read the stored password and change owners, so they need an administrator shell.
#![cfg(windows)]
// Test-only FFI: LogonUserW and ImpersonateLoggedOnUser act as the sandbox account.
#![allow(unsafe_code)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use ::windows::Win32::Foundation::{CloseHandle, HANDLE};
use ::windows::Win32::Security::{
    ImpersonateLoggedOnUser, LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, LogonUserW,
    RevertToSelf,
};
use ::windows::core::PCWSTR;
use pks_sandbox::windows::account::{self, SANDBOX_ACCOUNT};
use pks_sandbox::windows::grant_log::GrantLog;
use pks_sandbox::windows::pipe::{self, Request};

/// A repo folder under C:\Users\Public, removed when the test ends.
struct Repo(PathBuf);

impl Repo {
    fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let public =
            std::env::var_os("PUBLIC").map_or(PathBuf::from(r"C:\Users\Public"), PathBuf::from);
        let root = public.join(format!(
            "pks-repair-test-{:08x}",
            (nanos as u32) ^ std::process::id() ^ unique_seq()
        ));
        if let Err(error) = std::fs::create_dir_all(&root) {
            panic!("create the repo folder: {error}");
        }
        Self(root)
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Runs `action` as the sandbox account, on this thread.
fn as_sandbox<T>(action: impl FnOnce() -> T) -> T {
    let password = match account::stored_password(SANDBOX_ACCOUNT) {
        Ok(Some(value)) => value,
        Ok(None) => panic!("no stored password for {SANDBOX_ACCOUNT}: install the account first"),
        Err(error) => panic!("read the stored password: {error}"),
    };
    let user = wide(SANDBOX_ACCOUNT);
    let domain = wide(".");
    let secret = wide(&password);
    let mut token = HANDLE::default();
    // SAFETY: the buffers live for the calls, and the token is closed below.
    unsafe {
        LogonUserW(
            PCWSTR(user.as_ptr()),
            PCWSTR(domain.as_ptr()),
            PCWSTR(secret.as_ptr()),
            LOGON32_LOGON_NETWORK,
            LOGON32_PROVIDER_DEFAULT,
            &mut token,
        )
    }
    .unwrap_or_else(|error| panic!("log on as {SANDBOX_ACCOUNT}: {error}"));
    // SAFETY: the token came from LogonUserW.
    unsafe { ImpersonateLoggedOnUser(token) }
        .unwrap_or_else(|error| panic!("impersonate {SANDBOX_ACCOUNT}: {error}"));
    let result = action();
    // SAFETY: reverting the impersonation of this thread, then closing the token.
    let _ = unsafe { RevertToSelf() };
    let _ = unsafe { CloseHandle(token) };
    result
}

/// The SID text of a path's owner. SIDs are compared, not names: names depend on the machine.
fn owner_sid_of(path: &Path) -> String {
    let script = format!(
        "(Get-Acl -LiteralPath '{}').GetOwner([System.Security.Principal.SecurityIdentifier]).Value",
        path.display().to_string().replace('\'', "''")
    );
    match Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
    {
        Ok(output) => String::from_utf8_lossy(&output.stdout).trim().to_owned(),
        Err(error) => panic!("read the owner: {error}"),
    }
}

fn require_administrator() {
    let elevated = match account::is_elevated() {
        Ok(value) => value,
        Err(error) => panic!("read the process token: {error}"),
    };
    assert!(
        elevated,
        "this test changes owners: run it from an administrator shell"
    );
}

/// A throwaway grant record file, removed by the caller.
fn log_file(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "pks-repair-{tag}-{}.txt",
        std::process::id() ^ unique_seq()
    ))
}

#[test]
fn a_revoke_gives_the_sandbox_files_back_to_the_owner_and_removes_access() {
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let repo = Repo::new();
    let root = repo.0.clone();
    let log_path = log_file("revoke");
    let log = GrantLog::new(log_path.clone());
    let owner = account::current_user_sid().expect("read the owner SID");

    assert_eq!(
        pipe::handle(Request::Grant(root.clone()), &log, &owner),
        "OK"
    );
    let made = root.join("made-by-sandbox.txt");
    let wrote = as_sandbox(|| std::fs::write(&made, "x").is_ok());
    assert!(wrote, "the sandbox account should create the file");
    assert_eq!(
        owner_sid_of(&made),
        sid_of_account(SANDBOX_ACCOUNT),
        "the file should be owned by the sandbox account before the revoke"
    );

    assert_eq!(
        pipe::handle(Request::Revoke(root.clone()), &log, &owner),
        "OK"
    );
    assert_eq!(
        owner_sid_of(&made),
        owner,
        "the owner must get the file back after the revoke"
    );
    let after = root.join("after.txt");
    let wrote_after = as_sandbox(|| std::fs::write(&after, "x").is_ok());
    assert!(
        !wrote_after,
        "the sandbox account has no access after the revoke"
    );
    let listed = log.list().expect("read the record");
    assert!(
        listed.is_empty(),
        "the record must be empty after the revoke"
    );
    let _ = std::fs::remove_file(log_path);
}

#[test]
fn repair_after_a_crash_gives_the_files_back_and_removes_access() {
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let repo = Repo::new();
    let root = repo.0.clone();
    let log_path = log_file("crash");
    let log = GrantLog::new(log_path.clone());
    let owner = account::current_user_sid().expect("read the owner SID");

    // The grant is recorded and applied, and then the service stops without a revoke.
    assert_eq!(
        pipe::handle(Request::Grant(root.clone()), &log, &owner),
        "OK"
    );
    let made = root.join("left-behind.txt");
    assert!(as_sandbox(|| std::fs::write(&made, "x").is_ok()));
    assert_eq!(
        log.list().expect("read the record").len(),
        1,
        "the grant must be recorded"
    );

    // The next service start runs the repair.
    let repaired = pipe::repair(&log, &owner).expect("repair");
    assert_eq!(repaired, 1, "one left-over grant should be repaired");
    assert_eq!(
        owner_sid_of(&made),
        owner,
        "the owner must get the file back after the repair"
    );
    let after = root.join("after-repair.txt");
    assert!(
        !as_sandbox(|| std::fs::write(&after, "x").is_ok()),
        "the sandbox account has no access after the repair"
    );
    assert!(log.list().expect("read the record").is_empty());
    let _ = std::fs::remove_file(log_path);
}

/// The SID text of a local account, looked up by PowerShell (name to SID).
fn sid_of_account(name: &str) -> String {
    let script = format!(
        "(New-Object System.Security.Principal.NTAccount('{name}')).Translate([System.Security.Principal.SecurityIdentifier]).Value"
    );
    match Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
    {
        Ok(output) => String::from_utf8_lossy(&output.stdout).trim().to_owned(),
        Err(error) => panic!("look up the SID of {name}: {error}"),
    }
}

/// A number that is different for every call in this test process.
fn unique_seq() -> u32 {
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
}
