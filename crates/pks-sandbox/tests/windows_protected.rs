//! Phase 16a, step 16.4: deny-write entries on protected paths, checked as the real
//! sandbox account. The test logs on as `pks-sandbox` with its stored password,
//! impersonates it, and tries to write. It needs an administrator shell (to read the
//! stored password and change access lists). Without it the test fails with a message.
//!
//! The test folder is under C:\Users\Public, because the sandbox account cannot
//! reach the owner's profile folders at all (that is the design, not a test choice).
#![cfg(windows)]
// Test-only FFI: LogonUserW and ImpersonateLoggedOnUser act as the sandbox account.
// The workspace lint `unsafe_code = "deny"` is relaxed for this file alone.
#![allow(unsafe_code)]

mod common;

use std::path::{Path, PathBuf};

use ::windows::Win32::Foundation::{CloseHandle, HANDLE};
use ::windows::Win32::Security::{
    ImpersonateLoggedOnUser, LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, LogonUserW,
    RevertToSelf,
};
use ::windows::core::PCWSTR;
use pks_sandbox::windows::account::{self, SANDBOX_ACCOUNT};
use pks_sandbox::windows::grant_log::GrantLog;
use pks_sandbox::windows::pipe::{self, Request};

/// A repo folder with the protected paths already present, removed when the test ends.
struct Repo(PathBuf);

impl Repo {
    fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let public =
            std::env::var_os("PUBLIC").map_or(PathBuf::from(r"C:\Users\Public"), PathBuf::from);
        let root = public.join(format!(
            "pks-protect-test-{:08x}",
            (nanos as u32) ^ std::process::id() ^ unique_seq()
        ));
        for folder in [".kiro/hooks", ".git/hooks"] {
            if let Err(error) = std::fs::create_dir_all(root.join(folder)) {
                panic!("create {folder}: {error}");
            }
        }
        if let Err(error) = std::fs::write(root.join(".kiro/hooks/existing.txt"), "x") {
            panic!("write a protected file: {error}");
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

/// Runs `action` as the sandbox account: logs on (a network logon, so the token does not carry the
/// INTERACTIVE group, whose rights on C:\Users\Public would otherwise hide the result) with its stored password, impersonates it,
/// runs the action on this thread, then reverts.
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
    // SAFETY: the buffers live for the calls. The token is closed below.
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
    // SAFETY: reverting the impersonation of this thread.
    let _ = unsafe { RevertToSelf() };
    // SAFETY: the token is closed once.
    let _ = unsafe { CloseHandle(token) };
    result
}

fn can_write(path: &Path) -> bool {
    std::fs::write(path, "probe").is_ok()
}

fn require_administrator() {
    let elevated = match account::is_elevated() {
        Ok(value) => value,
        Err(error) => panic!("read the process token: {error}"),
    };
    assert!(
        elevated,
        "this test reads the stored password and changes access lists: run it from an administrator shell"
    );
}

#[test]
fn the_sandbox_account_writes_the_repo_but_not_the_protected_paths_and_loses_access_on_revoke() {
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let repo = Repo::new();
    let root = repo.0.clone();

    let log_path = std::env::temp_dir().join(format!(
        "pks-protect-log-{}.txt",
        std::process::id() ^ unique_seq()
    ));
    let log = GrantLog::new(log_path.clone());
    let owner = account::current_user_sid().expect("read the owner SID");
    assert_eq!(
        pipe::handle(
            Request::Grant(root.clone()),
            &log,
            &owner,
            &mut pipe::Session::new()
        ),
        "OK",
        "the grant should be applied"
    );

    let open_file = root.join("allowed.txt");
    let hook_file = root.join(".kiro/hooks/new.txt");
    let existing_hook = root.join(".kiro/hooks/existing.txt");
    let (wrote_repo, wrote_hook, read_hook) = as_sandbox(|| {
        (
            can_write(&open_file),
            can_write(&hook_file),
            std::fs::read_to_string(&existing_hook).is_ok(),
        )
    });
    assert!(
        wrote_repo,
        "the sandbox account should write ordinary repo files"
    );
    assert!(
        !wrote_hook,
        "the sandbox account must not write a protected folder"
    );
    assert!(
        read_hook,
        "the sandbox account must still read a protected folder"
    );

    assert_eq!(
        pipe::handle(
            Request::Revoke(root.clone()),
            &log,
            &owner,
            &mut pipe::Session::new()
        ),
        "OK",
        "the revoke should be applied"
    );
    let after_revoke = root.join("after-revoke.txt");
    let wrote_after = as_sandbox(|| can_write(&after_revoke));
    assert!(
        !wrote_after,
        "after the revoke the sandbox account has no write access"
    );
    let _ = std::fs::remove_file(log_path);
}

/// A number that is different for every call in this test process.
fn unique_seq() -> u32 {
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
}
