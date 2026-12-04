//! Phase 17a, step 17a.1b: the broker pipe answers the user and the sandbox account.
//! The sandbox account is used by impersonation, as in `windows_network`. The test
//! creates the sandbox account if it is missing, so it needs an administrator shell.
//!
//! Not covered here: a second local account being refused. The access list is checked
//! as text in `windows::broker` unit tests; a live refusal test needs a second account.
#![cfg(windows)]
// Test-only FFI: LogonUserW and ImpersonateLoggedOnUser act as the sandbox account.
#![allow(unsafe_code)]

mod common;

use std::ffi::c_void;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use ::windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
use ::windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use ::windows::Win32::Security::{
    ImpersonateLoggedOnUser, LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, LogonUserW, PSID,
    RevertToSelf,
};
use ::windows::core::{PCWSTR, PWSTR};
use pks_sandbox::broker::{Decision, Handler, Request};
use pks_sandbox::windows::account::{self, SANDBOX_ACCOUNT};
use pks_sandbox::windows::broker::{pipe_name, request, serve, wake};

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
    // SAFETY: the token was opened above and is closed once.
    let _ = unsafe { CloseHandle(token) };
    result
}

/// The SID text of a local account.
fn sid_of_account(name: &str) -> String {
    let sid = account::lookup_account_sid(name)
        .unwrap_or_else(|e| panic!("look up the SID of {name}: {e}"))
        .unwrap_or_else(|| panic!("account {name} does not exist"));
    let mut text = PWSTR(std::ptr::null_mut());
    // SAFETY: `sid` holds a complete SID from LookupAccountNameW. The text is freed below.
    let value = unsafe {
        ConvertSidToStringSidW(PSID(sid.as_ptr().cast_mut().cast::<c_void>()), &mut text)
            .unwrap_or_else(|e| panic!("convert the SID of {name} to text: {e}"));
        text.to_string()
            .unwrap_or_else(|e| panic!("decode the SID text: {e}"))
    };
    // SAFETY: the text came from ConvertSidToStringSidW and is freed once.
    let _ = unsafe { LocalFree(Some(HLOCAL(text.0.cast::<c_void>()))) };
    value
}

fn require_administrator() {
    let elevated = account::is_elevated().unwrap_or_else(|e| panic!("read the token: {e}"));
    assert!(
        elevated,
        "this test changes the account setup: run it from an administrator shell"
    );
}

/// Answers every request with "allow", so the reply shows the request got through.
struct Allow;

impl Handler for Allow {
    fn approve(&self, _: &Request) -> Decision {
        Decision::Allow
    }
    fn copy_url(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn warn(&self, _: &str) {}
    fn open_url(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn push(&self, _: &str, _: &str) -> Result<(), String> {
        Ok(())
    }
}

#[test]
fn the_owner_and_the_sandbox_account_both_get_an_answer() {
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let owner_sid = account::current_user_sid().expect("read the owner SID");
    let sandbox_sid = sid_of_account(SANDBOX_ACCOUNT);
    let name = pipe_name("pkstest17a1b").expect("a valid pipe name");

    let stop = Arc::new(AtomicBool::new(false));
    let handler: Arc<dyn Handler + Send + Sync> = Arc::new(Allow);
    let listener = {
        let (name, owner, sandbox, stop) = (
            name.clone(),
            owner_sid.clone(),
            sandbox_sid.clone(),
            Arc::clone(&stop),
        );
        std::thread::spawn(move || serve(&name, &owner, &sandbox, handler, stop))
    };

    let owner_reply = request(&name, "open\thttps://example.com/owner");
    let sandbox_reply = as_sandbox(|| request(&name, "open\thttps://example.com/sandbox"));

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    wake(&name);
    listener
        .join()
        .unwrap_or_else(|_| panic!("the listener thread panicked"))
        .unwrap_or_else(|e| panic!("the listener failed: {e}"));

    assert_eq!(
        owner_reply.expect("the owner must reach the broker pipe"),
        "ok\tdone"
    );
    assert_eq!(
        sandbox_reply.expect("the sandbox account must reach the broker pipe"),
        "ok\tdone"
    );
    // Connecting keeps the pipe busy for a moment; a second run with the same name works.
    std::thread::sleep(Duration::from_millis(50));
}
