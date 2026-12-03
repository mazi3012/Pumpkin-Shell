//! Phase 16b, step 16.6: at session end the service ends every process that runs as
//! the sandbox account, and nothing else. The sandbox process is started with
//! CreateProcessWithLogonW, so it runs under the account's own token. The owner's process
//! is a control and must survive. The test ends processes, so it needs an administrator
//! shell.
#![cfg(windows)]
// Test-only FFI: CreateProcessWithLogonW starts the sandbox process, and its handles are closed.
#![allow(unsafe_code)]

mod common;

use std::mem::size_of;
use std::process::Command;

use ::windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use ::windows::Win32::System::Threading::{
    CREATE_PROCESS_LOGON_FLAGS, CreateProcessWithLogonW, GetExitCodeProcess,
    PROCESS_CREATION_FLAGS, PROCESS_INFORMATION, STARTUPINFOW, WaitForSingleObject,
};
use ::windows::core::{PCWSTR, PWSTR};
use pks_sandbox::windows::account::{self, SANDBOX_ACCOUNT};
use pks_sandbox::windows::processes::kill_account_processes;

/// The exit code the module gives the processes it ends.
const KILLED_EXIT_CODE: u32 = 1;
const PING: &str = r"C:\Windows\System32\PING.EXE";

/// A process handle that is closed on drop.
struct ProcessHandle(HANDLE);

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from CreateProcessWithLogonW and is closed once.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn require_administrator() {
    let elevated = account::is_elevated().unwrap_or_else(|e| panic!("read the token: {e}"));
    assert!(
        elevated,
        "this test ends processes: run it from an administrator shell"
    );
}

/// Starts `ping` as the sandbox account. Returns the process handle, which the caller closes.
fn start_as_sandbox() -> ProcessHandle {
    let password = match account::stored_password(SANDBOX_ACCOUNT) {
        Ok(Some(value)) => value,
        Ok(None) => panic!("no stored password for {SANDBOX_ACCOUNT}: install the account first"),
        Err(error) => panic!("read the stored password: {error}"),
    };
    let user = wide(SANDBOX_ACCOUNT);
    let domain = wide(".");
    let secret = wide(&password);
    let application = wide(PING);
    let mut line = wide("PING.EXE -n 120 127.0.0.1");
    let startup = STARTUPINFOW {
        cb: u32::try_from(size_of::<STARTUPINFOW>()).unwrap_or(0),
        ..Default::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: every buffer lives for the call. The thread handle is closed below. The
    // process handle is returned to the caller, who closes it.
    unsafe {
        CreateProcessWithLogonW(
            PCWSTR(user.as_ptr()),
            PCWSTR(domain.as_ptr()),
            PCWSTR(secret.as_ptr()),
            CREATE_PROCESS_LOGON_FLAGS(0),
            PCWSTR(application.as_ptr()),
            Some(PWSTR(line.as_mut_ptr())),
            PROCESS_CREATION_FLAGS(0),
            None,
            PCWSTR::null(),
            &startup,
            &mut info,
        )
    }
    .unwrap_or_else(|error| panic!("start ping as {SANDBOX_ACCOUNT}: {error}"));
    // SAFETY: the thread handle came from CreateProcessWithLogonW and is closed once.
    let _ = unsafe { CloseHandle(info.hThread) };
    ProcessHandle(info.hProcess)
}

#[test]
fn ending_the_account_processes_ends_the_sandbox_process_and_spares_the_owners() {
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let sid = account::lookup_account_sid(SANDBOX_ACCOUNT)
        .unwrap_or_else(|e| panic!("look up {SANDBOX_ACCOUNT}: {e}"))
        .unwrap_or_else(|| panic!("account {SANDBOX_ACCOUNT} does not exist"));

    let sandbox_process = start_as_sandbox();
    let mut owner = Command::new("PING.EXE")
        .args(["-n", "120", "127.0.0.1"])
        .spawn()
        .unwrap_or_else(|e| panic!("start the owner's ping: {e}"));

    let ended = kill_account_processes(&sid).unwrap_or_else(|e| panic!("end the processes: {e}"));
    assert!(
        ended >= 1,
        "at least the sandbox ping must be ended, got {ended}"
    );

    // SAFETY: the handle stays open until `sandbox_process` drops at the end of the test.
    let waited = unsafe { WaitForSingleObject(sandbox_process.0, 5_000) };
    assert_eq!(
        waited, WAIT_OBJECT_0,
        "the sandbox ping must have exited within 5 seconds"
    );
    let mut code = 0u32;
    // SAFETY: the process has exited, and `code` receives its exit code.
    unsafe { GetExitCodeProcess(sandbox_process.0, &mut code) }
        .unwrap_or_else(|e| panic!("read the sandbox ping's exit code: {e}"));
    assert_eq!(
        code, KILLED_EXIT_CODE,
        "the sandbox ping must end with the module's exit code"
    );

    let owner_alive = owner
        .try_wait()
        .unwrap_or_else(|e| panic!("check the owner's ping: {e}"))
        .is_none();
    assert!(
        owner_alive,
        "the owner's ping must not be ended: the cleanup touches only the account's processes"
    );
    let _ = owner.kill();
    let _ = owner.wait();
}
