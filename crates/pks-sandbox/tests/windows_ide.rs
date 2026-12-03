//! Phase 16b, step 16.7: an IDE folder copied to Program Files runs as the sandbox
//! account and stays running, and an existing destination is never overwritten. The
//! stand-in IDE is a copy of ping.exe named Kiro.exe, so the test runs on machines
//! without Kiro. The real Kiro copy is checked by hand (docs/poc/windows-kiro.md). The
//! test writes under Program Files, so it needs an administrator shell.
#![cfg(windows)]
// Test-only FFI: CreateProcessWithLogonW starts the sandbox copy, and its handles are closed.
#![allow(unsafe_code)]

mod common;

use std::mem::size_of;
use std::path::{Path, PathBuf};

use ::windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use ::windows::Win32::System::Threading::{
    CREATE_PROCESS_LOGON_FLAGS, CreateProcessWithLogonW, PROCESS_CREATION_FLAGS,
    PROCESS_INFORMATION, STARTUPINFOW, WaitForSingleObject,
};
use ::windows::core::{PCWSTR, PWSTR};
use pks_sandbox::windows::account::{self, SANDBOX_ACCOUNT};
use pks_sandbox::windows::ide::{IdeError, copy_ide, replace_ide};
use pks_sandbox::windows::processes::kill_account_processes;

const PING: &str = r"C:\Windows\System32\PING.EXE";

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn require_administrator() {
    let elevated = account::is_elevated().unwrap_or_else(|e| panic!("read the token: {e}"));
    assert!(
        elevated,
        "this test writes under Program Files: run it from an administrator shell"
    );
}

/// A folder removed when dropped: the stand-in source tree or the Program Files test folder.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn unique(tag: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{tag}-{:08x}", (nanos as u32) ^ std::process::id())
}

/// The stand-in IDE: ping.exe named Kiro.exe, and one nested file.
fn stand_in_ide(root: &Path) {
    std::fs::create_dir_all(root.join("resources").join("app"))
        .unwrap_or_else(|e| panic!("create the stand-in tree: {e}"));
    std::fs::copy(PING, root.join("Kiro.exe")).unwrap_or_else(|e| panic!("copy ping.exe: {e}"));
    std::fs::write(root.join("resources").join("app").join("marker.txt"), "x")
        .unwrap_or_else(|e| panic!("write the marker: {e}"));
}

/// Starts `exe` as the sandbox account in `cwd`. Returns the process handle, which the caller closes.
fn start_as_sandbox(exe: &Path, args: &str, cwd: &Path) -> HANDLE {
    let password = match account::stored_password(SANDBOX_ACCOUNT) {
        Ok(Some(value)) => value,
        Ok(None) => panic!("no stored password for {SANDBOX_ACCOUNT}: install the account first"),
        Err(error) => panic!("read the stored password: {error}"),
    };
    let user = wide(SANDBOX_ACCOUNT);
    let domain = wide(".");
    let secret = wide(&password);
    let application = wide(&exe.display().to_string());
    let mut line = wide(&format!("\"{}\" {args}", exe.display()));
    let directory = wide(&cwd.display().to_string());
    let startup = STARTUPINFOW {
        cb: u32::try_from(size_of::<STARTUPINFOW>()).unwrap_or(0),
        ..Default::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: every buffer lives for the call. The thread handle is closed here, and the
    // process handle is returned to the caller.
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
            PCWSTR(directory.as_ptr()),
            &startup,
            &mut info,
        )
    }
    .unwrap_or_else(|e| panic!("start {} as {SANDBOX_ACCOUNT}: {e}", exe.display()));
    // SAFETY: closes the thread handle once.
    let _ = unsafe { CloseHandle(info.hThread) };
    info.hProcess
}

#[test]
fn the_copy_runs_as_the_sandbox_account_and_never_overwrites() {
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let program_files = std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("the ProgramFiles variable is not set"));

    let source = Scratch(std::env::temp_dir().join(unique("pks-ide-source")));
    stand_in_ide(&source.0);
    let target_root = Scratch(program_files.join(unique("PKS-Test-ide")));
    let dest = target_root.0.join("kiro");

    let copied = copy_ide(&source.0, &dest).unwrap_or_else(|e| panic!("copy the IDE: {e}"));
    assert_eq!(
        copied, 2,
        "the stand-in has two files: Kiro.exe and marker.txt"
    );

    let again = copy_ide(&source.0, &dest);
    assert!(
        matches!(again, Err(IdeError::Exists(_))),
        "a second copy must refuse to overwrite, got {again:?}"
    );

    let process = start_as_sandbox(&dest.join("Kiro.exe"), "-n 60 127.0.0.1", &dest);
    // SAFETY: the handle is open until closed below.
    let waited = unsafe { WaitForSingleObject(process, 2_000) };
    assert_eq!(
        waited, WAIT_TIMEOUT,
        "the copy must still be running two seconds after it starts as the sandbox account"
    );

    let sid = account::lookup_account_sid(SANDBOX_ACCOUNT)
        .unwrap_or_else(|e| panic!("look up {SANDBOX_ACCOUNT}: {e}"))
        .unwrap_or_else(|| panic!("account {SANDBOX_ACCOUNT} does not exist"));
    kill_account_processes(&sid).unwrap_or_else(|e| panic!("end the copy: {e}"));
    // The copy must be gone. It may have exited on its own just before the kill, which is fine.
    // SAFETY: the handle is open until closed below.
    let exited = unsafe { WaitForSingleObject(process, 5_000) };
    assert_eq!(
        exited, WAIT_OBJECT_0,
        "the sandbox copy must have ended after kill_account_processes"
    );
    // SAFETY: closes the process handle once.
    let _ = unsafe { CloseHandle(process) };
}

#[test]
fn replacing_an_older_copy_leaves_only_the_new_files() {
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let program_files = std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("the ProgramFiles variable is not set"));
    let source = Scratch(std::env::temp_dir().join(unique("pks-ide-replace-src")));
    stand_in_ide(&source.0);
    let target_root = Scratch(program_files.join(unique("PKS-Test-replace")));
    let dest = target_root.0.join("kiro");

    copy_ide(&source.0, &dest).unwrap_or_else(|e| panic!("first copy: {e}"));
    std::fs::write(dest.join("resources").join("app").join("old.txt"), "old")
        .unwrap_or_else(|e| panic!("write the old file: {e}"));
    std::fs::write(
        source.0.join("resources").join("app").join("new.txt"),
        "new",
    )
    .unwrap_or_else(|e| panic!("write the new file: {e}"));

    let copied = replace_ide(&source.0, &dest).unwrap_or_else(|e| panic!("replace: {e}"));
    assert_eq!(copied, 3, "the source now has three files");
    assert!(
        !dest.join("resources").join("app").join("old.txt").exists(),
        "the replaced copy must not keep files that the new source does not have"
    );
    assert!(dest.join("resources").join("app").join("new.txt").is_file());
}
