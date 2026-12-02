//! Phase 16b, step 16.6: the cleanup removes the autostart entries the sandbox account
//! made during a session. The account's profile and hive are loaded with
//! LoadUserProfileW, as they are while the account is logged on. The test writes a Run
//! value and a Startup file, runs the cleanup, and checks that both are gone. The test
//! loads a profile, so it needs an administrator shell.
#![cfg(windows)]
// Test-only FFI: LogonUserW and LoadUserProfileW load the account's profile.
#![allow(unsafe_code)]

mod common;

use std::ffi::c_void;
use std::path::PathBuf;
use std::process::Command;

use ::windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
use ::windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use ::windows::Win32::Security::{
    LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, LogonUserW, PSID,
};
use ::windows::Win32::UI::Shell::{LoadUserProfileW, PROFILEINFOW, UnloadUserProfile};
use ::windows::core::{PCWSTR, PWSTR};
use pks_sandbox::windows::account::{self, SANDBOX_ACCOUNT};
use pks_sandbox::windows::autostart::clear_autostart;

/// `PI_NOUI`: load the profile without showing a dialog.
const PI_NOUI: u32 = 0x0000_0001;
/// `MAX_PATH`: the buffer size for the profile path that LoadUserProfileW fills in.
const MAX_PATH: usize = 260;
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const STARTUP_FOLDER: &str = r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup";
const VALUE_NAME: &str = "pks-test-autostart";
const FILE_NAME: &str = "pks-test-autostart.bat";

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn require_administrator() {
    let elevated = account::is_elevated().unwrap_or_else(|e| panic!("read the token: {e}"));
    assert!(
        elevated,
        "this test loads the account's profile: run it from an administrator shell"
    );
}

/// The SID text of a local account. Used as the key of the account's registry hive.
fn sid_of_account(name: &str) -> String {
    let sid = account::lookup_account_sid(name)
        .unwrap_or_else(|e| panic!("look up the SID of {name}: {e}"))
        .unwrap_or_else(|| panic!("account {name} does not exist"));
    let mut text = PWSTR(std::ptr::null_mut());
    // SAFETY: `sid` holds a complete SID. The text buffer is read and freed below.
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

/// Loads the account's profile. Returns the profile handle, the logon token, and the
/// profile folder. The caller unloads both.
fn load_profile() -> (HANDLE, HANDLE, PathBuf) {
    let password = match account::stored_password(SANDBOX_ACCOUNT) {
        Ok(Some(value)) => value,
        Ok(None) => panic!("no stored password for {SANDBOX_ACCOUNT}: install the account first"),
        Err(error) => panic!("read the stored password: {error}"),
    };
    let mut user = wide(SANDBOX_ACCOUNT);
    let domain = wide(".");
    let secret = wide(&password);
    let mut token = HANDLE::default();
    // SAFETY: the buffers live for the call. The token is closed by the caller.
    unsafe {
        LogonUserW(
            PCWSTR(user.as_ptr()),
            PCWSTR(domain.as_ptr()),
            PCWSTR(secret.as_ptr()),
            LOGON32_LOGON_INTERACTIVE,
            LOGON32_PROVIDER_DEFAULT,
            &mut token,
        )
    }
    .unwrap_or_else(|error| panic!("log on as {SANDBOX_ACCOUNT}: {error}"));
    let mut path_buffer = vec![0u16; MAX_PATH];
    let mut info = PROFILEINFOW {
        dwSize: u32::try_from(std::mem::size_of::<PROFILEINFOW>()).unwrap_or(0),
        dwFlags: PI_NOUI,
        lpUserName: PWSTR(user.as_mut_ptr()),
        lpProfilePath: PWSTR(path_buffer.as_mut_ptr()),
        ..Default::default()
    };
    // SAFETY: `info` and the buffers it points to live for the call.
    unsafe { LoadUserProfileW(token, &mut info) }
        .unwrap_or_else(|error| panic!("load the profile of {SANDBOX_ACCOUNT}: {error}"));
    let end = path_buffer.iter().position(|&c| c == 0).unwrap_or(0);
    let profile = PathBuf::from(String::from_utf16_lossy(&path_buffer[..end]));
    (info.hProfile, token, profile)
}

/// Unloads the profile and closes the token when dropped, including after a failed assertion.
struct LoadedProfile {
    profile: HANDLE,
    token: HANDLE,
}

impl Drop for LoadedProfile {
    fn drop(&mut self) {
        // SAFETY: both handles came from load_profile and are released once here.
        let _ = unsafe { UnloadUserProfile(self.token, self.profile) };
        let _ = unsafe { CloseHandle(self.token) };
    }
}

#[test]
fn the_cleanup_removes_the_run_value_and_the_startup_file_of_the_account() {
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let sid = sid_of_account(SANDBOX_ACCOUNT);
    let (profile, token, profile_dir) = load_profile();
    let _loaded = LoadedProfile { profile, token };

    let run_key = format!(r"HKU\{sid}\{RUN_KEY}");
    let written = Command::new("reg.exe")
        .args([
            "add", &run_key, "/v", VALUE_NAME, "/t", "REG_SZ", "/d", "cmd.exe", "/f",
        ])
        .status()
        .unwrap_or_else(|e| panic!("run reg.exe: {e}"));
    assert!(written.success(), "the test could not write the Run value");

    let startup = profile_dir.join(STARTUP_FOLDER);
    std::fs::create_dir_all(&startup)
        .unwrap_or_else(|e| panic!("create {}: {e}", startup.display()));
    let startup_file = startup.join(FILE_NAME);
    std::fs::write(&startup_file, "@echo off\r\n")
        .unwrap_or_else(|e| panic!("write {}: {e}", startup_file.display()));

    let removed = clear_autostart(&sid, &profile_dir)
        .unwrap_or_else(|e| panic!("clear the autostart entries: {e}"));
    // The account may already hold entries from earlier sessions, so the count is a
    // lower bound. The two entries written here must be among those removed.
    assert!(
        removed >= 2,
        "at least the Run value and the Startup file must be removed, got {removed}"
    );

    let still_there = Command::new("reg.exe")
        .args(["query", &run_key, "/v", VALUE_NAME])
        .status()
        .unwrap_or_else(|e| panic!("run reg.exe: {e}"));
    assert!(
        !still_there.success(),
        "the Run value must be gone after the cleanup"
    );
    assert!(
        !startup_file.exists(),
        "the Startup file must be gone after the cleanup"
    );
}
