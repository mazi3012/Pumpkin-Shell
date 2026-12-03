//! Phase 16b, step 16.6: the cleanup removes the autostart entries the sandbox account
//! made during a session. It runs in the state a session end leaves behind: no program of
//! the account is running, so its registry hive is not loaded. The test writes a Run value
//! and a Startup file, unloads the profile, runs the cleanup, then loads the profile again
//! and checks that both are gone. It loads a profile, so it needs an administrator shell.
#![cfg(windows)]
// Test-only FFI: LogonUserW and LoadUserProfileW load the account's profile.
#![allow(unsafe_code)]

mod common;

use std::path::PathBuf;
use std::process::Command;

use ::windows::Win32::Foundation::{CloseHandle, HANDLE};
use ::windows::Win32::Security::{LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, LogonUserW};
use ::windows::Win32::UI::Shell::{LoadUserProfileW, PROFILEINFOW, UnloadUserProfile};
use ::windows::core::{PCWSTR, PWSTR};
use pks_sandbox::windows::account::{self, SANDBOX_ACCOUNT};
use pks_sandbox::windows::autostart::{clear_for_account, profile_dir};

/// `PI_NOUI`: load the profile without showing a dialog.
const PI_NOUI: u32 = 0x0000_0001;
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

/// The account's profile, loaded until this value is dropped.
struct LoadedProfile {
    profile: HANDLE,
    token: HANDLE,
}

impl LoadedProfile {
    fn load(password: &str) -> Self {
        let mut user = wide(SANDBOX_ACCOUNT);
        let domain = wide(".");
        let secret = wide(password);
        let mut token = HANDLE::default();
        // SAFETY: the buffers live for the call. The token is closed in `drop`.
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
        .unwrap_or_else(|e| panic!("log on as {SANDBOX_ACCOUNT}: {e}"));
        let mut info = PROFILEINFOW {
            dwSize: u32::try_from(std::mem::size_of::<PROFILEINFOW>()).unwrap_or(0),
            dwFlags: PI_NOUI,
            lpUserName: PWSTR(user.as_mut_ptr()),
            ..Default::default()
        };
        // SAFETY: `info` and the name it points to live for the call.
        unsafe { LoadUserProfileW(token, &mut info) }
            .unwrap_or_else(|e| panic!("load the profile of {SANDBOX_ACCOUNT}: {e}"));
        Self {
            profile: info.hProfile,
            token,
        }
    }
}

impl Drop for LoadedProfile {
    fn drop(&mut self) {
        // SAFETY: both handles came from `load` and are released once here.
        let _ = unsafe { UnloadUserProfile(self.token, self.profile) };
        let _ = unsafe { CloseHandle(self.token) };
    }
}

fn reg(args: &[&str]) -> bool {
    Command::new("reg.exe")
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("run reg.exe: {e}"))
        .status
        .success()
}

#[test]
fn the_cleanup_removes_the_run_value_and_the_startup_file_after_the_profile_is_unloaded() {
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let password = match account::stored_password(SANDBOX_ACCOUNT) {
        Ok(Some(value)) => value,
        Ok(None) => panic!("no stored password for {SANDBOX_ACCOUNT}: install the account first"),
        Err(error) => panic!("read the stored password: {error}"),
    };
    let sid = account::account_sid_text(SANDBOX_ACCOUNT)
        .unwrap_or_else(|e| panic!("read the SID of {SANDBOX_ACCOUNT}: {e}"));
    // The profile folder is created the first time the account logs on. A fresh CI runner
    // has never logged on as the account, so load and unload the profile once to create it.
    drop(LoadedProfile::load(&password));
    let folder = profile_dir(SANDBOX_ACCOUNT, &password)
        .unwrap_or_else(|e| panic!("find the profile folder: {e}"));
    assert!(
        folder.is_absolute() && folder.is_dir(),
        "the profile folder must be a real absolute folder: {}",
        folder.display()
    );
    let run_key = format!(r"HKU\{sid}\{RUN_KEY}");
    let startup: PathBuf = folder.join(STARTUP_FOLDER);
    let startup_file = startup.join(FILE_NAME);

    // A session leaves these behind: write them while the profile is loaded, then unload it.
    {
        let _loaded = LoadedProfile::load(&password);
        assert!(
            reg(&[
                "add", &run_key, "/v", VALUE_NAME, "/t", "REG_SZ", "/d", "cmd.exe", "/f"
            ]),
            "the test could not write the Run value"
        );
        std::fs::create_dir_all(&startup)
            .unwrap_or_else(|e| panic!("create {}: {e}", startup.display()));
        std::fs::write(&startup_file, "@echo off\r\n")
            .unwrap_or_else(|e| panic!("write {}: {e}", startup_file.display()));
    }
    std::thread::sleep(std::time::Duration::from_secs(1));

    let removed = clear_for_account(SANDBOX_ACCOUNT, &password, &sid)
        .unwrap_or_else(|e| panic!("clear the autostart entries: {e}"));
    // Earlier sessions on this PC may have left other entries, so the count is a lower bound.
    assert!(
        removed >= 2,
        "at least the Run value and the Startup file must be removed, got {removed}"
    );

    let _loaded = LoadedProfile::load(&password);
    assert!(
        !reg(&["query", &run_key, "/v", VALUE_NAME]),
        "the Run value must be gone after the cleanup"
    );
    assert!(
        !startup_file.exists(),
        "the Startup file must be gone after the cleanup: {}",
        startup_file.display()
    );
}
