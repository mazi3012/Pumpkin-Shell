//! Autostart cleanup at session end (PRD FR-DET `WIN-PERSIST`, Phase 16b step 16.6).
//!
//! A program in the sandbox can add itself to a Run key or to the Startup folder of
//! the sandbox account, so that it starts again later. Only the sandbox account uses
//! that registry hive and that profile, so every entry in them was made during a
//! session. The cleanup removes them: the values under the account's Run and RunOnce
//! keys, and the files in its Startup folder.

use std::fs;
use std::mem::size_of;
use std::path::{Path, PathBuf};

use ::windows::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, HANDLE, WIN32_ERROR,
};
use ::windows::Win32::Security::{LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, LogonUserW};
use ::windows::Win32::System::Registry::{
    HKEY, HKEY_USERS, KEY_READ, KEY_SET_VALUE, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegEnumValueW, RegOpenKeyExW, RegSetValueExW,
};
use ::windows::Win32::UI::Shell::{
    GetUserProfileDirectoryW, LoadUserProfileW, PROFILEINFOW, UnloadUserProfile,
};
use ::windows::core::{PCWSTR, PWSTR};

/// The Run keys, relative to the account's hive (`HKEY_USERS\<SID>`).
const RUN_KEYS: [&str; 2] = [
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
];
/// The Startup folder, relative to the account's profile folder.
const STARTUP_FOLDER: &str = r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup";
/// The longest value name Windows allows, plus the terminating NUL.
const MAX_VALUE_NAME: usize = 16_384;
/// PI_NOUI: load the profile without showing a dialog.
const PI_NOUI: u32 = 0x0000_0001;

/// Why the autostart entries could not all be removed.
#[derive(Debug, thiserror::Error)]
pub enum AutostartError {
    /// A registry call failed.
    #[error("{context} failed with Windows error {code}")]
    Registry { context: &'static str, code: u32 },
    /// A logon or profile call failed.
    #[error("{context} failed: {message}")]
    Logon {
        context: &'static str,
        message: String,
    },
    /// A file or folder could not be read or removed.
    #[error("cannot change {path}: {message}")]
    Io { path: String, message: String },
    /// The Startup folder holds something the cleanup does not remove, such as a link to
    /// another folder or a subfolder.
    #[error("the Startup folder is not safe to clean: {0}")]
    Unsafe(String),
}

/// The account's profile folder, for example `C:\Users\pks-sandbox`. The folder name can
/// differ from the account name, so it is asked for, never built from the name.
///
/// # Errors
/// Fails when the account cannot log on or its profile folder cannot be read.
pub fn profile_dir(account: &str, password: &str) -> Result<PathBuf, AutostartError> {
    let token = Logon::new(account, password)?;
    token.profile_dir()
}

/// Makes sure the account's profile folder exists, and returns it. Windows creates the folder
/// the first time the account logs on and loads its profile. Until then the folder is missing
/// and `profile_dir` fails, which would stop the first launch of the IDE. Loading a profile
/// needs an administrator, so `windows install` calls this, not the launcher.
///
/// # Errors
/// Fails when the account cannot log on, its profile cannot be loaded, or the folder cannot
/// be read afterwards.
pub fn ensure_profile(account: &str, password: &str) -> Result<PathBuf, AutostartError> {
    let token = Logon::new(account, password)?;
    let mut user = wide(account);
    let mut info = PROFILEINFOW {
        dwSize: u32::try_from(size_of::<PROFILEINFOW>()).unwrap_or(0),
        dwFlags: PI_NOUI,
        lpUserName: PWSTR(user.as_mut_ptr()),
        ..Default::default()
    };
    // SAFETY: `info` and the name it points to live for the call. The profile is unloaded below.
    unsafe { LoadUserProfileW(token.0, &mut info) }.map_err(|e| api("LoadUserProfileW", &e))?;
    // SAFETY: the profile was loaded above with this token, and is unloaded once.
    let _ = unsafe { UnloadUserProfile(token.0, info.hProfile) };
    token.profile_dir()
}

/// Removes the account's autostart entries as the service does at session end: it logs the
/// account on, loads its profile (so its registry hive is available even when no program is
/// running), clears the Run and RunOnce values and the Startup folder, and unloads the
/// profile. Returns how many entries were removed.
///
/// # Errors
/// Fails when the logon, the profile load, or the removal fails.
pub fn clear_for_account(
    account: &str,
    password: &str,
    account_sid: &str,
) -> Result<usize, AutostartError> {
    clear_for_account_report(account, password, account_sid).map(|removed| removed.len())
}

/// Like `clear_for_account`, and returns a label for each entry removed. A label names the
/// key and value, or the Startup file. It never holds a value's data.
///
/// # Errors
/// The same as `clear_for_account`.
pub fn clear_for_account_report(
    account: &str,
    password: &str,
    account_sid: &str,
) -> Result<Vec<String>, AutostartError> {
    run_for_account(account, password, account_sid, Mode::Clear)
}

/// Lists the labels of the account's autostart entries without removing them. The session
/// start takes this as a baseline, so entries the account already had (Windows adds some to
/// every profile) are not reported as left behind by the session.
///
/// # Errors
/// Fails when the logon or the profile load fails.
pub fn list_for_account(
    account: &str,
    password: &str,
    account_sid: &str,
) -> Result<Vec<String>, AutostartError> {
    run_for_account(account, password, account_sid, Mode::List)
}

/// Whether the entries are only listed, or also removed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    List,
    Clear,
}

fn run_for_account(
    account: &str,
    password: &str,
    account_sid: &str,
    mode: Mode,
) -> Result<Vec<String>, AutostartError> {
    let token = Logon::new(account, password)?;
    let folder = token.profile_dir()?;
    let mut user = wide(account);
    let mut info = PROFILEINFOW {
        dwSize: u32::try_from(size_of::<PROFILEINFOW>()).unwrap_or(0),
        dwFlags: PI_NOUI,
        lpUserName: PWSTR(user.as_mut_ptr()),
        ..Default::default()
    };
    // SAFETY: `info` and the name it points to live for the call. The profile is unloaded below.
    unsafe { LoadUserProfileW(token.0, &mut info) }.map_err(|e| api("LoadUserProfileW", &e))?;
    let result = autostart_entries(account_sid, &folder, mode);
    // SAFETY: the profile was loaded above with this token, and is unloaded once.
    let _ = unsafe { UnloadUserProfile(token.0, info.hProfile) };
    result
}

/// An interactive logon token, closed when dropped.
struct Logon(HANDLE);

impl Logon {
    fn new(account: &str, password: &str) -> Result<Self, AutostartError> {
        let user = wide(account);
        let domain = wide(".");
        let mut secret = wide(password);
        let mut token = HANDLE::default();
        // SAFETY: the buffers live for the call. The token is closed in `drop`.
        let result = unsafe {
            LogonUserW(
                PCWSTR(user.as_ptr()),
                PCWSTR(domain.as_ptr()),
                PCWSTR(secret.as_ptr()),
                LOGON32_LOGON_INTERACTIVE,
                LOGON32_PROVIDER_DEFAULT,
                &mut token,
            )
        };
        secret.fill(0);
        result.map_err(|e| api("LogonUserW", &e))?;
        Ok(Self(token))
    }

    fn profile_dir(&self) -> Result<PathBuf, AutostartError> {
        let mut buffer = vec![0u16; 520];
        let mut size = u32::try_from(buffer.len()).unwrap_or(0);
        // SAFETY: `buffer` holds `size` UTF-16 units, and the call reports the length used.
        unsafe { GetUserProfileDirectoryW(self.0, Some(PWSTR(buffer.as_mut_ptr())), &mut size) }
            .map_err(|e| api("GetUserProfileDirectoryW", &e))?;
        let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
        let path = PathBuf::from(String::from_utf16_lossy(&buffer[..end]));
        if path.is_absolute() {
            Ok(path)
        } else {
            Err(AutostartError::Unsafe(format!(
                "the profile folder {} is not an absolute path",
                path.display()
            )))
        }
    }
}

impl Drop for Logon {
    fn drop(&mut self) {
        // SAFETY: the token came from LogonUserW and is closed once.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

fn api(context: &'static str, error: &::windows::core::Error) -> AutostartError {
    AutostartError::Logon {
        context,
        message: error.to_string(),
    }
}

/// Removes every Run and RunOnce value of the account and every file in its Startup
/// folder. `account_sid` is the SID text, and `profile_dir` is the account's profile
/// folder. Returns a label for each entry removed.
///
/// # Errors
/// Fails when an entry cannot be removed, or when the Startup folder holds a link or a
/// subfolder. Entries removed before the failure stay removed.
fn autostart_entries(
    account_sid: &str,
    profile_dir: &Path,
    mode: Mode,
) -> Result<Vec<String>, AutostartError> {
    let mut found = Vec::new();
    for key in RUN_KEYS {
        found.extend(clear_run_key(account_sid, key, mode)?);
    }
    found.extend(clear_startup_folder(
        &profile_dir.join(STARTUP_FOLDER),
        mode,
    )?);
    Ok(found)
}

/// Removes the values of one Run key of the account. A missing key or hive counts as
/// nothing to remove: the hive is loaded only while the account is logged on.
fn clear_run_key(account_sid: &str, key: &str, mode: Mode) -> Result<Vec<String>, AutostartError> {
    let path = wide(&format!(r"{account_sid}\{key}"));
    let mut handle = HKEY::default();
    // SAFETY: `path` lives for the call, and `handle` receives the key on success.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_USERS,
            PCWSTR(path.as_ptr()),
            None,
            KEY_READ | KEY_SET_VALUE,
            &mut handle,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(Vec::new());
    }
    check(status, "RegOpenKeyExW")?;
    let result = clear_values(handle, mode).map(|names| {
        names
            .into_iter()
            .map(|name| format!("{key} value {name}"))
            .collect()
    });
    // SAFETY: the key came from RegOpenKeyExW and is closed once.
    let _ = unsafe { RegCloseKey(handle) };
    result
}

/// Deletes every value of an open key. The names are read first, so that deleting one
/// does not shift the index of the next.
fn clear_values(handle: HKEY, mode: Mode) -> Result<Vec<String>, AutostartError> {
    let mut names = Vec::new();
    let mut buffer = vec![0u16; MAX_VALUE_NAME];
    for index in 0u32.. {
        let mut length = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
        // SAFETY: `buffer` is as long as `length` says, and the call writes at most that.
        let status = unsafe {
            RegEnumValueW(
                handle,
                index,
                Some(PWSTR(buffer.as_mut_ptr())),
                &mut length,
                None,
                None,
                None,
                None,
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        check(status, "RegEnumValueW")?;
        let name = &buffer[..usize::try_from(length).unwrap_or(0)];
        names.push(
            name.iter()
                .copied()
                .chain(std::iter::once(0))
                .collect::<Vec<u16>>(),
        );
    }
    let mut labels = Vec::new();
    for name in &names {
        if mode == Mode::Clear {
            // SAFETY: `name` is NUL-terminated and lives for the call.
            let status = unsafe { RegDeleteValueW(handle, PCWSTR(name.as_ptr())) };
            check(status, "RegDeleteValueW")?;
        }
        // The last unit is the NUL that was added above.
        labels.push(String::from_utf16_lossy(
            &name[..name.len().saturating_sub(1)],
        ));
    }
    Ok(labels)
}

/// Deletes the files in the Startup folder. A missing folder has nothing to remove. A
/// link or a subfolder stops the cleanup, because the cleanup must not follow it.
fn clear_startup_folder(folder: &Path, mode: Mode) -> Result<Vec<String>, AutostartError> {
    let metadata = match fs::symlink_metadata(folder) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(io_error(folder, &error)),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(AutostartError::Unsafe(format!(
            "{} is not a plain folder",
            folder.display()
        )));
    }
    let entries = fs::read_dir(folder).map_err(|e| io_error(folder, &e))?;
    let mut removed = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| io_error(folder, &e))?;
        let path = entry.path();
        let kind = entry.file_type().map_err(|e| io_error(&path, &e))?;
        if kind.is_dir() {
            return Err(AutostartError::Unsafe(format!(
                "{} is a subfolder",
                path.display()
            )));
        }
        if mode == Mode::Clear {
            fs::remove_file(&path).map_err(|e| io_error(&path, &e))?;
        }
        removed.push(format!(
            "startup file {}",
            entry.file_name().to_string_lossy()
        ));
    }
    Ok(removed)
}

/// Writes the sandbox account's link handler for `http` and `https` (Phase 17a.1d). When
/// the sandboxed IDE opens a link, Windows runs `command` (the program that asks the host to
/// open it). The keys live under `Software\Classes` of the account's hive, which the
/// session cleanup does not touch. The account's profile is loaded only for the write, and
/// unloaded after it.
///
/// # Errors
/// Fails when the logon, the profile load, or a registry write fails.
pub fn set_link_handlers(
    account: &str,
    password: &str,
    account_sid: &str,
    command: &str,
) -> Result<(), AutostartError> {
    let token = Logon::new(account, password)?;
    let mut user = wide(account);
    let mut info = PROFILEINFOW {
        dwSize: u32::try_from(size_of::<PROFILEINFOW>()).unwrap_or(0),
        dwFlags: PI_NOUI,
        lpUserName: PWSTR(user.as_mut_ptr()),
        ..Default::default()
    };
    // SAFETY: `info` and the name it points to live for the call. The profile is unloaded below.
    unsafe { LoadUserProfileW(token.0, &mut info) }.map_err(|e| api("LoadUserProfileW", &e))?;
    let result = write_link_handlers(account_sid, command);
    // SAFETY: the profile was loaded above with this token, and is unloaded once.
    let _ = unsafe { UnloadUserProfile(token.0, info.hProfile) };
    result
}

fn write_link_handlers(account_sid: &str, command: &str) -> Result<(), AutostartError> {
    for scheme in ["http", "https"] {
        let class = format!(r"{account_sid}\Software\Classes\{scheme}");
        // A protocol key needs an empty `URL Protocol` value, or Windows does not use it.
        write_string(&class, None, &format!("URL:{scheme} Protocol"))?;
        write_string(&class, Some("URL Protocol"), "")?;
        write_string(&format!(r"{class}\shell\open\command"), None, command)?;
    }
    Ok(())
}

/// Creates the key `path` under `HKEY_USERS` (if needed) and sets one string value.
/// `name` `None` sets the default value.
fn write_string(path: &str, name: Option<&str>, data: &str) -> Result<(), AutostartError> {
    let key_path = wide(path);
    let mut key = HKEY::default();
    // SAFETY: the path buffer lives for the call; `key` receives the handle closed below.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_USERS,
            PCWSTR(key_path.as_ptr()),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut key,
            None,
        )
    };
    check(status, "RegCreateKeyExW")?;
    let value_name = name.map(wide);
    let name_ptr = value_name
        .as_ref()
        .map_or(PCWSTR::null(), |n| PCWSTR(n.as_ptr()));
    let bytes: Vec<u8> = wide(data)
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    // SAFETY: `bytes` and the name live for the call; `key` is open.
    let status = unsafe { RegSetValueExW(key, name_ptr, None, REG_SZ, Some(&bytes)) };
    // SAFETY: the key came from RegCreateKeyExW and is closed once.
    let _ = unsafe { RegCloseKey(key) };
    check(status, "RegSetValueExW")
}

fn check(status: WIN32_ERROR, context: &'static str) -> Result<(), AutostartError> {
    if status.0 == 0 {
        Ok(())
    } else {
        Err(AutostartError::Registry {
            context,
            code: status.0,
        })
    }
}

fn io_error(path: &Path, error: &std::io::Error) -> AutostartError {
    AutostartError::Io {
        path: path.display().to_string(),
        message: error.to_string(),
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}
