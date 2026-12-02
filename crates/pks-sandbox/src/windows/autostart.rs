//! Autostart cleanup at session end (PRD FR-DET `WIN-PERSIST`, Phase 16b step 16.6).
//!
//! A program in the sandbox can add itself to a Run key or to the Startup folder of
//! the sandbox account, so that it starts again later. Only the sandbox account uses
//! that registry hive and that profile, so every entry in them was made during a
//! session. The cleanup removes them: the values under the account's Run and RunOnce
//! keys, and the files in its Startup folder.

use std::fs;
use std::path::Path;

use ::windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, WIN32_ERROR};
use ::windows::Win32::System::Registry::{
    HKEY, HKEY_USERS, KEY_READ, KEY_SET_VALUE, RegCloseKey, RegDeleteValueW, RegEnumValueW,
    RegOpenKeyExW,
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

/// Why the autostart entries could not all be removed.
#[derive(Debug, thiserror::Error)]
pub enum AutostartError {
    /// A registry call failed.
    #[error("{context} failed with Windows error {code}")]
    Registry { context: &'static str, code: u32 },
    /// A file or folder could not be read or removed.
    #[error("cannot change {path}: {message}")]
    Io { path: String, message: String },
    /// The Startup folder holds something the cleanup does not remove, such as a link to
    /// another folder or a subfolder.
    #[error("the Startup folder is not safe to clean: {0}")]
    Unsafe(String),
}

/// Removes every Run and RunOnce value of the account and every file in its Startup
/// folder. `account_sid` is the SID text, and `profile_dir` is the account's profile
/// folder. Returns how many entries were removed.
///
/// # Errors
/// Fails when an entry cannot be removed, or when the Startup folder holds a link or a
/// subfolder. Entries removed before the failure stay removed.
pub fn clear_autostart(account_sid: &str, profile_dir: &Path) -> Result<usize, AutostartError> {
    let mut removed = 0;
    for key in RUN_KEYS {
        removed += clear_run_key(account_sid, key)?;
    }
    removed += clear_startup_folder(&profile_dir.join(STARTUP_FOLDER))?;
    Ok(removed)
}

/// Removes the values of one Run key of the account. A missing key or hive counts as
/// nothing to remove: the hive is loaded only while the account is logged on.
fn clear_run_key(account_sid: &str, key: &str) -> Result<usize, AutostartError> {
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
        return Ok(0);
    }
    check(status, "RegOpenKeyExW")?;
    let result = clear_values(handle);
    // SAFETY: the key came from RegOpenKeyExW and is closed once.
    let _ = unsafe { RegCloseKey(handle) };
    result
}

/// Deletes every value of an open key. The names are read first, so that deleting one
/// does not shift the index of the next.
fn clear_values(handle: HKEY) -> Result<usize, AutostartError> {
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
    for name in &names {
        // SAFETY: `name` is NUL-terminated and lives for the call.
        let status = unsafe { RegDeleteValueW(handle, PCWSTR(name.as_ptr())) };
        check(status, "RegDeleteValueW")?;
    }
    Ok(names.len())
}

/// Deletes the files in the Startup folder. A missing folder has nothing to remove. A
/// link or a subfolder stops the cleanup, because the cleanup must not follow it.
fn clear_startup_folder(folder: &Path) -> Result<usize, AutostartError> {
    let metadata = match fs::symlink_metadata(folder) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(io_error(folder, &error)),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(AutostartError::Unsafe(format!(
            "{} is not a plain folder",
            folder.display()
        )));
    }
    let entries = fs::read_dir(folder).map_err(|e| io_error(folder, &e))?;
    let mut removed = 0;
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
        fs::remove_file(&path).map_err(|e| io_error(&path, &e))?;
        removed += 1;
    }
    Ok(removed)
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
