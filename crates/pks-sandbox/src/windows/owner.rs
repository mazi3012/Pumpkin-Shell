//! Ownership reset (Phase 16a, step 16.3): when a session ends, files the sandbox
//! account created under the repo go back to the account that owns the repo.
//!
//! Changing an owner to another account needs SeRestorePrivilege, so this module
//! enables it in the calling process first. The service runs as SYSTEM, which holds
//! the privilege; administrators hold it too. Symbolic links and junctions are not
//! followed, so the walk cannot be sent to a folder outside the repo.

use std::ffi::c_void;
use std::path::Path;
use std::ptr;

use ::windows::Win32::Foundation::{HLOCAL, LUID, LocalFree};
use ::windows::Win32::Security::Authorization::{
    ConvertStringSidToSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use ::windows::Win32::Security::{
    AdjustTokenPrivileges, EqualSid, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
    OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SE_PRIVILEGE_ENABLED, SE_RESTORE_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use ::windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use ::windows::core::PCWSTR;

use super::account::AccountError;

/// Why an ownership reset failed.
#[derive(Debug, thiserror::Error)]
pub enum OwnerError {
    /// The privilege needed to change owners could not be enabled.
    #[error("cannot enable SeRestorePrivilege: {0}")]
    Privilege(String),
    /// A Windows call failed.
    #[error("{context}: {message}")]
    Api {
        context: &'static str,
        message: String,
    },
    /// The account layer failed.
    #[error(transparent)]
    Account(#[from] AccountError),
    /// A folder could not be walked.
    #[error("cannot read {path}: {message}")]
    Walk { path: String, message: String },
}

/// Gives every file and folder under `root` whose owner is `from` to the owner `to`.
/// `from` is the binary SID of the sandbox account, `to` the SID text of the owner.
///
/// # Errors
/// Fails when the privilege cannot be enabled, a SID cannot be converted, or an object
/// cannot be read or changed. Objects already changed stay changed.
pub fn reset_owner(root: &Path, from: &[u8], to: &str) -> Result<(), OwnerError> {
    enable_restore_privilege()?;
    let mut to_sid = PSID(ptr::null_mut());
    let to_wide = wide(to);
    // SAFETY: the text buffer lives for the call. The SID is freed below.
    unsafe { ConvertStringSidToSidW(PCWSTR(to_wide.as_ptr()), &mut to_sid) }.map_err(|e| {
        OwnerError::Api {
            context: "ConvertStringSidToSidW",
            message: e.to_string(),
        }
    })?;
    let result = walk(root, from, to_sid);
    // SAFETY: the SID came from ConvertStringSidToSidW and is freed once.
    let _ = unsafe { LocalFree(Some(HLOCAL(to_sid.0))) };
    result
}

fn walk(path: &Path, from: &[u8], to: PSID) -> Result<(), OwnerError> {
    let metadata = std::fs::symlink_metadata(path).map_err(|e| OwnerError::Walk {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    if metadata.file_type().is_symlink() {
        return Ok(());
    }
    change_if_owned_by(path, from, to)?;
    if metadata.is_dir() {
        let entries = std::fs::read_dir(path).map_err(|e| OwnerError::Walk {
            path: path.display().to_string(),
            message: e.to_string(),
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| OwnerError::Walk {
                path: path.display().to_string(),
                message: e.to_string(),
            })?;
            walk(&entry.path(), from, to)?;
        }
    }
    Ok(())
}

fn change_if_owned_by(path: &Path, from: &[u8], to: PSID) -> Result<(), OwnerError> {
    let target = wide_path(path);
    let mut owner = PSID(ptr::null_mut());
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the path buffer lives for the call. On success `descriptor` owns the
    // memory that `owner` points into, and it is freed below.
    let status = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(target.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            &mut descriptor,
        )
    };
    if status.0 != 0 {
        return Err(OwnerError::Api {
            context: "GetNamedSecurityInfoW (owner)",
            message: format!("error {}", status.0),
        });
    }
    // SAFETY: `from` holds a complete SID, and `owner` is a SID from the descriptor.
    let owned = unsafe { EqualSid(owner, PSID(from.as_ptr().cast_mut().cast::<c_void>())) }.is_ok();
    let result = if owned {
        // SAFETY: `target` lives for the call, and `to` is a valid SID.
        let applied = unsafe {
            SetNamedSecurityInfoW(
                PCWSTR(target.as_ptr()),
                SE_FILE_OBJECT,
                OBJECT_SECURITY_INFORMATION(OWNER_SECURITY_INFORMATION.0),
                Some(to),
                None,
                None,
                None,
            )
        };
        if applied.0 != 0 {
            Err(OwnerError::Api {
                context: "SetNamedSecurityInfoW (owner)",
                message: format!("error {}", applied.0),
            })
        } else {
            Ok(())
        }
    } else {
        Ok(())
    };
    // SAFETY: the descriptor came from GetNamedSecurityInfoW and is freed once.
    let _ = unsafe { LocalFree(Some(HLOCAL(descriptor.0))) };
    result
}

/// Turns on SeRestorePrivilege in this process token.
fn enable_restore_privilege() -> Result<(), OwnerError> {
    let mut token = Default::default();
    // SAFETY: the token is closed before returning.
    unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    }
    .map_err(|e| OwnerError::Privilege(e.to_string()))?;
    let mut luid = LUID::default();
    // SAFETY: the name is a constant wide string and `luid` is written by the call.
    let looked_up = unsafe { LookupPrivilegeValueW(PCWSTR::null(), SE_RESTORE_NAME, &mut luid) };
    let result = match looked_up {
        Ok(()) => {
            let privileges = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            // SAFETY: `privileges` holds one entry, as PrivilegeCount says.
            unsafe { AdjustTokenPrivileges(token, false, Some(&privileges), 0, None, None) }
                .map_err(|e| OwnerError::Privilege(e.to_string()))
        }
        Err(error) => Err(OwnerError::Privilege(error.to_string())),
    };
    // SAFETY: the token came from OpenProcessToken and is closed once.
    let _ = unsafe { ::windows::Win32::Foundation::CloseHandle(token) };
    result
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_path(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}
