//! Repo access for the sandbox account (Phase 16a, step 16.3, first part).
//!
//! `grant` adds one inheritable Modify-style entry for an account to a folder's
//! access list, and keeps every other entry. `revoke` removes the account's
//! entries and keeps the rest. Both change only the access list (the DACL), never
//! the owner.
//!
//! The service performs these calls (PRD §6.2). This module does not check who
//! calls it; that check belongs to the service's request handling (step 16.3,
//! next part).

use std::ffi::c_void;
use std::path::Path;
use std::ptr;

use ::windows::Win32::Foundation::{HLOCAL, LocalFree};
use ::windows::Win32::Security::Authorization::{
    DENY_ACCESS, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, NO_MULTIPLE_TRUSTEE,
    REVOKE_ACCESS, SE_FILE_OBJECT, SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID,
    TRUSTEE_IS_USER, TRUSTEE_W,
};
use ::windows::Win32::Security::{ACE_FLAGS, ACL, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
use ::windows::core::{PCWSTR, PWSTR};

use super::account::{self, AccountError};

/// FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE.
/// The usual "modify" set without WRITE_DAC or WRITE_OWNER, so the sandbox account
/// cannot change access rights on the folder itself.
const MODIFY_MASK: u32 = 0x0012_0089 | 0x0012_0116 | 0x0012_00A0 | 0x0001_0000;
/// OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE: files and folders below get the entry.
const INHERIT_BOTH: u32 = 0x1 | 0x2;
/// What a deny-write entry blocks: FILE_WRITE_DATA (0x2), FILE_APPEND_DATA (0x4),
/// FILE_WRITE_EA (0x10), FILE_WRITE_ATTRIBUTES (0x100), FILE_DELETE_CHILD (0x40), DELETE (0x10000).
/// FILE_GENERIC_WRITE is not used: it also contains SYNCHRONIZE and READ_CONTROL, and
/// denying those stops ordinary reads.
const WRITE_DENY_MASK: u32 = 0x0001_0156;

/// Why a repo access change failed.
#[derive(Debug, thiserror::Error)]
pub enum RepoError {
    /// The account has no SID (it does not exist).
    #[error("the account {0} does not exist")]
    NoAccount(String),
    /// The account layer failed.
    #[error(transparent)]
    Account(#[from] AccountError),
    /// A Windows call failed.
    #[error("{context} failed with Windows error {code}")]
    Win32 { context: &'static str, code: u32 },
}

/// Adds the account's Modify entry to the folder's access list.
///
/// # Errors
/// Fails when the account does not exist, or when the access list cannot be read or written.
pub fn grant(folder: &Path, account: &str) -> Result<(), RepoError> {
    change(folder, account, GRANT_ACCESS, MODIFY_MASK, INHERIT_BOTH)
}

/// Denies the account write access to a folder or file, and to everything inside a folder.
/// Reading stays allowed. A deny entry beats the Modify entry from `grant`.
///
/// # Errors
/// Fails when the account does not exist, or when the access list cannot be read or written.
pub fn deny_write(path: &Path, account: &str) -> Result<(), RepoError> {
    change(path, account, DENY_ACCESS, WRITE_DENY_MASK, INHERIT_BOTH)
}

/// Removes the account's entries from the folder's access list.
///
/// # Errors
/// Fails when the account does not exist, or when the access list cannot be read or written.
pub fn revoke(folder: &Path, account: &str) -> Result<(), RepoError> {
    change(folder, account, REVOKE_ACCESS, 0, 0)
}

fn change(
    folder: &Path,
    account: &str,
    mode: ::windows::Win32::Security::Authorization::ACCESS_MODE,
    mask: u32,
    inheritance: u32,
) -> Result<(), RepoError> {
    let mut sid = account::lookup_account_sid(account)?
        .ok_or_else(|| RepoError::NoAccount(account.to_owned()))?;
    let path_wide: Vec<u16> = folder.as_os_str().encode_wide_with_nul();

    let mut old_acl: *mut ACL = ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the path buffer lives for the call. The output pointers are valid
    // locations. On success `descriptor` owns the ACL memory and is freed below.
    let status = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(path_wide.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut old_acl),
            None,
            &mut descriptor,
        )
    };
    if status.0 != 0 {
        return Err(RepoError::Win32 {
            context: "GetNamedSecurityInfoW",
            code: status.0,
        });
    }

    let trustee = TRUSTEE_W {
        pMultipleTrustee: ptr::null_mut(),
        MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
        TrusteeForm: TRUSTEE_IS_SID,
        TrusteeType: TRUSTEE_IS_USER,
        ptstrName: PWSTR(sid.as_mut_ptr().cast::<u16>()),
    };
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: mask,
        grfAccessMode: mode,
        grfInheritance: ACE_FLAGS(inheritance),
        Trustee: trustee,
    };

    let mut new_acl: *mut ACL = ptr::null_mut();
    // SAFETY: `entry` points to the SID, which lives in `sid` until this call returns.
    // `old_acl` is the ACL from GetNamedSecurityInfoW, which is still alive.
    let built = unsafe { SetEntriesInAclW(Some(&[entry]), Some(old_acl), &mut new_acl) };
    if built.0 != 0 {
        free(descriptor.0.cast::<c_void>());
        return Err(RepoError::Win32 {
            context: "SetEntriesInAclW",
            code: built.0,
        });
    }

    // SAFETY: `path_wide` lives for the call, and `new_acl` is the ACL built above.
    let applied = unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(path_wide.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(new_acl.cast_const()),
            None,
        )
    };
    free(new_acl.cast::<c_void>());
    free(descriptor.0);
    if applied.0 != 0 {
        return Err(RepoError::Win32 {
            context: "SetNamedSecurityInfoW",
            code: applied.0,
        });
    }
    Ok(())
}

/// Frees memory that a Windows call allocated with LocalAlloc.
fn free(pointer: *mut c_void) {
    if !pointer.is_null() {
        // SAFETY: the pointer came from a Windows call that allocates with LocalAlloc,
        // and it is freed once.
        let _ = unsafe { LocalFree(Some(HLOCAL(pointer))) };
    }
}

/// `OsStr` to a NUL-terminated UTF-16 buffer.
trait WithNul {
    fn encode_wide_with_nul(&self) -> Vec<u16>;
}

impl WithNul for std::ffi::OsStr {
    fn encode_wide_with_nul(&self) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        self.encode_wide().chain(std::iter::once(0)).collect()
    }
}
