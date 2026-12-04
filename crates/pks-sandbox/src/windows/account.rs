//! The sandbox account (Phase 16a, step 16.2): the local, non-administrator user
//! the IDE will run as, and its random password.
//!
//! The password is stored as an LSA private secret. Only SYSTEM and administrators
//! can read it, so the service (step 16.3) can log the account on while the user
//! cannot. Creating and removing the account needs administrator rights.
//!
//! Removal is refused for an account without the stored secret, so this module
//! never deletes an account it did not create.

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;

use ::windows::Win32::Foundation::{CloseHandle, HLOCAL, LocalFree};
use ::windows::Win32::NetworkManagement::NetManagement::{
    LOCALGROUP_MEMBERS_INFO_0, NetLocalGroupAddMembers, NetUserAdd, NetUserDel, UF_SCRIPT,
    USER_INFO_1, USER_PRIV_USER,
};
use ::windows::Win32::Security::Authentication::Identity::{
    LSA_HANDLE, LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING, LsaClose, LsaFreeMemory, LsaOpenPolicy,
    LsaRetrievePrivateData, LsaStorePrivateData, POLICY_CREATE_SECRET,
    POLICY_GET_PRIVATE_INFORMATION,
};
use ::windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use ::windows::Win32::Security::{
    CreateWellKnownSid, GetTokenInformation, LookupAccountNameW, LookupAccountSidW, PSID,
    SID_NAME_USE, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
    WinBuiltinUsersSid,
};
use ::windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use ::windows::core::{PCWSTR, PWSTR};

/// Name of the account the service logs on as (PRD §6.2). Tests use other names.
pub const SANDBOX_ACCOUNT: &str = "pks-sandbox";

/// Longest local account name Windows accepts (and the limit used here).
const NAME_MAX: usize = 20;
/// SECURITY_MAX_SID_SIZE: no SID is longer than this.
const SID_MAX: usize = 68;
/// Random bytes behind the password (hex-encoded: 40 characters).
const PASSWORD_RANDOM_BYTES: usize = 20;

const NERR_SUCCESS: u32 = 0;
const NERR_USER_NOT_FOUND: u32 = 2221;
const NERR_USER_EXISTS: u32 = 2224;
const ERROR_MEMBER_IN_ALIAS: u32 = 1378;
const ERROR_NONE_MAPPED: u32 = 1332;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
/// NTSTATUS for "the name was not found" (a missing LSA secret).
const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034_u32 as i32;

/// Why an account operation failed. Messages never contain the password.
#[derive(Debug, thiserror::Error)]
pub enum AccountError {
    /// Creating or removing an account needs an administrator.
    #[error("run this from an administrator PowerShell or Command Prompt")]
    NotElevated,
    /// The name is not one we are willing to create.
    #[error("the account name must be 1 to {NAME_MAX} letters, digits, '-' or '_'")]
    BadName,
    /// The name is taken by an account this module did not create.
    #[error(
        "the account {0} already exists and was not created by Pumpkin-Shell; nothing was changed"
    )]
    Exists(String),
    /// Removal was asked for an account that does not exist.
    #[error("the account {0} does not exist")]
    Missing(String),
    /// Removal refused: no stored password means Pumpkin-Shell did not create it.
    #[error(
        "the account {0} has no Pumpkin-Shell password stored, so it was not created by Pumpkin-Shell; nothing was removed"
    )]
    NotOurs(String),
    /// A Windows call failed.
    #[error("{context} failed with Windows error {code}")]
    Win32 { context: &'static str, code: u32 },
    /// An LSA call failed.
    #[error("{context} failed with status {status:#010x}")]
    Lsa { context: &'static str, status: u32 },
    /// The random source failed.
    #[error("cannot make random bytes: {0}")]
    Random(String),
    /// A Windows API call that reports a `windows::core::Error`.
    #[error("{context}: {message}")]
    Api {
        context: &'static str,
        message: String,
    },
}

/// True when this process runs elevated (as administrator).
///
/// # Errors
/// Fails when the process token cannot be read.
pub fn is_elevated() -> Result<bool, AccountError> {
    // SAFETY: the process token handle is closed before returning. The buffer
    // passed to GetTokenInformation is a TOKEN_ELEVATION, the size it asks for.
    unsafe {
        let mut token = Default::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).map_err(|e| {
            AccountError::Api {
                context: "OpenProcessToken",
                message: e.to_string(),
            }
        })?;
        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned = 0u32;
        let result = GetTokenInformation(
            token,
            TokenElevation,
            Some(ptr::addr_of_mut!(elevation).cast::<c_void>()),
            u32::try_from(size_of::<TOKEN_ELEVATION>()).unwrap_or(u32::MAX),
            &mut returned,
        );
        let _ = CloseHandle(token);
        result.map_err(|e| AccountError::Api {
            context: "GetTokenInformation",
            message: e.to_string(),
        })?;
        Ok(elevation.TokenIsElevated != 0)
    }
}

/// Checks that a name is short and uses only letters, digits, '-' and '_'.
///
/// # Errors
/// Returns [`AccountError::BadName`] for any other name.
pub fn check_name(name: &str) -> Result<(), AccountError> {
    let ok = !name.is_empty()
        && name.len() <= NAME_MAX
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok {
        Ok(())
    } else {
        Err(AccountError::BadName)
    }
}

/// Whether a local account with this name exists.
///
/// # Errors
/// Fails when the lookup fails for a reason other than "not found".
pub fn account_exists(name: &str) -> Result<bool, AccountError> {
    Ok(lookup_account_sid(name)?.is_some())
}

/// Creates the account, adds it to the local Users group, stores its password,
/// and explicitly denies the batch logon right.
///
/// If any step after the account is created fails, the account is removed again.
///
/// # Errors
/// Fails when not elevated, when the name is refused, or when a Windows call fails.
pub fn create(name: &str) -> Result<(), AccountError> {
    require_elevated()?;
    check_name(name)?;
    if account_exists(name)? {
        return Err(AccountError::Exists(name.to_owned()));
    }
    let password = generate_password()?;
    add_user(name, &password)?;

    let result = add_to_users_group(name)
        .and_then(|()| store_password(name, &password))
        .and_then(|()| deny_batch_logon_right(name));
    if let Err(error) = result {
        // Roll back so a failed install leaves nothing behind.
        let _ = delete_user(name);
        let _ = remove_password(name);
        return Err(error);
    }
    Ok(())
}

/// Removes the account and its stored password.
///
/// # Errors
/// Fails when not elevated, when the account is missing, or when it has no stored
/// password (it was not created by this module, so it is left alone).
pub fn remove(name: &str) -> Result<(), AccountError> {
    require_elevated()?;
    check_name(name)?;
    if !account_exists(name)? {
        return Err(AccountError::Missing(name.to_owned()));
    }
    if stored_password(name)?.is_none() {
        return Err(AccountError::NotOurs(name.to_owned()));
    }
    delete_user(name)?;
    remove_password(name)
}

/// The password stored for this account, if any. Needs administrator rights.
///
/// # Errors
/// Fails when the LSA policy cannot be opened or the secret cannot be read.
pub fn stored_password(name: &str) -> Result<Option<String>, AccountError> {
    let policy = open_policy(POLICY_GET_PRIVATE_INFORMATION)?;
    let key = wide_without_nul(&secret_key(name));
    let key_string = lsa_string(&key);
    let mut out: *mut LSA_UNICODE_STRING = ptr::null_mut();
    // SAFETY: `key_string` points into `key`, which lives until this call returns.
    // On success LsaRetrievePrivateData returns a buffer that we free with LsaFreeMemory.
    unsafe {
        let status = LsaRetrievePrivateData(policy.0, &key_string, &mut out);
        if status.0 == STATUS_OBJECT_NAME_NOT_FOUND {
            return Ok(None);
        }
        if status.0 != 0 {
            return Err(AccountError::Lsa {
                context: "LsaRetrievePrivateData",
                status: status.0 as u32,
            });
        }
        let secret = &*out;
        let chars = usize::from(secret.Length) / 2;
        let text = std::slice::from_raw_parts(secret.Buffer.0, chars);
        let value = String::from_utf16_lossy(text);
        let _ = LsaFreeMemory(Some(out.cast::<c_void>()));
        Ok(Some(value))
    }
}

/// The SID of the account this process runs as, as text (`S-1-5-21-...`).
///
/// # Errors
/// Fails when the process token cannot be read or the SID cannot be converted.
pub fn current_user_sid() -> Result<String, AccountError> {
    // SAFETY: the token handle is closed before returning. TOKEN_USER is read into a
    // buffer of the size GetTokenInformation reported. The SID text buffer is freed
    // with LocalFree.
    unsafe {
        let mut token = Default::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).map_err(|e| {
            AccountError::Api {
                context: "OpenProcessToken",
                message: e.to_string(),
            }
        })?;
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        let mut buffer = vec![0u8; needed as usize];
        let read = GetTokenInformation(
            token,
            TokenUser,
            Some(buffer.as_mut_ptr().cast::<c_void>()),
            needed,
            &mut needed,
        );
        let _ = CloseHandle(token);
        read.map_err(|e| AccountError::Api {
            context: "GetTokenInformation",
            message: e.to_string(),
        })?;
        let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        let mut text = PWSTR(ptr::null_mut());
        ConvertSidToStringSidW(user.User.Sid, &mut text).map_err(|e| AccountError::Api {
            context: "ConvertSidToStringSidW",
            message: e.to_string(),
        })?;
        let value = text.to_string().unwrap_or_default();
        let _ = LocalFree(Some(HLOCAL(text.0.cast::<c_void>())));
        Ok(value)
    }
}

fn require_elevated() -> Result<(), AccountError> {
    if is_elevated()? {
        Ok(())
    } else {
        Err(AccountError::NotElevated)
    }
}

fn secret_key(name: &str) -> String {
    format!("PKS-PASSWORD-{name}")
}

/// Password: 40 hex characters from the OS random source, with a prefix that
/// satisfies the usual complexity rules (upper, lower, digit, symbol).
fn generate_password() -> Result<String, AccountError> {
    let mut bytes = [0u8; PASSWORD_RANDOM_BYTES];
    getrandom::fill(&mut bytes).map_err(|e| AccountError::Random(e.to_string()))?;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("Aa1!{hex}"))
}

fn wide_with_nul(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_without_nul(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

/// An `LSA_UNICODE_STRING` over a buffer that the caller keeps alive.
fn lsa_string(buffer: &[u16]) -> LSA_UNICODE_STRING {
    let bytes = u16::try_from(buffer.len() * 2).unwrap_or(u16::MAX);
    LSA_UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: PWSTR(buffer.as_ptr().cast_mut()),
    }
}

/// An open LSA policy handle, closed when dropped.
struct Policy(LSA_HANDLE);

impl Drop for Policy {
    fn drop(&mut self) {
        // SAFETY: the handle came from LsaOpenPolicy and is closed exactly once.
        let _ = unsafe { LsaClose(self.0) };
    }
}

fn open_policy(access: i32) -> Result<Policy, AccountError> {
    let attributes = LSA_OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<LSA_OBJECT_ATTRIBUTES>()).unwrap_or(0),
        ..Default::default()
    };
    let mut handle = LSA_HANDLE::default();
    // SAFETY: the attributes are a valid, zeroed structure with Length set. The
    // system name is None (the local machine).
    let status = unsafe {
        LsaOpenPolicy(
            None,
            &attributes,
            u32::try_from(access).unwrap_or(0),
            &mut handle,
        )
    };
    if status.0 != 0 {
        return Err(AccountError::Lsa {
            context: "LsaOpenPolicy",
            status: status.0 as u32,
        });
    }
    Ok(Policy(handle))
}

fn store_password(name: &str, password: &str) -> Result<(), AccountError> {
    let policy = open_policy(POLICY_CREATE_SECRET)?;
    let key = wide_without_nul(&secret_key(name));
    let value = wide_without_nul(password);
    let key_string = lsa_string(&key);
    let value_string = lsa_string(&value);
    // SAFETY: both strings point into buffers that live until the call returns.
    let status = unsafe { LsaStorePrivateData(policy.0, &key_string, Some(&value_string)) };
    if status.0 != 0 {
        return Err(AccountError::Lsa {
            context: "LsaStorePrivateData",
            status: status.0 as u32,
        });
    }
    Ok(())
}

fn remove_password(name: &str) -> Result<(), AccountError> {
    let policy = open_policy(POLICY_CREATE_SECRET)?;
    let key = wide_without_nul(&secret_key(name));
    let key_string = lsa_string(&key);
    // SAFETY: the key points into `key`, which lives until the call returns. A
    // missing secret is not an error here.
    let status = unsafe { LsaStorePrivateData(policy.0, &key_string, None) };
    if status.0 != 0 && status.0 != STATUS_OBJECT_NAME_NOT_FOUND {
        return Err(AccountError::Lsa {
            context: "LsaStorePrivateData (remove)",
            status: status.0 as u32,
        });
    }
    Ok(())
}

fn add_user(name: &str, password: &str) -> Result<(), AccountError> {
    let name_wide = wide_with_nul(name);
    let password_wide = wide_with_nul(password);
    let info = USER_INFO_1 {
        usri1_name: PWSTR(name_wide.as_ptr().cast_mut()),
        usri1_password: PWSTR(password_wide.as_ptr().cast_mut()),
        usri1_password_age: 0,
        usri1_priv: USER_PRIV_USER,
        usri1_home_dir: PWSTR(ptr::null_mut()),
        usri1_comment: PWSTR(ptr::null_mut()),
        usri1_flags: UF_SCRIPT,
        usri1_script_path: PWSTR(ptr::null_mut()),
    };
    // SAFETY: `info` and the strings it points to live until NetUserAdd returns.
    // Level 1 means the buffer is a USER_INFO_1.
    let status = unsafe { NetUserAdd(PCWSTR::null(), 1, ptr::addr_of!(info).cast::<u8>(), None) };
    match status {
        NERR_SUCCESS => Ok(()),
        NERR_USER_EXISTS => Err(AccountError::Exists(name.to_owned())),
        code => Err(AccountError::Win32 {
            context: "NetUserAdd",
            code,
        }),
    }
}

fn delete_user(name: &str) -> Result<(), AccountError> {
    let name_wide = wide_with_nul(name);
    // SAFETY: the name buffer lives until NetUserDel returns.
    let status = unsafe { NetUserDel(PCWSTR::null(), PCWSTR(name_wide.as_ptr())) };
    match status {
        NERR_SUCCESS | NERR_USER_NOT_FOUND => Ok(()),
        code => Err(AccountError::Win32 {
            context: "NetUserDel",
            code,
        }),
    }
}

/// The SID text (for example `S-1-5-21-...`) of a local account.
///
/// # Errors
/// Fails when the account does not exist or the SID cannot be converted.
pub fn account_sid_text(name: &str) -> Result<String, AccountError> {
    let sid = lookup_account_sid(name)?.ok_or_else(|| AccountError::Api {
        context: "LookupAccountNameW",
        message: format!("account {name} does not exist"),
    })?;
    let mut text = PWSTR(ptr::null_mut());
    // SAFETY: `sid` holds a complete SID from LookupAccountNameW. The text buffer is
    // freed with LocalFree after it is read.
    unsafe {
        ConvertSidToStringSidW(PSID(sid.as_ptr().cast_mut().cast::<c_void>()), &mut text).map_err(
            |e| AccountError::Api {
                context: "ConvertSidToStringSidW",
                message: e.to_string(),
            },
        )?;
        let value = text.to_string().map_err(|e| AccountError::Api {
            context: "decode the SID text",
            message: e.to_string(),
        });
        let _ = LocalFree(Some(HLOCAL(text.0.cast::<c_void>())));
        value
    }
}

/// The account's SID, or None when the account does not exist.
pub fn lookup_account_sid(name: &str) -> Result<Option<Vec<u8>>, AccountError> {
    let name_wide = wide_with_nul(name);
    let mut sid_len = 0u32;
    let mut domain_len = 0u32;
    let mut kind = SID_NAME_USE::default();
    // SAFETY: a null buffer with zero lengths asks only for the needed sizes.
    let first = unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(name_wide.as_ptr()),
            None,
            &mut sid_len,
            None,
            &mut domain_len,
            &mut kind,
        )
    };
    if let Err(error) = first {
        match win32_code(&error) {
            ERROR_NONE_MAPPED => return Ok(None),
            ERROR_INSUFFICIENT_BUFFER => {}
            code => {
                return Err(AccountError::Win32 {
                    context: "LookupAccountNameW",
                    code,
                });
            }
        }
    }
    let mut sid = vec![0u8; sid_len as usize];
    let mut domain = vec![0u16; domain_len as usize];
    // SAFETY: `sid` and `domain` are as large as the first call asked for.
    unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(name_wide.as_ptr()),
            Some(PSID(sid.as_mut_ptr().cast::<c_void>())),
            &mut sid_len,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_len,
            &mut kind,
        )
    }
    .map_err(|e| AccountError::Api {
        context: "LookupAccountNameW",
        message: e.to_string(),
    })?;
    sid.truncate(sid_len as usize);
    Ok(Some(sid))
}

/// The local name of the built-in Users group (it is translated on some systems).
fn users_group_name() -> Result<Vec<u16>, AccountError> {
    let mut sid = [0u8; SID_MAX];
    let mut sid_len = u32::try_from(SID_MAX).unwrap_or(0);
    // SAFETY: `sid` is SECURITY_MAX_SID_SIZE bytes, the most a SID can take.
    unsafe {
        CreateWellKnownSid(
            WinBuiltinUsersSid,
            None,
            Some(PSID(sid.as_mut_ptr().cast::<c_void>())),
            &mut sid_len,
        )
    }
    .map_err(|e| AccountError::Api {
        context: "CreateWellKnownSid",
        message: e.to_string(),
    })?;

    let mut name_len = 0u32;
    let mut domain_len = 0u32;
    let mut kind = SID_NAME_USE::default();
    // SAFETY: a null buffer asks only for the needed name length.
    let first = unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            PSID(sid.as_mut_ptr().cast::<c_void>()),
            None,
            &mut name_len,
            None,
            &mut domain_len,
            &mut kind,
        )
    };
    if let Err(error) = first
        && win32_code(&error) != ERROR_INSUFFICIENT_BUFFER
    {
        return Err(AccountError::Api {
            context: "LookupAccountSidW",
            message: error.to_string(),
        });
    }
    let mut name = vec![0u16; name_len as usize];
    let mut domain = vec![0u16; domain_len as usize];
    // SAFETY: both buffers are as large as the first call asked for.
    unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            PSID(sid.as_mut_ptr().cast::<c_void>()),
            Some(PWSTR(name.as_mut_ptr())),
            &mut name_len,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_len,
            &mut kind,
        )
    }
    .map_err(|e| AccountError::Api {
        context: "LookupAccountSidW",
        message: e.to_string(),
    })?;
    name.truncate(name_len as usize);
    name.push(0);
    Ok(name)
}

fn add_to_users_group(name: &str) -> Result<(), AccountError> {
    let group = users_group_name()?;
    let mut user_sid =
        lookup_account_sid(name)?.ok_or_else(|| AccountError::Missing(name.to_owned()))?;
    let member = LOCALGROUP_MEMBERS_INFO_0 {
        lgrmi0_sid: PSID(user_sid.as_mut_ptr().cast::<c_void>()),
    };
    // SAFETY: the member and the group name live until the call returns. Level 0
    // means the buffer is an array of LOCALGROUP_MEMBERS_INFO_0 with one entry.
    let status = unsafe {
        NetLocalGroupAddMembers(
            PCWSTR::null(),
            PCWSTR(group.as_ptr()),
            0,
            ptr::addr_of!(member).cast::<u8>(),
            1,
        )
    };
    match status {
        NERR_SUCCESS | ERROR_MEMBER_IN_ALIAS => Ok(()),
        code => Err(AccountError::Win32 {
            context: "NetLocalGroupAddMembers",
            code,
        }),
    }
}

/// The Win32 error code inside a `windows::core::Error` (HRESULT 0x8007xxxx).
fn win32_code(error: &::windows::core::Error) -> u32 {
    (error.code().0 as u32) & 0xFFFF
}

fn deny_batch_logon_right(name: &str) -> Result<(), AccountError> {
    let sid = lookup_account_sid(name)?.ok_or_else(|| AccountError::Api {
        context: "LookupAccountNameW",
        message: format!("account {name} does not exist"),
    })?;
    crate::windows::rights::deny_right(&sid, crate::windows::rights::DeniedRight::BatchLogon)
        .map_err(|e| AccountError::Api {
            context: "deny_batch_logon_right",
            message: e.to_string(),
        })
}
