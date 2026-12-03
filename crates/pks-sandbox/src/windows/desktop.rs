//! Desktop access for the sandbox account (Phase 16b step 16.7).
//!
//! A program that runs as another account can open a window on the user's desktop
//! only if that account is allowed to use the window station and the desktop. Windows
//! does not add the permission for a new logon (Microsoft Learn, CreateProcessWithLogonW:
//! "The application must add permission for the specified user account to the specified
//! window station and desktop, even for WinSta0\Default"). This module adds the entries
//! when a session starts and removes them when it ends.
//!
//! The rights are the ones a normal application needs to show windows. They leave out
//! the clipboard, reading the screen, changing the display, hooking other programs,
//! journal recording, switching desktops and logging off. The shared desktop is still a
//! documented risk (PRD §6.2): other rights, such as sending input to windows, follow
//! from sharing the desktop at all.
//!
//! The calls act on the desktop of the calling process, so they must run in the user's
//! own session, not in the service.

use std::ffi::c_void;
use std::ptr;

use ::windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use ::windows::Win32::Security::Authorization::{
    ACCESS_MODE, EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS,
    SetEntriesInAclW, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
};
use ::windows::Win32::Security::{
    ACE_FLAGS, ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetUserObjectSecurity,
    InitializeSecurityDescriptor, OBJECT_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    SECURITY_DESCRIPTOR, SetSecurityDescriptorDacl, SetUserObjectSecurity,
};
use ::windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, CloseWindowStation, OpenDesktopW, OpenWindowStationW,
};
use ::windows::core::{PCWSTR, PWSTR};

/// READ_CONTROL | WRITE_DAC: what is needed to read and change the access list.
const CHANGE_ACCESS_LIST: u32 = 0x0002_0000 | 0x0004_0000;
/// READ_CONTROL.
const READ_CONTROL: u32 = 0x0002_0000;
/// WINSTA_ENUMDESKTOPS | WINSTA_READATTRIBUTES | WINSTA_ACCESSGLOBALATOMS | WINSTA_ENUMERATE.
const STATION_RIGHTS: u32 = 0x0001 | 0x0002 | 0x0020 | 0x0100 | READ_CONTROL;
/// DESKTOP_READOBJECTS | DESKTOP_CREATEWINDOW | DESKTOP_CREATEMENU | DESKTOP_ENUMERATE |
/// DESKTOP_WRITEOBJECTS.
const DESKTOP_RIGHTS: u32 = 0x0001 | 0x0002 | 0x0004 | 0x0040 | 0x0080 | READ_CONTROL;
/// SECURITY_DESCRIPTOR_REVISION.
const SD_REVISION: u32 = 1;

/// Why the desktop access could not be changed.
#[derive(Debug, thiserror::Error)]
pub enum DesktopError {
    /// A Windows call failed.
    #[error("{context} failed: {message}")]
    Api {
        context: &'static str,
        message: String,
    },
    /// The object has no access list. Adding one entry would then lock everyone else out,
    /// so nothing is changed.
    #[error("the {0} has no access list, so it was not changed")]
    NoAccessList(&'static str),
}

/// Lets the account (binary SID) use the window station and the desktop of the caller.
///
/// # Errors
/// Fails when an object cannot be opened or its access list cannot be changed.
pub fn grant(account_sid: &[u8]) -> Result<(), DesktopError> {
    change(account_sid, GRANT_ACCESS)
}

/// Removes the account's entries from the window station and the desktop of the caller.
///
/// # Errors
/// Fails when an object cannot be opened or its access list cannot be changed.
pub fn revoke(account_sid: &[u8]) -> Result<(), DesktopError> {
    change(account_sid, REVOKE_ACCESS)
}

fn change(account_sid: &[u8], mode: ACCESS_MODE) -> Result<(), DesktopError> {
    let mut sid = account_sid.to_vec();
    let station_name = wide("WinSta0");
    // SAFETY: the name lives for the call. The handle is closed below.
    let station =
        unsafe { OpenWindowStationW(PCWSTR(station_name.as_ptr()), false, CHANGE_ACCESS_LIST) }
            .map_err(|e| api("OpenWindowStationW", &e))?;
    let station_result = change_object(
        HANDLE(station.0),
        "window station",
        &mut sid,
        mode,
        STATION_RIGHTS,
    );
    // SAFETY: the handle came from OpenWindowStationW and is closed once.
    let _ = unsafe { CloseWindowStation(station) };
    station_result?;

    let desktop_name = wide("Default");
    // SAFETY: the name lives for the call. The handle is closed below.
    let desktop = unsafe {
        OpenDesktopW(
            PCWSTR(desktop_name.as_ptr()),
            Default::default(),
            false,
            CHANGE_ACCESS_LIST,
        )
    }
    .map_err(|e| api("OpenDesktopW", &e))?;
    let desktop_result =
        change_object(HANDLE(desktop.0), "desktop", &mut sid, mode, DESKTOP_RIGHTS);
    // SAFETY: the handle came from OpenDesktopW and is closed once.
    let _ = unsafe { CloseDesktop(desktop) };
    desktop_result
}

/// Adds or removes one entry for the SID in the access list of a window station or desktop.
fn change_object(
    handle: HANDLE,
    what: &'static str,
    sid: &mut [u8],
    mode: ACCESS_MODE,
    rights: u32,
) -> Result<(), DesktopError> {
    let info = DACL_SECURITY_INFORMATION;
    let mut needed = 0u32;
    // SAFETY: a null buffer asks only for the size, so the call is expected to fail.
    let _ = unsafe { GetUserObjectSecurity(handle, &info.0, None, 0, &mut needed) };
    let mut buffer = vec![0u8; needed as usize];
    let descriptor = PSECURITY_DESCRIPTOR(buffer.as_mut_ptr().cast::<c_void>());
    // SAFETY: the buffer is as large as the size the first call reported.
    unsafe { GetUserObjectSecurity(handle, &info.0, Some(descriptor), needed, &mut needed) }
        .map_err(|e| api("GetUserObjectSecurity", &e))?;
    let mut present = false.into();
    let mut old_acl: *mut ACL = ptr::null_mut();
    let mut defaulted = false.into();
    // SAFETY: `descriptor` is the one read above, and the outputs are locals.
    unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut old_acl, &mut defaulted) }
        .map_err(|e| api("GetSecurityDescriptorDacl", &e))?;
    if !present.as_bool() || old_acl.is_null() {
        return Err(DesktopError::NoAccessList(what));
    }
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: if mode == GRANT_ACCESS { rights } else { 0 },
        grfAccessMode: mode,
        grfInheritance: ACE_FLAGS(0),
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: PWSTR(sid.as_mut_ptr().cast::<u16>()),
        },
    };
    let mut new_acl: *mut ACL = ptr::null_mut();
    // SAFETY: `entry` points at the SID, which lives in `sid`. `old_acl` points into
    // `buffer`, which is alive.
    let built = unsafe { SetEntriesInAclW(Some(&[entry]), Some(old_acl), &mut new_acl) };
    if built.0 != 0 {
        return Err(DesktopError::Api {
            context: "SetEntriesInAclW",
            message: format!("error {}", built.0),
        });
    }
    let result = apply(handle, new_acl);
    // SAFETY: the list came from SetEntriesInAclW and is freed once.
    let _ = unsafe { LocalFree(Some(HLOCAL(new_acl.cast::<c_void>()))) };
    result
}

/// Sets `acl` as the access list of the object.
fn apply(handle: HANDLE, acl: *mut ACL) -> Result<(), DesktopError> {
    let mut descriptor = SECURITY_DESCRIPTOR::default();
    let pointer = PSECURITY_DESCRIPTOR(ptr::from_mut(&mut descriptor).cast::<c_void>());
    // SAFETY: `descriptor` is a local that lives for the calls below.
    unsafe { InitializeSecurityDescriptor(pointer, SD_REVISION) }
        .map_err(|e| api("InitializeSecurityDescriptor", &e))?;
    // SAFETY: `acl` lives until the caller frees it, after this call returns.
    unsafe { SetSecurityDescriptorDacl(pointer, true, Some(acl), false) }
        .map_err(|e| api("SetSecurityDescriptorDacl", &e))?;
    let which = OBJECT_SECURITY_INFORMATION(DACL_SECURITY_INFORMATION.0);
    // SAFETY: `pointer` is a complete descriptor that holds the new list.
    unsafe { SetUserObjectSecurity(handle, &which, pointer) }
        .map_err(|e| api("SetUserObjectSecurity", &e))
}

fn api(context: &'static str, error: &::windows::core::Error) -> DesktopError {
    DesktopError::Api {
        context,
        message: error.to_string(),
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}
