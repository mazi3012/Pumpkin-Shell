//! Process cleanup at session end (PRD FR-WS, Phase 16b step 16.6).
//!
//! A Job Object only reaches the processes it started. A program the sandbox runs can
//! start a process outside the job (WMI and COM launches do this, PRD §1 row 10). So
//! the session end does not trust the job. It lists every process, reads its token, and
//! ends each process that runs as the sandbox account. A process that is not the
//! account's is never touched.

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;

use ::windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES, HANDLE,
    STILL_ACTIVE,
};
use ::windows::Win32::Security::{
    EqualSid, GetTokenInformation, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use ::windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use ::windows::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE, TerminateProcess,
};

/// Whether the process with this ID is still running. A process that cannot be opened
/// counts as not running.
#[must_use]
pub fn is_running(pid: u32) -> bool {
    // SAFETY: OpenProcess takes no pointers. The handle is closed below when it opened.
    let Ok(handle) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
        return false;
    };
    let mut code = 0u32;
    // SAFETY: `code` lives for the call, and the handle is open.
    let read = unsafe { GetExitCodeProcess(handle, &mut code) }.is_ok();
    // SAFETY: the handle was opened above and is closed once.
    let _ = unsafe { CloseHandle(handle) };
    read && code == STILL_ACTIVE.0 as u32
}

/// Whether the process with this ID runs as the account. A process that cannot be opened or
/// read counts as not owned, so an unreadable process is never mistaken for the sandbox's.
#[must_use]
pub fn pid_runs_as(pid: u32, account_sid: &[u8]) -> bool {
    // SAFETY: OpenProcess takes no pointers. The handle is closed below when it opened.
    let Ok(process) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) })
    else {
        return false;
    };
    let owned = is_owned_by(process, account_sid).unwrap_or(false);
    // SAFETY: the handle was opened above and is closed once.
    let _ = unsafe { CloseHandle(process) };
    owned
}

/// Exit code given to every process this module ends.
const KILLED_EXIT_CODE: u32 = 1;
/// How many passes to make. A process started during one pass is caught by the next.
const MAX_PASSES: usize = 5;

/// Why the sandbox processes could not all be ended.
#[derive(Debug, thiserror::Error)]
pub enum ProcessError {
    /// A Windows call failed for a reason other than a process that has already exited
    /// or cannot be inspected.
    #[error("{context} failed: {message}")]
    Api {
        context: &'static str,
        message: String,
    },
    /// New processes of the account kept appearing. The count is from the last pass.
    #[error("the account kept starting processes: {0} were ended in the last pass")]
    Survivors(usize),
}

/// Ends every process whose token belongs to the account `account_sid` (binary SID).
/// Returns how many processes were ended.
///
/// # Errors
/// Fails when the process list cannot be read, a process of the account cannot be
/// ended, or processes of the account are still running after the last pass.
pub fn kill_account_processes(account_sid: &[u8]) -> Result<usize, ProcessError> {
    kill_account_processes_report(account_sid).map(|ended| ended.len())
}

/// Like `kill_account_processes`, and returns a label for each process ended, such as
/// `process curl.exe (pid 4312)`. The label holds the image name only, never the command line.
///
/// # Errors
/// The same as `kill_account_processes`.
pub fn kill_account_processes_report(account_sid: &[u8]) -> Result<Vec<String>, ProcessError> {
    let mut total = Vec::new();
    let mut last = 0;
    for _ in 0..MAX_PASSES {
        let ended = kill_pass(account_sid)?;
        last = ended.len();
        total.extend(ended);
        if last == 0 {
            return Ok(total);
        }
    }
    Err(ProcessError::Survivors(last))
}

/// One pass over the process list. Returns a label for each process it ended.
fn kill_pass(account_sid: &[u8]) -> Result<Vec<String>, ProcessError> {
    // SAFETY: a snapshot of all processes. The handle is closed below.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.map_err(|e| {
        ProcessError::Api {
            context: "CreateToolhelp32Snapshot",
            message: e.to_string(),
        }
    })?;
    let processes = list_pids(snapshot);
    // SAFETY: the snapshot came from CreateToolhelp32Snapshot and is closed once.
    let _ = unsafe { CloseHandle(snapshot) };
    let processes = processes?;
    let names: HashMap<u32, String> = processes
        .iter()
        .map(|(pid, _, name)| (*pid, name.clone()))
        .collect();
    let mut ended = Vec::new();
    for (pid, parent, name) in &processes {
        if end_if_owned(*pid, account_sid)? {
            let parent_name = names
                .get(parent)
                .cloned()
                .unwrap_or_else(|| "a process that already exited".to_owned());
            // Ended like any other process, but not reported (see `is_com_helper`).
            if is_com_helper(name, &parent_name) || is_console_helper(name) {
                continue;
            }
            ended.push(format!(
                "process {name} (pid {pid}, started by {parent_name})"
            ));
        }
    }
    Ok(ended)
}

/// A COM surrogate (`dllhost.exe`) that the RPC service (`svchost.exe`) starts when a program
/// activates a COM server. Windows starts it outside the session's job, under the caller's
/// account. It is ended at session end like any other process of the account, but it is not
/// reported: it is a normal Windows helper, not a way to run a program outside the sandbox.
/// Known limit: a program that names its own file `dllhost.exe` and gets RPC to start it is
/// not reported either.
fn is_com_helper(image: &str, parent: &str) -> bool {
    image.eq_ignore_ascii_case("dllhost.exe") && parent.eq_ignore_ascii_case("svchost.exe")
}

/// The console host (`conhost.exe`) that Windows starts for a shell's window. It ends with the
/// shell and cannot run a program of its own. It is ended at session end but not reported
/// (Phase 17e, 2026-12-04: it was the largest source of false alarms). Known limit: a program
/// that names its own file `conhost.exe` is not reported either.
fn is_console_helper(image: &str) -> bool {
    image.eq_ignore_ascii_case("conhost.exe")
}

/// The file name of a process from its snapshot entry, without the path.
fn image_name(units: &[u16]) -> String {
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

/// Every process ID in the snapshot, with its image name.
fn list_pids(snapshot: HANDLE) -> Result<Vec<(u32, u32, String)>, ProcessError> {
    let mut entry = PROCESSENTRY32W {
        dwSize: u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(u32::MAX),
        ..Default::default()
    };
    let mut pids = Vec::new();
    // SAFETY: `entry` is sized for the call, and `snapshot` is a valid snapshot.
    if let Err(error) = unsafe { Process32FirstW(snapshot, &mut entry) } {
        return Err(ProcessError::Api {
            context: "Process32FirstW",
            message: error.to_string(),
        });
    }
    loop {
        pids.push((
            entry.th32ProcessID,
            entry.th32ParentProcessID,
            image_name(&entry.szExeFile),
        ));
        // SAFETY: as above.
        match unsafe { Process32NextW(snapshot, &mut entry) } {
            Ok(()) => {}
            // The end of the list is reported as an error: ERROR_NO_MORE_FILES.
            Err(error) if error.code() == ERROR_NO_MORE_FILES.to_hresult() => break,
            Err(error) => {
                return Err(ProcessError::Api {
                    context: "Process32NextW",
                    message: error.to_string(),
                });
            }
        }
    }
    Ok(pids)
}

/// Ends `pid` when its token belongs to the account. Returns whether it was ended.
/// A process that cannot be opened (the System process, a protected process, or one that
/// has already exited) is not the account's, so it is skipped.
fn end_if_owned(pid: u32, account_sid: &[u8]) -> Result<bool, ProcessError> {
    // PID 0 is the System Idle Process, and it cannot be opened.
    if pid == 0 {
        return Ok(false);
    }
    // SAFETY: the handle is closed below in every path that gets one.
    let process = match unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
            false,
            pid,
        )
    } {
        Ok(handle) => handle,
        Err(error)
            if error.code() == ERROR_ACCESS_DENIED.to_hresult()
                || error.code() == ERROR_INVALID_PARAMETER.to_hresult() =>
        {
            return Ok(false);
        }
        Err(error) => {
            return Err(ProcessError::Api {
                context: "OpenProcess",
                message: format!("pid {pid}: {error}"),
            });
        }
    };
    let owned = is_owned_by(process, account_sid);
    let result = match owned {
        Ok(true) => {
            // SAFETY: `process` is a valid handle with PROCESS_TERMINATE access.
            match unsafe { TerminateProcess(process, KILLED_EXIT_CODE) } {
                Ok(()) => Ok(true),
                // Windows answers "access denied" to a process that is already exiting.
                // It has ended on its own, so it is not an error.
                Err(error)
                    if error.code() == ERROR_ACCESS_DENIED.to_hresult() && has_exited(process) =>
                {
                    Ok(false)
                }
                Err(error) => Err(ProcessError::Api {
                    context: "TerminateProcess",
                    message: format!("pid {pid}: {error}"),
                }),
            }
        }
        Ok(false) => Ok(false),
        Err(error) => Err(error),
    };
    // SAFETY: the process handle came from OpenProcess and is closed once.
    let _ = unsafe { CloseHandle(process) };
    result
}

/// Whether the process has already exited. Reads the exit code, which needs only the
/// query right the handle already has.
fn has_exited(process: HANDLE) -> bool {
    let mut code = 0u32;
    // SAFETY: `process` is open with PROCESS_QUERY_LIMITED_INFORMATION, and `code` is a valid u32.
    match unsafe { GetExitCodeProcess(process, &mut code) } {
        // STILL_ACTIVE (0x103) is the exit code of a process that is still running.
        Ok(()) => code != STILL_ACTIVE.0 as u32,
        Err(_) => false,
    }
}

/// Whether the process's primary token belongs to `account_sid`.
fn is_owned_by(process: HANDLE, account_sid: &[u8]) -> Result<bool, ProcessError> {
    let mut token = HANDLE::default();
    // SAFETY: `process` is a valid handle, and `token` receives a handle closed below.
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }.map_err(|error| {
        ProcessError::Api {
            context: "OpenProcessToken",
            message: error.to_string(),
        }
    })?;
    let result = user_sid_equals(token, account_sid);
    // SAFETY: the token came from OpenProcessToken and is closed once.
    let _ = unsafe { CloseHandle(token) };
    result
}

fn user_sid_equals(token: HANDLE, account_sid: &[u8]) -> Result<bool, ProcessError> {
    let mut needed = 0u32;
    // SAFETY: a null buffer asks only for the size. The call is expected to fail.
    let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
    let mut buffer = vec![0u8; needed as usize];
    // SAFETY: the buffer is as large as the size the first call reported.
    unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(buffer.as_mut_ptr().cast::<c_void>()),
            needed,
            &mut needed,
        )
    }
    .map_err(|error| ProcessError::Api {
        context: "GetTokenInformation",
        message: error.to_string(),
    })?;
    // SAFETY: the buffer holds a TOKEN_USER written by the call above. A `Vec<u8>` is not
    // aligned for TOKEN_USER, so the value is read unaligned.
    let user = unsafe { buffer.as_ptr().cast::<TOKEN_USER>().read_unaligned() };
    // SAFETY: both SIDs are complete. `account_sid` lives for the call.
    let equal = unsafe {
        EqualSid(
            user.User.Sid,
            PSID(account_sid.as_ptr().cast_mut().cast::<c_void>()),
        )
    };
    Ok(equal.is_ok())
}

#[cfg(test)]
mod com_helper_tests {
    use super::is_com_helper;

    #[test]
    fn a_dllhost_started_by_the_rpc_service_is_a_com_helper() {
        assert!(is_com_helper("dllhost.exe", "svchost.exe"));
        assert!(is_com_helper("DllHost.exe", "SvcHost.exe"));
    }

    #[test]
    fn a_dllhost_started_by_wmi_or_another_program_is_reported() {
        assert!(!is_com_helper("dllhost.exe", "WmiPrvSE.exe"));
        assert!(!is_com_helper("dllhost.exe", "cmd.exe"));
    }

    #[test]
    fn other_processes_under_svchost_are_reported() {
        assert!(!is_com_helper("ping.exe", "svchost.exe"));
        assert!(!is_com_helper("cmd.exe", "svchost.exe"));
    }
}

#[cfg(test)]
mod liveness_tests {
    use super::is_running;

    #[test]
    fn this_process_is_running_and_a_missing_id_is_not() {
        assert!(is_running(std::process::id()));
        assert!(!is_running(u32::MAX));
    }
}

#[cfg(test)]
mod console_helper_tests {
    use super::is_console_helper;

    #[test]
    fn a_console_host_is_not_reported_and_other_processes_are() {
        assert!(is_console_helper("conhost.exe"));
        assert!(is_console_helper("CONHOST.EXE"));
        assert!(!is_console_helper("powershell.exe"));
        assert!(!is_console_helper("dllhost.exe"));
    }
}
