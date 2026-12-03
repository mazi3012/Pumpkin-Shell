//! Starting a program as the sandbox account (Phase 16b step 16.7).
//!
//! The program is created suspended with `CreateProcessWithLogonW`, put into a Job
//! Object that kills every process in it when the last handle closes, and then resumed,
//! so it never runs outside the job. Dropping a [`Sandboxed`] closes the job, which
//! ends the whole process tree. A process that escapes the job (WMI, COM, Task
//! Scheduler) is handled at session end by `processes`, `tasks` and `autostart`.
//!
//! `CreateProcessWithLogonW` cannot be called from the LocalSystem account (Microsoft
//! Learn), so this runs in the user's own process. The caller supplies the password.

use std::ffi::c_void;
use std::mem::size_of;
use std::path::Path;
use std::ptr;

use ::windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use ::windows::Win32::Security::{LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, LogonUserW};
use ::windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use ::windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use ::windows::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessWithLogonW, GetExitCodeProcess,
    LOGON_WITH_PROFILE, PROCESS_INFORMATION, ResumeThread, STARTUPINFOW, TerminateProcess,
    WaitForSingleObject,
};
use ::windows::core::{PCWSTR, PWSTR};

/// Why a program could not be started or waited for.
#[derive(Debug, thiserror::Error)]
pub enum LaunchError {
    /// A Windows call failed.
    #[error("{context} failed: {message}")]
    Api {
        context: &'static str,
        message: String,
    },
    /// An argument or a variable cannot be passed safely.
    #[error("{0}")]
    BadInput(String),
}

/// What to start, and as whom.
pub struct Launch<'a> {
    /// The local account to run as.
    pub account: &'a str,
    /// Its password. It is copied for the calls and the copy is cleared afterwards.
    pub password: &'a str,
    /// The program. It is used as the module to run, never searched on PATH.
    pub program: &'a Path,
    /// Arguments after the program name. None may contain a double quote or a control character.
    pub args: &'a [String],
    /// The working directory.
    pub directory: &'a Path,
    /// Variables added to the account's own environment, replacing a variable of the same name.
    pub env: &'a [(String, String)],
}

/// A running program and the job that holds it. Dropping it ends the program and every
/// process it started inside the job.
pub struct Sandboxed {
    process: HANDLE,
    job: HANDLE,
    pid: u32,
}

impl Sandboxed {
    /// The process id.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Waits up to `milliseconds` for the program to exit. Returns its exit code, or
    /// `None` when it is still running.
    ///
    /// # Errors
    /// Fails when the wait or the exit code cannot be read.
    pub fn wait(&self, milliseconds: u32) -> Result<Option<u32>, LaunchError> {
        // SAFETY: the process handle is open until `drop`.
        let waited = unsafe { WaitForSingleObject(self.process, milliseconds) };
        if waited != WAIT_OBJECT_0 {
            return Ok(None);
        }
        let mut code = 0u32;
        // SAFETY: the process has exited, and `code` receives its exit code.
        unsafe { GetExitCodeProcess(self.process, &mut code) }
            .map_err(|e| api("GetExitCodeProcess", &e))?;
        Ok(Some(code))
    }
}

impl Drop for Sandboxed {
    fn drop(&mut self) {
        // SAFETY: both handles are open until here and are closed once. Closing the job
        // ends every process in it (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE).
        unsafe {
            let _ = TerminateProcess(self.process, 1);
            let _ = CloseHandle(self.job);
            let _ = CloseHandle(self.process);
        }
    }
}

/// Starts the program as the account, inside a kill-on-close job.
///
/// # Errors
/// Fails when an argument is unsafe, the logon is refused, or the process or job cannot
/// be created. Nothing keeps running after a failure.
pub fn start(launch: &Launch<'_>) -> Result<Sandboxed, LaunchError> {
    for argument in launch.args {
        if argument.contains('"') || argument.chars().any(char::is_control) {
            return Err(LaunchError::BadInput(
                "an argument has a quote or a control character".to_owned(),
            ));
        }
    }
    let mut password = wide(launch.password);
    let environment = environment_block(launch, &password);
    let result = match environment {
        Ok(block) => create(launch, &password, &block),
        Err(error) => Err(error),
    };
    password.fill(0);
    result
}

fn create(launch: &Launch<'_>, password: &[u16], block: &[u16]) -> Result<Sandboxed, LaunchError> {
    let user = wide(launch.account);
    let domain = wide(".");
    let program = wide(&launch.program.display().to_string());
    let mut command = wide(&command_line(launch.program, launch.args));
    let directory = wide(&launch.directory.display().to_string());
    let startup = STARTUPINFOW {
        cb: u32::try_from(size_of::<STARTUPINFOW>()).unwrap_or(0),
        ..Default::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: every buffer lives for the call. The environment block is NUL-terminated
    // UTF-16 and CREATE_UNICODE_ENVIRONMENT says so. Both returned handles are owned below.
    unsafe {
        CreateProcessWithLogonW(
            PCWSTR(user.as_ptr()),
            PCWSTR(domain.as_ptr()),
            PCWSTR(password.as_ptr()),
            LOGON_WITH_PROFILE,
            PCWSTR(program.as_ptr()),
            Some(PWSTR(command.as_mut_ptr())),
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            Some(block.as_ptr().cast::<c_void>()),
            PCWSTR(directory.as_ptr()),
            &startup,
            &mut info,
        )
    }
    .map_err(|e| api("CreateProcessWithLogonW", &e))?;
    let thread = info.hThread;
    let process = info.hProcess;
    let finish = || -> Result<HANDLE, LaunchError> {
        let job = kill_on_close_job()?;
        // SAFETY: both handles are valid. The process is still suspended.
        if let Err(error) = unsafe { AssignProcessToJobObject(job, process) } {
            // SAFETY: closes the job that was just made.
            let _ = unsafe { CloseHandle(job) };
            return Err(api("AssignProcessToJobObject", &error));
        }
        // SAFETY: the thread handle is valid. The program starts running here.
        unsafe { ResumeThread(thread) };
        Ok(job)
    };
    let outcome = finish();
    // SAFETY: the thread handle is closed once.
    let _ = unsafe { CloseHandle(thread) };
    match outcome {
        Ok(job) => Ok(Sandboxed {
            process,
            job,
            pid: info.dwProcessId,
        }),
        Err(error) => {
            // SAFETY: the suspended process never ran, so it is stopped and released.
            unsafe {
                let _ = TerminateProcess(process, 1);
                let _ = CloseHandle(process);
            }
            Err(error)
        }
    }
}

fn kill_on_close_job() -> Result<HANDLE, LaunchError> {
    // SAFETY: an unnamed job with default security.
    let job = unsafe { CreateJobObjectW(None, PCWSTR::null()) }
        .map_err(|e| api("CreateJobObjectW", &e))?;
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: `limits` is the structure the information class expects, and lives for the call.
    let set = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            ptr::from_ref(&limits).cast::<c_void>(),
            u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).unwrap_or(0),
        )
    };
    if let Err(error) = set {
        // SAFETY: closes the job that was just made.
        let _ = unsafe { CloseHandle(job) };
        return Err(api("SetInformationJobObject", &error));
    }
    Ok(job)
}

/// The account's own environment (from its profile) with the caller's variables added.
fn environment_block(launch: &Launch<'_>, password: &[u16]) -> Result<Vec<u16>, LaunchError> {
    let user = wide(launch.account);
    let domain = wide(".");
    let mut token = HANDLE::default();
    // SAFETY: the buffers live for the call. The token is closed below.
    unsafe {
        LogonUserW(
            PCWSTR(user.as_ptr()),
            PCWSTR(domain.as_ptr()),
            PCWSTR(password.as_ptr()),
            LOGON32_LOGON_INTERACTIVE,
            LOGON32_PROVIDER_DEFAULT,
            &mut token,
        )
    }
    .map_err(|e| api("LogonUserW", &e))?;
    let mut raw: *mut c_void = ptr::null_mut();
    // SAFETY: `raw` receives a block that is destroyed below.
    let made = unsafe { CreateEnvironmentBlock(&mut raw, Some(token), false) };
    // SAFETY: the token came from LogonUserW and is closed once.
    let _ = unsafe { CloseHandle(token) };
    made.map_err(|e| api("CreateEnvironmentBlock", &e))?;
    let mut pairs = read_block(raw);
    // SAFETY: the block came from CreateEnvironmentBlock and is destroyed once.
    let _ = unsafe { DestroyEnvironmentBlock(raw) };
    for (name, value) in launch.env {
        if name.is_empty()
            || name.contains('=')
            || name.chars().any(char::is_control)
            || value.chars().any(char::is_control)
        {
            return Err(LaunchError::BadInput(format!(
                "the variable {name:?} cannot be passed"
            )));
        }
        pairs.retain(|(existing, _)| !existing.eq_ignore_ascii_case(name));
        pairs.push((name.clone(), value.clone()));
    }
    pairs.sort_by_key(|(name, _)| name.to_ascii_lowercase());
    let mut block = Vec::new();
    for (name, value) in pairs {
        block.extend(format!("{name}={value}").encode_utf16());
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

/// Reads the `NAME=VALUE` entries of a Unicode environment block.
fn read_block(raw: *const c_void) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let mut at = raw.cast::<u16>();
    loop {
        let mut length = 0usize;
        // SAFETY: the block ends with an empty entry, so each entry ends with a NUL and
        // the scan stops there.
        while unsafe { *at.add(length) } != 0 {
            length += 1;
        }
        if length == 0 {
            break;
        }
        // SAFETY: `length` units were just read from `at`.
        let entry = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(at, length) });
        // A name may begin with `=` (drive entries), so the split starts after the first character.
        if let Some(split) = entry
            .char_indices()
            .skip(1)
            .find(|&(_, c)| c == '=')
            .map(|(i, _)| i)
        {
            pairs.push((entry[..split].to_owned(), entry[split + 1..].to_owned()));
        }
        // SAFETY: moves past this entry and its NUL, onto the next entry or the final NUL.
        at = unsafe { at.add(length + 1) };
    }
    pairs
}

/// `"program" arg1 arg2`, with each argument quoted when it holds a space.
fn command_line(program: &Path, args: &[String]) -> String {
    let mut line = format!("\"{}\"", program.display());
    for argument in args {
        line.push(' ');
        if argument.is_empty() || argument.contains(' ') || argument.contains('\t') {
            line.push('"');
            line.push_str(argument);
            line.push('"');
        } else {
            line.push_str(argument);
        }
    }
    line
}

fn api(context: &'static str, error: &::windows::core::Error) -> LaunchError {
    LaunchError::Api {
        context,
        message: error.to_string(),
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}
