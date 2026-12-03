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
    // The account's profile folder (its name can differ from the account name) decides
    // where its application data and temp folders are.
    let profile = super::autostart::profile_dir(launch.account, launch.password).map_err(|e| {
        LaunchError::Api {
            context: "find the profile folder",
            message: e.to_string(),
        }
    })?;
    let block = environment_block(launch, &profile)?;
    let mut password = wide(launch.password);
    let result = create(launch, &password, &block);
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

/// Machine-wide variables copied from this process. Nothing else of this process's
/// environment reaches the sandbox: a token, a tool path or the user's name in a variable
/// stays out. Names are case-insensitive on Windows.
const MACHINE_VARIABLES: [&str; 22] = [
    "ALLUSERSPROFILE",
    "COMPUTERNAME",
    "ComSpec",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "DriverData",
    "NUMBER_OF_PROCESSORS",
    "OS",
    "PATHEXT",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "ProgramData",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "PUBLIC",
    "SystemDrive",
    "SystemRoot",
    "windir",
];

/// The folders whose `PATH` entries the sandbox keeps. Entries under the user's own
/// profile are not kept: the account cannot use them and they would show the user's name.
const PATH_ROOTS: [&str; 5] = [
    "SystemRoot",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "ProgramData",
];

/// The environment of the sandboxed program, as `NAME=VALUE` pairs: the machine-wide
/// variables read from `host`, a `PATH` cut down to system folders, the account's own
/// variables derived from its `profile` folder, and then the caller's variables, which
/// replace a variable of the same name.
///
/// `CreateEnvironmentBlock` is not used: it reads the account's registry hive, which a
/// caller that is not an administrator is not allowed to do.
fn environment_pairs(
    host: &dyn Fn(&str) -> Option<String>,
    account: &str,
    profile: &Path,
    extra: &[(String, String)],
) -> Result<Vec<(String, String)>, LaunchError> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for name in MACHINE_VARIABLES {
        if let Some(value) = host(name) {
            pairs.push((name.to_owned(), value));
        }
    }
    let roots: Vec<String> = PATH_ROOTS
        .iter()
        .filter_map(|name| host(name))
        .map(|root| root.trim_end_matches('\\').to_ascii_lowercase())
        .filter(|root| !root.is_empty())
        .collect();
    if let Some(path) = host("PATH") {
        let kept: Vec<&str> = path
            .split(';')
            .filter(|entry| {
                let entry = entry.trim_end_matches('\\').to_ascii_lowercase();
                roots
                    .iter()
                    .any(|root| entry == *root || entry.starts_with(&format!("{root}\\")))
            })
            .collect();
        pairs.push(("PATH".to_owned(), kept.join(";")));
    }
    let profile = profile.display().to_string();
    let profile = profile.trim_end_matches('\\').to_owned();
    let split = profile.find(':').map_or(0, |i| i + 1);
    let (drive, home) = profile.split_at(split);
    let local = format!(r"{profile}\AppData\Local");
    let own = [
        ("USERNAME", account.to_owned()),
        ("USERDOMAIN", host("COMPUTERNAME").unwrap_or_default()),
        ("USERPROFILE", profile.clone()),
        ("HOMEDRIVE", drive.to_owned()),
        ("HOMEPATH", home.to_owned()),
        ("APPDATA", format!(r"{profile}\AppData\Roaming")),
        ("LOCALAPPDATA", local.clone()),
        ("TEMP", format!(r"{local}\Temp")),
        ("TMP", format!(r"{local}\Temp")),
    ];
    for (name, value) in own {
        pairs.push((name.to_owned(), value));
    }
    for (name, value) in extra {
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
    Ok(pairs)
}

/// The environment as a Unicode block: `NAME=VALUE` entries, each ending in NUL, and one
/// more NUL at the end. Windows wants the entries sorted by name.
fn environment_block(launch: &Launch<'_>, profile: &Path) -> Result<Vec<u16>, LaunchError> {
    let host = |name: &str| std::env::var(name).ok();
    let mut pairs = environment_pairs(&host, launch.account, profile, launch.env)?;
    pairs.sort_by_key(|(name, _)| name.to_ascii_lowercase());
    let mut block = Vec::new();
    for (name, value) in pairs {
        block.extend(format!("{name}={value}").encode_utf16());
        block.push(0);
    }
    block.push(0);
    Ok(block)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(host: &[(&str, &str)], extra: &[(&str, &str)]) -> Vec<(String, String)> {
        let lookup = |name: &str| {
            host.iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| (*value).to_owned())
        };
        let extra: Vec<(String, String)> = extra
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        environment_pairs(
            &lookup,
            "pks-sandbox",
            Path::new(r"C:\Users\pks-sandbox"),
            &extra,
        )
        .unwrap_or_else(|e| panic!("{e}"))
    }

    fn get<'a>(list: &'a [(String, String)], name: &str) -> Option<&'a str> {
        list.iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    const HOST: [(&str, &str); 6] = [
        ("SystemRoot", r"C:\Windows"),
        ("ProgramFiles", r"C:\Program Files"),
        ("COMPUTERNAME", "LAPTOP"),
        ("USERNAME", "alice"),
        ("GITHUB_TOKEN", "secret-token-value"),
        (
            "PATH",
            r"C:\Windows\System32;C:\Users\alice\.cargo\bin;C:\Program Files\Git\cmd;C:\Tools",
        ),
    ];

    #[test]
    fn only_machine_wide_variables_come_from_the_host() {
        let list = pairs(&HOST, &[]);
        assert_eq!(get(&list, "SystemRoot"), Some(r"C:\Windows"));
        assert_eq!(
            get(&list, "GITHUB_TOKEN"),
            None,
            "a secret must not be passed on"
        );
        assert_ne!(get(&list, "USERNAME"), Some("alice"));
    }

    #[test]
    fn the_account_gets_its_own_profile_variables() {
        let list = pairs(&HOST, &[]);
        assert_eq!(get(&list, "USERNAME"), Some("pks-sandbox"));
        assert_eq!(get(&list, "USERPROFILE"), Some(r"C:\Users\pks-sandbox"));
        assert_eq!(get(&list, "HOMEDRIVE"), Some("C:"));
        assert_eq!(get(&list, "HOMEPATH"), Some(r"\Users\pks-sandbox"));
        assert_eq!(
            get(&list, "APPDATA"),
            Some(r"C:\Users\pks-sandbox\AppData\Roaming")
        );
        assert_eq!(
            get(&list, "TEMP"),
            Some(r"C:\Users\pks-sandbox\AppData\Local\Temp")
        );
    }

    #[test]
    fn the_path_keeps_system_folders_and_drops_the_users_and_other_folders() {
        let list = pairs(&HOST, &[]);
        assert_eq!(
            get(&list, "PATH"),
            Some(r"C:\Windows\System32;C:\Program Files\Git\cmd")
        );
    }

    #[test]
    fn the_callers_variables_replace_a_variable_of_the_same_name() {
        let list = pairs(
            &HOST,
            &[
                ("temp", r"D:\scratch"),
                ("HTTP_PROXY", "http://127.0.0.1:3129"),
            ],
        );
        assert_eq!(get(&list, "TEMP"), Some(r"D:\scratch"));
        assert_eq!(get(&list, "HTTP_PROXY"), Some("http://127.0.0.1:3129"));
        assert_eq!(
            list.iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("temp"))
                .count(),
            1,
            "a replaced variable must appear once"
        );
    }

    #[test]
    fn a_variable_that_cannot_be_passed_is_refused() {
        let extra = vec![("A=B".to_owned(), "x".to_owned())];
        let lookup = |_: &str| None;
        let refused = environment_pairs(&lookup, "a", Path::new(r"C:\Users\a"), &extra);
        assert!(matches!(refused, Err(LaunchError::BadInput(_))));
    }
}
