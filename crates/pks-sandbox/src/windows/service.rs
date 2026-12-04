//! The Pumpkin-Shell service (Phase 16a, step 16.2b): a LocalSystem service that
//! the Service Control Manager starts and stops. This step covers its install,
//! start, stop, state and removal, and the host loop that answers the control
//! manager. Repo work comes in step 16.3.
//!
//! Security rule: a LocalSystem service runs whatever file it is registered
//! with. Non-administrators must not be able to change that file, so `install`
//! refuses any binary outside the Program Files folder, which only administrators
//! can write by default.

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use ::windows::Win32::Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS};
use ::windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, QueryServiceStatus, RegisterServiceCtrlHandlerExW, SC_MANAGER_CONNECT,
    SC_MANAGER_CREATE_SERVICE, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_CONTROL_STOP,
    SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE,
    SERVICE_STATUS_HANDLE, SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
    StartServiceW,
};
use ::windows::core::{PCWSTR, PWSTR};

use super::account::{self, AccountError};
use super::grant_log::GrantLog;
use super::pipe;

/// The name the installed service is registered under.
pub const SERVICE_NAME: &str = "PumpkinShellService";
/// Shown in the Services list.
const DISPLAY_NAME: &str = "Pumpkin-Shell Service";
/// Longest wait for a start or stop to finish.
const TRANSITION_TIMEOUT: Duration = Duration::from_secs(20);

/// The state of an installed service, as the Service Control Manager reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    /// Not registered.
    Absent,
    /// Registered and not running.
    Stopped,
    /// Starting.
    StartPending,
    /// Running.
    Running,
    /// Stopping.
    StopPending,
    /// Any other state value.
    Other(u32),
}

/// Why a service operation failed. Messages hold no secrets.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    /// Installing and removing services needs an administrator.
    #[error("run this from an administrator PowerShell or Command Prompt")]
    NotElevated,
    /// The binary to run is not in the Program Files folder.
    #[error(
        "the service program must be in {0}, which only administrators can change; copy pumpkin-shell.exe there first"
    )]
    NotProtected(String),
    /// A service with this name is already registered.
    #[error("the service {0} is already installed")]
    Exists(String),
    /// The service is not registered.
    #[error("the service {0} is not installed")]
    Missing(String),
    /// The Service Control Manager did not reach the wanted state in time.
    #[error("the service did not reach {0} within 20 seconds")]
    Timeout(&'static str),
    /// A Windows call failed.
    #[error("{context} failed with Windows error {code}")]
    Win32 { context: &'static str, code: u32 },
    /// A Windows API call that reports a `windows::core::Error`.
    #[error("{context}: {message}")]
    Api {
        context: &'static str,
        message: String,
    },
    /// The account layer reported an error.
    #[error(transparent)]
    Account(#[from] AccountError),
}

/// Registers the service. `binary` must be under the Program Files folder. The service
/// runs `binary windows service-host --name <name> --owner-sid <sid>`, and `owner_sid`
/// is the only account besides SYSTEM and administrators allowed to use the request pipe.
///
/// # Errors
/// Fails when not elevated, when the binary is not protected, when the service
/// exists, or when the Service Control Manager refuses the request.
pub fn install(name: &str, binary: &Path, owner_sid: &str) -> Result<(), ServiceError> {
    require_elevated()?;
    let binary = protected_binary(binary)?;
    let scm = open_scm(SC_MANAGER_CREATE_SERVICE)?;

    let command = format!(
        "\"{}\" windows service-host --name {name} --owner-sid {owner_sid}",
        binary.display()
    );
    let service_wide = wide(name);
    let display_wide = wide(DISPLAY_NAME);
    let command_wide = wide(&command);
    // SAFETY: every string passed lives until CreateServiceW returns. A null account
    // name means LocalSystem.
    let created = unsafe {
        CreateServiceW(
            scm.0,
            PCWSTR(service_wide.as_ptr()),
            PCWSTR(display_wide.as_ptr()),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            PCWSTR(command_wide.as_ptr()),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    };
    match created {
        Ok(service) => {
            // SAFETY: the handle came from CreateServiceW and is closed once.
            let _ = unsafe { CloseServiceHandle(service) };
            Ok(())
        }
        Err(error) => match win32_code(&error) {
            code if code == ERROR_SERVICE_EXISTS.0 => Err(ServiceError::Exists(name.to_owned())),
            code => Err(ServiceError::Win32 {
                context: "CreateServiceW",
                code,
            }),
        },
    }
}

/// Removes the service registration. The binary is left in place.
///
/// # Errors
/// Fails when not elevated, when the service is missing, or when deletion fails.
pub fn uninstall(name: &str) -> Result<(), ServiceError> {
    require_elevated()?;
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service = open_service(&scm, name, SERVICE_ALL_ACCESS)?;
    // SAFETY: the service handle is valid until the CloseServiceHandle below.
    let result = unsafe { DeleteService(service.0) };
    result.map_err(|e| ServiceError::Api {
        context: "DeleteService",
        message: e.to_string(),
    })
}

/// Starts the service and waits until it is running.
///
/// # Errors
/// Fails when not elevated, when the service is missing, or when it does not
/// reach RUNNING in time.
pub fn start(name: &str) -> Result<(), ServiceError> {
    require_elevated()?;
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service = open_service(&scm, name, SERVICE_START | SERVICE_QUERY_STATUS)?;
    // SAFETY: the service handle is valid. No arguments are passed.
    let started = unsafe { StartServiceW(service.0, None) };
    if let Err(error) = started
        && win32_code(&error) != 1056
    {
        // 1056: the service is already running, which is what we want.
        return Err(ServiceError::Api {
            context: "StartServiceW",
            message: error.to_string(),
        });
    }
    wait_for(&service, SERVICE_RUNNING.0, "RUNNING")
}

/// Asks the service to stop and waits until it is stopped.
///
/// # Errors
/// Fails when not elevated, when the service is missing, or when it does not stop in time.
pub fn stop(name: &str) -> Result<(), ServiceError> {
    require_elevated()?;
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service = open_service(&scm, name, SERVICE_STOP | SERVICE_QUERY_STATUS)?;
    let mut status = SERVICE_STATUS::default();
    // SAFETY: `status` is a valid SERVICE_STATUS that the call fills in.
    let result = unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) };
    if let Err(error) = result
        && win32_code(&error) != 1062
    {
        // 1062: the service is not running, which is what we want.
        return Err(ServiceError::Api {
            context: "ControlService",
            message: error.to_string(),
        });
    }
    wait_for(&service, SERVICE_STOPPED.0, "STOPPED")
}

/// The state of the service, or `Absent` when it is not registered.
///
/// # Errors
/// Fails when the Service Control Manager cannot be reached.
pub fn state(name: &str) -> Result<ServiceState, ServiceError> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service = match open_service(&scm, name, SERVICE_QUERY_STATUS) {
        Ok(service) => service,
        Err(ServiceError::Missing(_)) => return Ok(ServiceState::Absent),
        Err(other) => return Err(other),
    };
    current_state(&service)
}

/// The service host: called by the Service Control Manager when it starts the
/// service. Returns when the service is stopped.
///
/// # Errors
/// Fails when the program was not started by the Service Control Manager.
pub fn run_host(name: &str, owner_sid: &str) -> Result<(), ServiceError> {
    let name_wide = wide(name);
    if OWNER_SID.set(owner_sid.to_owned()).is_err() {
        return Err(ServiceError::Api {
            context: "service host",
            message: "already started in this process".to_owned(),
        });
    }
    if HOST_NAME.set(name_wide).is_err() {
        return Err(ServiceError::Api {
            context: "service host",
            message: "already started in this process".to_owned(),
        });
    }
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(
                HOST_NAME
                    .get()
                    .map_or(ptr::null_mut(), |n| n.as_ptr().cast_mut()),
            ),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(ptr::null_mut()),
            lpServiceProc: None,
        },
    ];
    // SAFETY: the table and the name it points to live until the dispatcher returns,
    // and the table ends with a null entry as the API requires.
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }.map_err(|e| ServiceError::Api {
        context: "StartServiceCtrlDispatcherW",
        message: e.to_string(),
    })
}

static HOST_NAME: OnceLock<Vec<u16>> = OnceLock::new();
/// The SID text of the account allowed to use the request pipe.
static OWNER_SID: OnceLock<String> = OnceLock::new();
/// Set when the service is stopping: the pipe loop then ends after its next request.
static STOPPING: AtomicBool = AtomicBool::new(false);
/// Pause between pipe attempts after an error, so a fault cannot spin the CPU.
const PIPE_RETRY: Duration = Duration::from_secs(1);
/// Longest time the stop waits for the pipe loop to finish.
const PIPE_STOP_TRIES: u32 = 50;
static STOP_SENDER: OnceLock<mpsc::Sender<()>> = OnceLock::new();
static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);

/// Entry point the Service Control Manager calls on its own thread.
unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let Some(name) = HOST_NAME.get() else {
        return;
    };
    let (sender, receiver) = mpsc::channel::<()>();
    let _ = STOP_SENDER.set(sender);
    // SAFETY: `name` lives for the whole process. The handler is a plain function.
    let handle = match unsafe {
        RegisterServiceCtrlHandlerExW(PCWSTR(name.as_ptr()), Some(control_handler), None)
    } {
        Ok(handle) => handle,
        Err(_) => return,
    };
    STATUS_HANDLE.store(handle.0 as usize, Ordering::SeqCst);
    report(SERVICE_START_PENDING, 0);
    let Some(owner) = OWNER_SID.get().cloned() else {
        report(SERVICE_STOPPED, 0);
        return;
    };
    let log = match GrantLog::beside_binary() {
        Ok(log) => log,
        Err(_) => {
            report(SERVICE_STOPPED, 0);
            return;
        }
    };
    // Undo grants left by a previous run that stopped while a session was open.
    let _ = pipe::repair(&log, &owner);

    // Clone owner for use in listener_loop.
    let owner_clone = owner.clone();

    // Start the pipe loop.
    let pipe_serving = std::thread::spawn(move || pipe_loop(&owner, &log));

    // Start the listener polling thread.
    let account_sid = account::account_sid_text(account::SANDBOX_ACCOUNT).ok();
    let listener_serving =
        account_sid.map(|sid| std::thread::spawn(move || listener_loop(&sid, &owner_clone)));

    report(SERVICE_RUNNING, SERVICE_ACCEPT_STOP);

    // Wait for stop signal.
    let _ = receiver.recv();

    report(SERVICE_STOP_PENDING, 0);

    // Stop listener polling thread.
    if let Some(handle) = listener_serving {
        STOPPING.store(true, Ordering::SeqCst);
        let _ = pipe::send("STOP");
        let _ = handle.join();
    }

    // Stop pipe loop.
    stop_pipe_loop(&pipe_serving);
    report(SERVICE_STOPPED, 0);
}

/// Serves requests until the service stops.
fn pipe_loop(owner: &str, log: &GrantLog) {
    // The session's network filters last until this loop ends, so a stopped service
    // leaves no filters behind.
    let mut session = pipe::Session::new();
    while !STOPPING.load(Ordering::SeqCst) {
        if pipe::serve_one(owner, log, &mut session).is_err() {
            std::thread::sleep(PIPE_RETRY);
        }
    }
}

/// Polls the sandbox's TCP listeners and blocks new ports until the user approves them.
/// Runs on its own thread and stops when STOPPING is set.
fn listener_loop(account_sid: &str, _owner_sid: &str) {
    use crate::windows::listeners::{self, PortWatch, offerable};
    use crate::windows::network;

    // Open the WFP engine once for all port blocking operations.
    let engine = match network::Engine::open() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("listener_loop: cannot open WFP engine: {e}");
            return;
        }
    };

    let mut port_watch = PortWatch::default();
    let mut blocked_ports: Vec<network::PortBlock> = Vec::new();

    // Interval between listener polls.
    const POLL_INTERVAL: Duration = Duration::from_secs(2);

    while !STOPPING.load(Ordering::SeqCst) {
        // Get current listeners.
        let listeners = match listeners::sandbox_listeners(account_sid.as_bytes()) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("listener_loop: cannot read listeners: {e}");
                std::thread::sleep(POLL_INTERVAL);
                continue;
            }
        };

        // Find new ports to offer.
        let new_ports = port_watch.update(&listeners);

        for port in new_ports {
            // Only offer ports that are offerable (>= 1024, not callback port)
            if !offerable(port) {
                continue;
            }

            // Block the port for other accounts.
            match network::block_port(&engine, port) {
                Ok(block) => {
                    blocked_ports.push(block);
                    // TODO: send PORT OFFER to host via pipe to show popup
                    eprintln!("listener_loop: blocked port {port} (waiting for approval)");
                }
                Err(e) => {
                    eprintln!("listener_loop: cannot block port {port}: {e}");
                }
            }
        }

        std::thread::sleep(POLL_INTERVAL);
    }

    // Clean up: unblock all ports when stopping.
    for block in blocked_ports {
        let _ = network::unblock_port(&engine, block);
    }
}

/// Ends the pipe loop. The loop waits inside the pipe for a client, so a last request
/// is sent to wake it, and the request is answered with an error that is ignored.
fn stop_pipe_loop(serving: &std::thread::JoinHandle<()>) {
    STOPPING.store(true, Ordering::SeqCst);
    for _ in 0..PIPE_STOP_TRIES {
        if serving.is_finished() {
            break;
        }
        let _ = pipe::send("STOP");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Answers the Service Control Manager. Only the stop request is handled.
unsafe extern "system" fn control_handler(
    control: u32,
    _event: u32,
    _data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    if control == SERVICE_CONTROL_STOP {
        report(SERVICE_STOP_PENDING, 0);
        if let Some(sender) = STOP_SENDER.get() {
            let _ = sender.send(());
        }
    }
    0
}

fn report(state: SERVICE_STATUS_CURRENT_STATE, accepted: u32) {
    let handle = STATUS_HANDLE.load(Ordering::SeqCst);
    if handle == 0 {
        return;
    }
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: accepted,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    // SAFETY: the handle came from RegisterServiceCtrlHandlerExW in this process.
    let _ = unsafe { SetServiceStatus(SERVICE_STATUS_HANDLE(handle as *mut c_void), &status) };
}

/// The binary, if it lies under the Program Files folder (case-insensitive).
fn protected_binary(binary: &Path) -> Result<PathBuf, ServiceError> {
    let program_files = std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .ok_or_else(|| ServiceError::NotProtected("(ProgramFiles is not set)".to_owned()))?;
    let canonical = std::fs::canonicalize(binary)
        .map_err(|_| ServiceError::NotProtected(program_files.display().to_string()))?;
    let canonical_text = strip_verbatim(&canonical)
        .display()
        .to_string()
        .to_ascii_lowercase();
    let folder_text = strip_verbatim(&program_files)
        .display()
        .to_string()
        .to_ascii_lowercase();
    if canonical_text.starts_with(&format!("{}\\", folder_text.trim_end_matches('\\'))) {
        Ok(strip_verbatim(&canonical))
    } else {
        Err(ServiceError::NotProtected(
            program_files.display().to_string(),
        ))
    }
}

fn strip_verbatim(path: &Path) -> PathBuf {
    let text = path.display().to_string();
    PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text))
}

fn require_elevated() -> Result<(), ServiceError> {
    if account::is_elevated()? {
        Ok(())
    } else {
        Err(ServiceError::NotElevated)
    }
}

/// A Service Control Manager handle, closed when dropped.
struct Scm(::windows::Win32::System::Services::SC_HANDLE);

impl Drop for Scm {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenSCManagerW and is closed once.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

/// A service handle, closed when dropped.
struct Service(::windows::Win32::System::Services::SC_HANDLE);

impl Drop for Service {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenServiceW and is closed once.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

fn open_scm(access: u32) -> Result<Scm, ServiceError> {
    // SAFETY: no name arguments: the local machine and the default database.
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access) }
        .map(Scm)
        .map_err(|e| ServiceError::Api {
            context: "OpenSCManagerW",
            message: e.to_string(),
        })
}

fn open_service(scm: &Scm, name: &str, access: u32) -> Result<Service, ServiceError> {
    let name_wide = wide(name);
    // SAFETY: the name buffer lives until OpenServiceW returns.
    match unsafe { OpenServiceW(scm.0, PCWSTR(name_wide.as_ptr()), access) } {
        Ok(handle) => Ok(Service(handle)),
        Err(error) if win32_code(&error) == ERROR_SERVICE_DOES_NOT_EXIST.0 => {
            Err(ServiceError::Missing(name.to_owned()))
        }
        Err(error) => Err(ServiceError::Api {
            context: "OpenServiceW",
            message: error.to_string(),
        }),
    }
}

fn current_state(service: &Service) -> Result<ServiceState, ServiceError> {
    let mut status = SERVICE_STATUS::default();
    // SAFETY: `status` is a valid SERVICE_STATUS that the call fills in.
    unsafe { QueryServiceStatus(service.0, &mut status) }.map_err(|e| ServiceError::Api {
        context: "QueryServiceStatus",
        message: e.to_string(),
    })?;
    Ok(match status.dwCurrentState {
        SERVICE_STOPPED => ServiceState::Stopped,
        SERVICE_START_PENDING => ServiceState::StartPending,
        SERVICE_RUNNING => ServiceState::Running,
        SERVICE_STOP_PENDING => ServiceState::StopPending,
        other => ServiceState::Other(other.0),
    })
}

fn wait_for(service: &Service, wanted: u32, label: &'static str) -> Result<(), ServiceError> {
    let deadline = Instant::now() + TRANSITION_TIMEOUT;
    loop {
        let now = current_state(service)?;
        let reached = match (wanted, now) {
            (w, ServiceState::Running) if w == SERVICE_RUNNING.0 => true,
            (w, ServiceState::Stopped) if w == SERVICE_STOPPED.0 => true,
            _ => false,
        };
        if reached {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(ServiceError::Timeout(label));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The Win32 error code inside a `windows::core::Error` (HRESULT 0x8007xxxx).
fn win32_code(error: &::windows::core::Error) -> u32 {
    (error.code().0 as u32) & 0xFFFF
}
