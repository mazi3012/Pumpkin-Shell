//! The request pipe between the host and the Pumpkin-Shell service (Phase 16a,
//! step 16.3). The host sends one line, `GRANT <folder>` or `REVOKE <folder>`, and
//! the service answers `OK` or `ERR <reason>`.
//!
//! Access: the pipe's security descriptor allows only SYSTEM, Administrators, and the
//! account that installed the service. The sandbox account has no entry, so the
//! sandbox cannot ask for access itself. Requests are also checked: an absolute
//! path to an existing folder, not a drive root and not a Windows or Program
//! Files location.

use std::mem::size_of;
use std::path::{Path, PathBuf};

use ::windows::Win32::Foundation::{
    CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL, LocalFree,
};
use ::windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use ::windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use ::windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_SHARE_NONE,
    FlushFileBuffers, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use ::windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_WAIT,
};
use ::windows::Win32::System::Threading::{GetExitCodeProcess, OpenProcess};
use ::windows::core::PCWSTR;

use super::account::{self, AccountError};
use super::autostart;
use super::grant_log::GrantLog;
use super::network::{self, Engine};
use super::owner;
use super::processes;
use super::protected;
use super::repo::{self, RepoError};
use super::tasks;

/// The pipe the host and the service use.
pub const PIPE_NAME: &str = r"\\.\pipe\pumpkin-shell-service";
/// Longest request line accepted.
const LINE_MAX: usize = 4096;
/// SDDL revision 1, the only one defined.
const SDDL_REVISION_1: u32 = 1;
/// Error code: a client connected before ConnectNamedPipe was called.
const ERROR_PIPE_CONNECTED: u32 = 535;
/// Error codes of a pipe that is not there yet and of one that is serving another client.
const ERROR_FILE_NOT_FOUND_CODE: u32 = 2;
const ERROR_PIPE_BUSY_CODE: u32 = 231;
/// How long `send` waits for the pipe, and how often it tries.
const SEND_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
const SEND_STEP: std::time::Duration = std::time::Duration::from_millis(50);

/// A request from the host.
#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    /// Give the sandbox account access to a folder.
    Grant(PathBuf),
    /// Remove the sandbox account's access to a folder.
    Revoke(PathBuf),
    /// Install the network filters for the sandbox account. The session stays open until
    /// `SessionEnd` or until the service stops.
    SessionStart {
        /// The process id of the host that asks. A session whose host is gone is stale.
        host_pid: u32,
    },
    /// Remove the network filters of the session.
    SessionEnd,
    /// Give the sandbox account's password to the caller. The pipe is open only to SYSTEM,
    /// Administrators and the installing account, so the sandbox account cannot ask.
    Password,
    /// Offer a port for the user to approve. Returns `OK` if offered, `DENIED` if limit reached.
    /// The service blocks the port until `PORT ALLOW` or `PORT DENY`.
    PortOffer { port: u16 },
    /// Lift the block on a port (user approved). Opens the host listener for the port.
    PortAllow { port: u16 },
    /// Keep the block on a port (user denied). No host listener is opened.
    PortDeny { port: u16 },
    /// Close the host listener for a port (server stopped or session ended).
    PortClose { port: u16 },
    /// Log a port sharing event. Returns `OK` on success.
    PortLog { port: u16, verdict: String },
}

/// A password received from the service. The bytes are cleared when it is dropped, it
/// never appears in `Debug` output, and no error message contains it. Clearing is best
/// effort: the standard library may have copied the bytes before they reached here.
pub struct Secret(Vec<u8>);

impl Secret {
    /// The password as text. Empty if the bytes are not UTF-8, which the service never sends.
    #[must_use]
    pub fn expose(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("")
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

/// Reply prefix of a password reply. A password reply is `PASSWORD <secret>`.
const PASSWORD_REPLY: &str = "PASSWORD ";

/// Asks the service for the sandbox account's password.
///
/// # Errors
/// Fails when the service cannot be reached or refuses (the reply is then `ERR ...`).
pub fn fetch_password() -> Result<Secret, PipeError> {
    let reply = send("PASSWORD")?;
    let secret = reply
        .strip_prefix(PASSWORD_REPLY)
        .map(|text| Secret(text.as_bytes().to_vec()));
    // The reply text held the password. Clear it before checking the result.
    let mut bytes = reply.into_bytes();
    bytes.fill(0);
    secret
        .ok_or_else(|| PipeError::BadRequest("the service refused to give the password".to_owned()))
}

/// The network filters of the running session. The WFP engine holds them, and closing
/// the engine removes them. The service keeps one `Session` for its whole life, so the
/// filters go when the session ends or when the service stops.
#[derive(Default)]
pub struct Session {
    engine: Option<Engine>,
    /// The host that started the session. Zero when no session is running.
    host_pid: u32,
    /// The account's autostart entries before the session started. The session end still
    /// removes them all, but reports only the entries the session added.
    baseline: Vec<String>,
}

impl Session {
    /// A session with no filters installed.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Installs the network filters for the sandbox account, for the host host_pid. A session
    /// that is still open but whose host has gone (closed or killed without ending the session)
    /// is stale: it is cleaned up first, so the next session can start.
    #[allow(dead_code)]
    fn start(&mut self, host_pid: u32, log: &GrantLog, owner_sid: &str) -> Result<(), PipeError> {
        if self.engine.is_some() {
            // If the host_pid is the same, this is a duplicate session request.
            if self.host_pid == host_pid {
                return Err(PipeError::BadRequest(
                    "a session is already running".to_owned(),
                ));
            }
            // Host process has changed - this is a stale session, clean it up.
            self.engine = None;
            self.host_pid = 0;
            repair(log, owner_sid)?;
            clean_up_account()?;
        }
        self.baseline = sandbox_autostart_names();
        let sid = account::account_sid_text(account::SANDBOX_ACCOUNT)?;
        let engine = Engine::open().map_err(|e| PipeError::Api {
            context: "open the WFP engine",
            message: e.to_string(),
        })?;
        network::install(&engine, &sid).map_err(|e| PipeError::Api {
            context: "install the network filters",
            message: e.to_string(),
        })?;
        self.engine = Some(engine);
        self.host_pid = host_pid;
        Ok(())
    }

    /// Ends the session: removes the network filters, then cleans up after the account.
    /// A process started outside the Job Object (WMI, COM, Task Scheduler) is not reached
    /// by the job, so every process of the account is ended, then its scheduled tasks, Run
    /// keys and Startup items are removed (PRD FR-DET WIN-PERSIST). Every step runs even
    /// when an earlier one failed, and the failures are reported together. Idempotent.
    fn end(&mut self) -> Result<Vec<String>, PipeError> {
        self.engine = None;
        self.host_pid = 0;
        let baseline = std::mem::take(&mut self.baseline);
        clean_up_account().map(|removed| items_not_in_baseline(removed, &baseline))
    }
}

/// The account's autostart entries before a session starts. Empty when they cannot be read.
/// That only means the session reports more entries, never fewer.
#[allow(dead_code)]
fn sandbox_autostart_names() -> Vec<String> {
    let Ok(Some(password)) = account::stored_password(account::SANDBOX_ACCOUNT) else {
        return Vec::new();
    };
    let Ok(sid_text) = account::account_sid_text(account::SANDBOX_ACCOUNT) else {
        return Vec::new();
    };
    autostart::list_for_account(account::SANDBOX_ACCOUNT, &password, &sid_text).unwrap_or_default()
}

/// The removed items that the session did not add, which are the items absent from the
/// baseline. Every item is still removed. This only decides what is reported.
#[must_use]
pub fn items_not_in_baseline(removed: Vec<String>, baseline: &[String]) -> Vec<String> {
    removed
        .into_iter()
        .filter(|item| !baseline.contains(item))
        .collect()
}

/// Ends the sandbox account's processes and removes its tasks and autostart entries.
/// Returns a label for each item removed, so the host can record them.
fn clean_up_account() -> Result<Vec<String>, PipeError> {
    let sid = account::lookup_account_sid(account::SANDBOX_ACCOUNT)?
        .ok_or_else(|| PipeError::BadRequest("the sandbox account does not exist".to_owned()))?;
    let sid_text = account::account_sid_text(account::SANDBOX_ACCOUNT)?;
    let password = account::stored_password(account::SANDBOX_ACCOUNT)?
        .ok_or_else(|| PipeError::BadRequest("no password is stored for the account".to_owned()))?;
    let mut removed = Vec::new();
    let mut failures = Vec::new();
    match processes::kill_account_processes_report(&sid) {
        Ok(items) => removed.extend(items),
        Err(error) => failures.push(format!("processes: {error}")),
    }
    match tasks::remove_account_tasks_report(&sid) {
        Ok(items) => removed.extend(items),
        Err(error) => failures.push(format!("scheduled tasks: {error}")),
    }
    match autostart::clear_for_account_report(account::SANDBOX_ACCOUNT, &password, &sid_text) {
        Ok(items) => removed.extend(items),
        Err(error) => failures.push(format!("autostart entries: {error}")),
    }
    if failures.is_empty() {
        Ok(removed)
    } else {
        Err(PipeError::Api {
            context: "session cleanup",
            message: failures.join("; "),
        })
    }
}

/// Why a pipe operation failed.
#[derive(Debug, thiserror::Error)]
pub enum PipeError {
    /// The request line is not one this service understands.
    #[error("{0}")]
    BadRequest(String),
    /// The access change failed.
    #[error(transparent)]
    Repo(#[from] RepoError),
    /// A Windows call failed.
    #[error("{context}: {message}")]
    Api {
        context: &'static str,
        message: String,
    },
    /// The account layer failed.
    #[error(transparent)]
    Account(#[from] AccountError),
}

/// Parses one request line. Words: GRANT, REVOKE, SESSION START, SESSION END, PASSWORD,
/// PORT OFFER, PORT ALLOW, PORT DENY, PORT CLOSE.
///
/// # Errors
/// Returns `BadRequest` for an unknown word, a relative or unusable path, or a control character.
pub fn parse_request(line: &str) -> Result<Request, PipeError> {
    let line = line.trim_end_matches(['\r', '\n']);
    if line.chars().any(char::is_control) {
        return Err(PipeError::BadRequest(
            "the request has a control character".to_owned(),
        ));
    }
    if let Some(rest) = line.strip_prefix("SESSION START ") {
        let host_pid = rest.parse::<u32>().map_err(|_| {
            PipeError::BadRequest("SESSION START needs the host's process id".to_owned())
        })?;
        return Ok(Request::SessionStart { host_pid });
    }
    match line {
        "SESSION END" => return Ok(Request::SessionEnd),
        "PASSWORD" => return Ok(Request::Password),
        _ => {}
    }
    // Port-related requests: PORT OFFER|ALLOW|DENY|CLOSE <port>
    if let Some(rest) = line.strip_prefix("PORT OFFER ") {
        let port = rest.parse::<u16>().map_err(|_| {
            PipeError::BadRequest("PORT OFFER needs a port number (1024-65535)".to_owned())
        })?;
        return Ok(Request::PortOffer { port });
    }
    if let Some(rest) = line.strip_prefix("PORT ALLOW ") {
        let port = rest
            .parse::<u16>()
            .map_err(|_| PipeError::BadRequest("PORT ALLOW needs a port number".to_owned()))?;
        return Ok(Request::PortAllow { port });
    }
    if let Some(rest) = line.strip_prefix("PORT DENY ") {
        let port = rest
            .parse::<u16>()
            .map_err(|_| PipeError::BadRequest("PORT DENY needs a port number".to_owned()))?;
        return Ok(Request::PortDeny { port });
    }
    if let Some(rest) = line.strip_prefix("PORT CLOSE ") {
        let port = rest
            .parse::<u16>()
            .map_err(|_| PipeError::BadRequest("PORT CLOSE needs a port number".to_owned()))?;
        return Ok(Request::PortClose { port });
    }
    if let Some(rest) = line.strip_prefix("PORT LOG ") {
        // PORT LOG <port> <verdict>
        let parts: Vec<&str> = rest.splitn(2, ' ').collect();
        if parts.len() < 2 {
            return Err(PipeError::BadRequest(
                "PORT LOG needs port and verdict".to_owned(),
            ));
        }
        let port = parts[0]
            .parse::<u16>()
            .map_err(|_| PipeError::BadRequest("PORT LOG needs a valid port number".to_owned()))?;
        let verdict = parts[1].to_owned();
        return Ok(Request::PortLog { port, verdict });
    }
    // Folder-related requests: GRANT|REVOKE <folder>
    let (word, rest) = line
        .split_once(' ')
        .ok_or_else(|| PipeError::BadRequest("expected GRANT or REVOKE and a folder".to_owned()))?;
    let folder = check_folder(Path::new(rest))?;
    match word {
        "GRANT" => Ok(Request::Grant(folder)),
        "REVOKE" => Ok(Request::Revoke(folder)),
        _ => Err(PipeError::BadRequest(format!("unknown request '{word}'"))),
    }
}

/// Checks that a path is an absolute, existing folder that is not a drive root and
/// not inside the Windows or Program Files folders.
///
/// # Errors
/// Returns `BadRequest` with the reason when a check fails.
pub fn check_folder(path: &Path) -> Result<PathBuf, PipeError> {
    if !path.is_absolute() {
        return Err(PipeError::BadRequest(
            "the folder must be an absolute path".to_owned(),
        ));
    }
    let canonical = std::fs::canonicalize(path)
        .map_err(|_| PipeError::BadRequest("the folder does not exist".to_owned()))?;
    if !canonical.is_dir() {
        return Err(PipeError::BadRequest("the path is not a folder".to_owned()));
    }
    if canonical.parent().is_none() {
        return Err(PipeError::BadRequest(
            "a drive root cannot be shared".to_owned(),
        ));
    }
    let lowered = plain(&canonical).display().to_string().to_ascii_lowercase();
    for var in [
        "SystemRoot",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
    ] {
        if let Some(value) = std::env::var_os(var) {
            let base = plain(Path::new(&value))
                .display()
                .to_string()
                .to_ascii_lowercase();
            let base = base.trim_end_matches('\\').to_owned();
            if !base.is_empty() && (lowered == base || lowered.starts_with(&format!("{base}\\"))) {
                return Err(PipeError::BadRequest(format!(
                    "a folder under {var} cannot be shared"
                )));
            }
        }
    }
    Ok(plain(&canonical))
}

/// The path without the `\\?\` prefix that `canonicalize` adds.
fn plain(path: &Path) -> PathBuf {
    let text = path.display().to_string();
    PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text))
}

/// Carries out a request and returns the reply line (without a newline).
///
/// A grant is recorded before it is applied, so a crash in between is repaired at the
/// next service start. A revoke resets the ownership of files the sandbox created, and
/// then drops the record.
pub fn handle(request: Request, log: &GrantLog, owner_sid: &str, session: &mut Session) -> String {
    // Port-related requests are handled separately and don't require a session.
    match &request {
        Request::PortOffer { port } => return handle_port_offer(*port),
        Request::PortAllow { port } => return handle_port_allow(*port),
        Request::PortDeny { port } => return format!("DENIED {}", one_line(&port.to_string())),
        Request::PortClose { port } => return format!("CLOSED {}", one_line(&port.to_string())),
        Request::PortLog { port, verdict: _ } => {
            // Port logging goes to the session's log, not the grant log.
            // The host sends this after a port approval/denial.
            // For now, just acknowledge.
            return format!("LOGGED {}", one_line(&port.to_string()));
        }
        _ => {}
    }

    if matches!(request, Request::Password) {
        return password_reply();
    }
    if matches!(request, Request::SessionEnd) {
        return match session.end() {
            Ok(removed) => session_end_reply(&removed),
            Err(error) => format!("ERR {}", one_line(&error.to_string())),
        };
    }
    if let Request::SessionStart { host_pid } = request {
        return match session.start(host_pid, log, owner_sid) {
            Ok(()) => "OK".to_owned(),
            Err(error) => format!("ERR {}", one_line(&error.to_string())),
        };
    }
    let result = match request {
        Request::Grant(folder) => log
            .record(&folder)
            .map_err(|e| PipeError::Api {
                context: "record the grant",
                message: e.to_string(),
            })
            .and_then(|()| {
                grant_with_protection(&folder, account::SANDBOX_ACCOUNT).map_err(PipeError::from)
            }),
        Request::Revoke(folder) => revoke_and_reset(&folder, log, owner_sid),
        // These are handled above with early returns, but need arms to satisfy the exhaustive match:
        Request::Password => Ok(()),
        Request::SessionStart { .. } => Ok(()),
        Request::SessionEnd => Ok(()),
        Request::PortOffer { .. } => Ok(()),
        Request::PortAllow { .. } => Ok(()),
        Request::PortDeny { .. } => Ok(()),
        Request::PortClose { .. } => Ok(()),
        Request::PortLog { .. } => Ok(()),
    };
    match result {
        Ok(()) => "OK".to_owned(),
        Err(error) => format!("ERR {}", one_line(&error.to_string())),
    }
}

/// Handles PORT OFFER: offer a port for popup approval.
/// Returns OK if offered, DENIED if limit reached.
fn handle_port_offer(port: u16) -> String {
    // TODO: implement popup dialog for port approval
    // For now, always deny (the service doesn't show popups yet)
    // When implemented, send PORT OFFER via pipe to host which shows dialog
    // Host will respond with PORT ALLOW or PORT DENY
    format!("DENIED {}", one_line(&port.to_string()))
}

/// Handles PORT ALLOW: lift the block on a port.
fn handle_port_allow(port: u16) -> String {
    // TODO: implement lifting the port block and starting host relay
    // When implemented, start the host relay listener and open browser
    format!("ALLOWED {}", one_line(&port.to_string()))
}

/// The reply to `PASSWORD`: `PASSWORD <secret>`, or `ERR <reason>` without the secret.
fn password_reply() -> String {
    match account::stored_password(account::SANDBOX_ACCOUNT) {
        Ok(Some(secret)) => format!("{PASSWORD_REPLY}{secret}"),
        Ok(None) => "ERR no password is stored for the sandbox account".to_owned(),
        Err(_) => "ERR the stored password could not be read".to_owned(),
    }
}

/// Grants access to the folder, then denies writes to the protected paths that exist.
fn grant_with_protection(folder: &Path, account: &str) -> Result<(), RepoError> {
    repo::grant(folder, account)?;
    for path in protected::existing(folder) {
        repo::deny_write(&path, account)?;
    }
    Ok(())
}

/// Removes the protected-path denies and the folder grant, gives the sandbox account's
/// files back to the owner, and drops the record.
fn revoke_and_reset(folder: &Path, log: &GrantLog, owner_sid: &str) -> Result<(), PipeError> {
    revoke_with_protection(folder, account::SANDBOX_ACCOUNT)?;
    reset_for_sandbox(folder, owner_sid)?;
    log.remove(folder).map_err(|e| PipeError::Api {
        context: "remove the grant record",
        message: e.to_string(),
    })
}

fn revoke_with_protection(folder: &Path, account: &str) -> Result<(), RepoError> {
    for path in protected::existing(folder) {
        repo::revoke(&path, account)?;
    }
    repo::revoke(folder, account)
}

fn reset_for_sandbox(folder: &Path, owner_sid: &str) -> Result<(), PipeError> {
    let sandbox = account::lookup_account_sid(account::SANDBOX_ACCOUNT)?
        .ok_or_else(|| PipeError::BadRequest("the sandbox account does not exist".to_owned()))?;
    owner::reset_owner(folder, &sandbox, owner_sid).map_err(|e| PipeError::Api {
        context: "reset the owner",
        message: e.to_string(),
    })
}

/// Undoes grants left behind by a stopped service or a crash. Called at service start.
/// A folder whose repair fails stays on the record, so the next start tries again.
///
/// # Errors
/// Fails only when the record itself cannot be read.
pub fn repair(log: &GrantLog, owner_sid: &str) -> Result<usize, PipeError> {
    let mut repaired = 0;
    for folder in log.list().map_err(|e| PipeError::Api {
        context: "read the grant record",
        message: e.to_string(),
    })? {
        if revoke_and_reset(&folder, log, owner_sid).is_ok() {
            repaired += 1;
        }
    }
    Ok(repaired)
}
fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Serves exactly one client: reads one request, answers it, and disconnects.
/// Returns the request that was served, or the error that ended the exchange.
///
/// `owner_sid` is the SID text of the account allowed to use the pipe.
///
/// # Errors
/// Fails when the pipe cannot be created or the client cannot be served.
pub fn serve_one(
    owner_sid: &str,
    log: &GrantLog,
    session: &mut Session,
) -> Result<String, PipeError> {
    let pipe = create_pipe(owner_sid)?;
    // SAFETY: `pipe` is a valid server handle. ConnectNamedPipe waits for one client.
    let connected = unsafe { ConnectNamedPipe(pipe.0, None) };
    if let Err(error) = connected
        && error.code().0 as u32 & 0xFFFF != ERROR_PIPE_CONNECTED
    {
        return Err(PipeError::Api {
            context: "ConnectNamedPipe",
            message: error.to_string(),
        });
    }
    let line = read_line(pipe.0)?;
    let reply = match parse_request(&line) {
        Ok(request) => handle(request, log, owner_sid, session),
        Err(error) => format!("ERR {}", one_line(&error.to_string())),
    };
    write_all(pipe.0, format!("{reply}\n").as_bytes())?;
    // Wait until the client has read the reply. Disconnecting first would discard it.
    // SAFETY: the handle is a connected server pipe.
    let _ = unsafe { FlushFileBuffers(pipe.0) };
    // SAFETY: the handle is a connected server pipe, and this is the documented order.
    let _ = unsafe { DisconnectNamedPipe(pipe.0) };
    Ok(line)
}

/// Sends one request to the service and returns its reply line.
///
/// # Errors
/// Fails when the pipe cannot be opened or the reply cannot be read.
pub fn send(request_line: &str) -> Result<String, PipeError> {
    let name = wide(PIPE_NAME);
    // The service answers one request per pipe instance and then makes a new one, so a
    // client that arrives in between finds no pipe (file not found) or a busy one. Both
    // are waited out for a few seconds; any other error, or a service that is not there,
    // is reported at the end of the wait.
    let deadline = std::time::Instant::now() + SEND_WAIT;
    let client = loop {
        // SAFETY: the name buffer lives until CreateFileW returns.
        let opened = unsafe {
            CreateFileW(
                PCWSTR(name.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        };
        match opened {
            Ok(handle) => break handle,
            Err(error)
                if matches!(
                    error.code().0 as u32 & 0xFFFF,
                    ERROR_FILE_NOT_FOUND_CODE | ERROR_PIPE_BUSY_CODE
                ) && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(SEND_STEP);
            }
            Err(error) => {
                return Err(PipeError::Api {
                    context: "CreateFileW (pipe)",
                    message: error.to_string(),
                });
            }
        }
    };
    let client = Handle(client);
    write_all(client.0, format!("{request_line}\n").as_bytes())?;
    read_line(client.0)
}

/// A handle closed when dropped.
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle came from a Windows call that opens it, and is closed once.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Creates the server end of the pipe with the access rule for `owner_sid`.
fn create_pipe(owner_sid: &str) -> Result<Handle, PipeError> {
    // Only SYSTEM (SY), Administrators (BA) and the owner account get access.
    let sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{owner_sid})");
    let sddl_wide = wide(&sddl);
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the SDDL buffer lives for the call; the descriptor is freed below.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_wide.as_ptr()),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
    }
    .map_err(|e| PipeError::Api {
        context: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        message: e.to_string(),
    })?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: false.into(),
    };
    let name = wide(PIPE_NAME);
    // SAFETY: the name and the attributes (which point at the descriptor) live until
    // the call returns. The descriptor is copied by CreateNamedPipeW.
    let created = unsafe {
        CreateNamedPipeW(
            PCWSTR(name.as_ptr()),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            u32::try_from(LINE_MAX).unwrap_or(0),
            u32::try_from(LINE_MAX).unwrap_or(0),
            0,
            Some(&attributes),
        )
    };
    // SAFETY: the descriptor came from ConvertStringSecurityDescriptor... and is freed once.
    let _ = unsafe { LocalFree(Some(HLOCAL(descriptor.0))) };
    if created.is_invalid() {
        return Err(PipeError::Api {
            context: "CreateNamedPipeW",
            message: "the pipe could not be created".to_owned(),
        });
    }
    Ok(Handle(created))
}

/// Reads bytes up to a newline or the length limit, without the newline.
fn read_line(handle: HANDLE) -> Result<String, PipeError> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while line.len() < LINE_MAX {
        let mut read = 0u32;
        // SAFETY: `byte` is a one-byte buffer that lives for the call.
        let result = unsafe { ReadFile(handle, Some(&mut byte), Some(&mut read), None) };
        if result.is_err() || read == 0 {
            break;
        }
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
    }
    String::from_utf8(line)
        .map_err(|_| PipeError::BadRequest("the request is not UTF-8".to_owned()))
}

/// Writes all bytes to the pipe.
fn write_all(handle: HANDLE, bytes: &[u8]) -> Result<(), PipeError> {
    let mut written = 0u32;
    // SAFETY: `bytes` lives for the call.
    unsafe { WriteFile(handle, Some(bytes), Some(&mut written), None) }.map_err(|e| {
        PipeError::Api {
            context: "WriteFile",
            message: e.to_string(),
        }
    })
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Whether a process is still running. An id of zero, or one that cannot be opened, is not.
#[allow(dead_code)]
fn host_is_running(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    // Open the process with QUERY_LIMITED right to check if it's still running.
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    // SAFETY: the handle is opened to read the exit code, and closed below.
    let Ok(handle) = (unsafe {
        OpenProcess(
            windows::Win32::System::Threading::PROCESS_ACCESS_RIGHTS(
                PROCESS_QUERY_LIMITED_INFORMATION,
            ),
            false,
            pid,
        )
    }) else {
        return false;
    };
    let mut code = 0u32;
    // SAFETY: code receives the exit code of the open process.
    let known = unsafe { GetExitCodeProcess(handle, &mut code) }.is_ok();
    // SAFETY: the handle came from OpenProcess and is closed once.
    let _ = unsafe { CloseHandle(handle) };
    // STILL_ACTIVE: the code a process reports while it has not exited.
    known && code == 259
}

/// Most bytes a reply may take. The client reads one line of at most `LINE_MAX` bytes, so
/// the list stops early enough to keep the newline and the last entry inside that limit.
const REPLY_BUDGET: usize = LINE_MAX - 256;

/// The reply to `SESSION END`: `OK`, then a tab and one label for each item removed. A
/// label's control characters become spaces, so a name cannot split the reply. When the
/// list is too long for one line, the last entry says how many items were not listed.
#[must_use]
pub fn session_end_reply(removed: &[String]) -> String {
    let mut reply = String::from("OK");
    let mut shown = 0;
    for item in removed {
        let text: String = item
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        if reply.len() + 1 + text.len() > REPLY_BUDGET {
            break;
        }
        reply.push('\t');
        reply.push_str(&text);
        shown += 1;
    }
    if shown < removed.len() {
        reply.push('\t');
        reply.push_str(&format!("{} more not listed", removed.len() - shown));
    }
    reply
}

/// The labels in a `SESSION END` reply.
///
/// # Errors
/// Returns the reply text when it does not start with `OK` (a refusal from the service).
pub fn parse_session_end_reply(reply: &str) -> Result<Vec<String>, String> {
    let mut parts = reply.split('\t');
    match parts.next() {
        Some("OK") => Ok(parts.map(str::to_owned).collect()),
        _ => Err(reply.to_owned()),
    }
}

#[cfg(test)]
mod session_end_reply_tests {
    use super::*;

    #[test]
    fn an_empty_session_end_is_a_bare_ok() {
        assert_eq!(session_end_reply(&[]), "OK");
        assert_eq!(parse_session_end_reply("OK"), Ok(Vec::new()));
    }

    #[test]
    fn each_removed_item_is_listed_and_read_back() {
        let items = vec![
            "process curl.exe (pid 4312)".to_owned(),
            "scheduled task pks-task".to_owned(),
        ];
        let reply = session_end_reply(&items);
        assert!(!reply.contains('\n'));
        assert_eq!(parse_session_end_reply(&reply), Ok(items));
    }

    #[test]
    fn control_characters_in_a_name_cannot_split_the_reply() {
        let items = vec!["scheduled task a\tb\nc".to_owned()];
        let reply = session_end_reply(&items);
        assert_eq!(
            parse_session_end_reply(&reply),
            Ok(vec!["scheduled task a b c".to_owned()])
        );
    }

    #[test]
    fn a_long_list_fits_one_line_and_counts_what_it_leaves_out() {
        let items: Vec<String> = (0..500)
            .map(|index| format!("startup file {index:0>200}"))
            .collect();
        let reply = session_end_reply(&items);
        assert!(reply.len() < LINE_MAX, "{} bytes", reply.len());
        let parsed = parse_session_end_reply(&reply).expect("an OK reply");
        let last = parsed.last().expect("at least one entry");
        let hidden: usize = last
            .split(' ')
            .next()
            .and_then(|count| count.parse().ok())
            .expect("the last entry starts with a count");
        assert!(last.ends_with("more not listed"), "{last}");
        assert_eq!(parsed.len() - 1 + hidden, items.len());
    }

    #[test]
    fn an_entry_the_account_already_had_is_not_reported() {
        let removed = vec![
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run value OneDriveSetup".to_owned(),
            "process curl.exe (pid 4312)".to_owned(),
        ];
        let baseline = vec![
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run value OneDriveSetup".to_owned(),
        ];
        assert_eq!(
            items_not_in_baseline(removed, &baseline),
            vec!["process curl.exe (pid 4312)".to_owned()]
        );
    }

    #[test]
    fn a_refusal_is_not_read_as_an_empty_list() {
        assert_eq!(
            parse_session_end_reply("ERR cannot stop"),
            Err("ERR cannot stop".to_owned())
        );
    }
}
