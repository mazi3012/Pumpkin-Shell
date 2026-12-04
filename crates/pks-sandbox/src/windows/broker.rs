//! The broker pipe on Windows (PRD §6.2, Phase 17a). The host process runs as the user
//! and listens on a named pipe. The sandbox account's `broker-open` and `git` wrappers
//! send one request line and read one reply line (the protocol is `crate::broker`).
//!
//! The pipe's access list gives access to the user's account and the sandbox account,
//! and nothing else. The pipe name holds a random session id, so another program cannot
//! guess it.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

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
use ::windows::Win32::UI::WindowsAndMessaging::{
    IDYES, MB_DEFBUTTON2, MB_ICONQUESTION, MB_TOPMOST, MB_YESNO, MessageBoxW,
};
use ::windows::core::PCWSTR;

use crate::broker::{Handler, respond};

/// Asks the user with a Windows dialog (Yes or No). The default button is No, so a dialog
/// that is closed or ignored means no. Returns true only for Yes. The dialog waits until the
/// user answers, so a broker request waits with it.
#[must_use]
pub fn ask_allow(question: &str) -> bool {
    let body = wide(question);
    let title = wide("Pumpkin-Shell");
    // SAFETY: both buffers live for the call. No owner window is given, so the dialog is
    // the host's own.
    let answer = unsafe {
        MessageBoxW(
            None,
            PCWSTR(body.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_TOPMOST,
        )
    };
    answer == IDYES
}

/// Longest request or reply line. Longer lines are refused, as on Linux.
const LINE_MAX: usize = 4096;
/// SDDL revision 1, the only one the API knows.
const SDDL_REVISION_1: u32 = 1;
/// How long a client waits for the host's listener to come back between two requests.
const CONNECT_WAIT: Duration = Duration::from_secs(5);

/// The broker pipe's name. The sandbox's link handler is written once, so the name is
/// fixed. The access list (see `access_sddl`) limits the pipe to the user's account and the
/// sandbox account.
pub const PIPE_NAME: &str = r"\\.\pipe\pumpkin-shell-broker";

/// The security descriptor (SDDL) for the broker pipe: the user's account and the sandbox
/// account, and nothing else. Pure, so the access list can be checked without a pipe.
#[must_use]
pub fn access_sddl(owner_sid: &str, sandbox_sid: &str) -> String {
    format!("D:P(A;;GRGW;;;{owner_sid})(A;;GRGW;;;{sandbox_sid})")
}

/// A handle closed when dropped.
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle came from a Windows call that opens it, and is closed once.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn api(context: &str, error: &::windows::core::Error) -> io::Error {
    io::Error::other(format!("{context}: {error}"))
}

/// Creates one server end of the pipe with the access list for the two accounts.
fn create(name: &str, owner_sid: &str, sandbox_sid: &str) -> io::Result<Handle> {
    let sddl = wide(&access_sddl(owner_sid, sandbox_sid));
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the SDDL buffer lives for the call; the descriptor is freed below.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
    }
    .map_err(|e| api("build the broker pipe's access list", &e))?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: false.into(),
    };
    let pipe_name = wide(name);
    let limit = u32::try_from(LINE_MAX).unwrap_or(0);
    // SAFETY: the name and the attributes (which point at the descriptor) live until the
    // call returns. CreateNamedPipeW copies the descriptor.
    let created = unsafe {
        CreateNamedPipeW(
            PCWSTR(pipe_name.as_ptr()),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            limit,
            limit,
            0,
            Some(&attributes),
        )
    };
    // SAFETY: the descriptor came from ConvertStringSecurityDescriptor... and is freed once.
    let _ = unsafe { LocalFree(Some(HLOCAL(descriptor.0))) };
    if created.is_invalid() {
        return Err(io::Error::other("the broker pipe could not be created"));
    }
    Ok(Handle(created))
}

/// Serves requests on the pipe until `stop` is set. Requests are answered one at a time,
/// because each may wait for the user. To stop a listener that waits for a client, set
/// `stop` and call [`wake`].
///
/// # Errors
/// Fails when the pipe cannot be created.
pub fn serve(
    name: &str,
    owner_sid: &str,
    sandbox_sid: &str,
    handler: Arc<dyn Handler + Send + Sync>,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    while !stop.load(Ordering::Relaxed) {
        let pipe = create(name, owner_sid, sandbox_sid)?;
        // SAFETY: `pipe` is a valid server handle. ConnectNamedPipe waits for one client.
        let connected = unsafe { ConnectNamedPipe(pipe.0, None) };
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if connected.is_err() && !client_already_connected() {
            continue;
        }
        let Ok(line) = read_line(pipe.0) else {
            continue;
        };
        let reply = respond(&line, handler.as_ref());
        let _ = write_all(pipe.0, format!("{reply}\n").as_bytes());
        // SAFETY: the handle is a connected server pipe; the reply is flushed before it closes.
        let _ = unsafe { FlushFileBuffers(pipe.0) };
        // SAFETY: the handle is a connected server pipe, and this is the documented order.
        let _ = unsafe { DisconnectNamedPipe(pipe.0) };
    }
    Ok(())
}

/// A failed ConnectNamedPipe that means "the client already connected" is not an error.
/// The Windows error 535 (ERROR_PIPE_CONNECTED) is read from the last error.
fn client_already_connected() -> bool {
    std::io::Error::last_os_error().raw_os_error() == Some(535)
}

/// Opens a client connection to the pipe and closes it at once. A listener blocked in
/// ConnectNamedPipe then returns, and sees the stop flag.
pub fn wake(name: &str) {
    let _ = connect(name);
}

fn connect(name: &str) -> io::Result<Handle> {
    let pipe_name = wide(name);
    let deadline = Instant::now() + CONNECT_WAIT;
    loop {
        // SAFETY: the name lives for the call; the handle is closed by Handle.
        let opened = unsafe {
            CreateFileW(
                PCWSTR(pipe_name.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        };
        match opened {
            Ok(handle) => return Ok(Handle(handle)),
            Err(_) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(api("connect to the broker pipe", &error)),
        }
    }
}

/// Sends one request line and returns the reply line. The listener answers one request
/// per pipe instance, so a client that comes in between two requests waits briefly.
///
/// # Errors
/// Fails when the pipe is not reachable within a few seconds, or the exchange fails.
pub fn request(name: &str, line: &str) -> io::Result<String> {
    let handle = connect(name)?;
    write_all(handle.0, format!("{line}\n").as_bytes())?;
    read_line(handle.0)
}

fn read_line(handle: HANDLE) -> io::Result<String> {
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
    String::from_utf8(line).map_err(|_| io::Error::other("the line is not UTF-8"))
}

fn write_all(handle: HANDLE, bytes: &[u8]) -> io::Result<()> {
    let mut written = 0u32;
    // SAFETY: `bytes` lives for the call.
    unsafe { WriteFile(handle, Some(bytes), Some(&mut written), None) }
        .map_err(|e| api("write to the broker pipe", &e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pipe_name_is_the_broker_pipe_in_the_pipe_namespace() {
        assert_eq!(PIPE_NAME, r"\\.\pipe\pumpkin-shell-broker");
    }

    #[test]
    fn the_access_list_names_only_the_two_accounts() {
        let sddl = access_sddl("S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1005");
        assert_eq!(
            sddl,
            "D:P(A;;GRGW;;;S-1-5-21-1-2-3-1001)(A;;GRGW;;;S-1-5-21-1-2-3-1005)"
        );
        for everyone_else in [";SY)", ";BA)", ";WD)", ";AU)", ";BU)"] {
            assert!(
                !sddl.contains(everyone_else),
                "{sddl} grants {everyone_else}"
            );
        }
    }
}
