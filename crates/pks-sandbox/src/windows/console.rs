//! Console close and Ctrl+C during a session (Phase 16b).
//!
//! Closing the console window, or pressing Ctrl+C, ends the process at once unless a
//! control handler holds it. The handler here sets a flag that the session loop checks,
//! and then waits until the session has cleaned up (or a few seconds pass). Windows gives a
//! close handler about five seconds before it ends the process anyway.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ::windows::Win32::System::Console::SetConsoleCtrlHandler;
use ::windows::core::BOOL;

/// Set by the handler when the user asks to stop (close, Ctrl+C, Ctrl+Break, logoff, shutdown).
static STOP: AtomicBool = AtomicBool::new(false);
/// Set by the session once its cleanup has finished.
static CLEANED: Mutex<bool> = Mutex::new(false);
static CLEANED_SIGNAL: Condvar = Condvar::new();
/// The longest the handler waits for the cleanup. Windows allows a close handler about five
/// seconds before it ends the process.
const CLEANUP_WAIT: Duration = Duration::from_secs(4);

unsafe extern "system" fn handler(_control: u32) -> BOOL {
    STOP.store(true, Ordering::SeqCst);
    let mut done = CLEANED.lock().unwrap_or_else(PoisonError::into_inner);
    let deadline = Instant::now() + CLEANUP_WAIT;
    while !*done {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let (guard, _) = CLEANED_SIGNAL
            .wait_timeout(done, deadline - now)
            .unwrap_or_else(PoisonError::into_inner);
        done = guard;
    }
    BOOL::from(true)
}

/// Starts handling close and Ctrl+C for this process.
///
/// # Errors
/// Fails when Windows refuses the handler.
pub fn install() -> Result<(), String> {
    STOP.store(false, Ordering::SeqCst);
    *CLEANED.lock().unwrap_or_else(PoisonError::into_inner) = false;
    // SAFETY: `handler` is a plain function with the signature Windows expects. It stays
    // registered until `uninstall`.
    unsafe { SetConsoleCtrlHandler(Some(handler), true) }
        .map_err(|e| format!("cannot handle the console close: {e}"))
}

/// Whether the user asked to stop.
#[must_use]
pub fn stop_requested() -> bool {
    STOP.load(Ordering::SeqCst)
}

/// Tells the handler that the cleanup has finished, so it can return.
pub fn cleanup_finished() {
    *CLEANED.lock().unwrap_or_else(PoisonError::into_inner) = true;
    CLEANED_SIGNAL.notify_all();
}

/// Stops handling close and Ctrl+C. Errors are ignored: the session is already over.
pub fn uninstall() {
    // SAFETY: removes the handler that `install` added.
    let _ = unsafe { SetConsoleCtrlHandler(Some(handler), false) };
}
