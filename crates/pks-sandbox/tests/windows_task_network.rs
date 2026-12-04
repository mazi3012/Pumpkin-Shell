//! Phase 16c, step 16c.2: a scheduled task that runs as the sandbox account does not start.
//!
//! Windows needs the "Log on as a batch job" right to run a task under a password. The sandbox
//! account does not have it (checked with `secedit` on 2026-12-04: its SID is not in
//! SeBatchLogonRight). So the Task Scheduler never starts such a task, and the sandbox account
//! has no scheduled-task way to run code. This test registers the task as an administrator
//! (the same way the cleanup test does), asks the scheduler to run it, waits, and checks that
//! the task never started. It needs an administrator shell.
//!
//! Network access for a process of the sandbox account is tested by `windows_network`. If a
//! future Windows setup grants the batch right, the probe below would measure the firewall
//! on a scheduled task: exit 10 means refused, 11 means it connected, 12 means another error.
#![cfg(windows)]
// Test-only FFI: the Task Scheduler is used through COM, and SIDs are converted to text.
#![allow(unsafe_code)]
// The measurements are printed to stderr.
#![allow(clippy::print_stderr)]

mod common;

use std::ffi::c_void;
use std::time::Duration;

use ::windows::Win32::Foundation::{HLOCAL, LocalFree};
use ::windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use ::windows::Win32::Security::PSID;
use ::windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use ::windows::Win32::System::TaskScheduler::{
    IExecAction, ITaskFolder, ITaskService, TASK_ACTION_EXEC, TASK_CREATE_OR_UPDATE,
    TASK_LOGON_PASSWORD, TaskScheduler,
};
use ::windows::Win32::System::Variant::VARIANT;
use ::windows::core::{BSTR, Interface, PWSTR};
use pks_sandbox::windows::account::{self, SANDBOX_ACCOUNT};
use pks_sandbox::windows::network::{self, Engine};
use pks_sandbox::windows::tasks::{ComGuard, connect_root};

const TASK: &str = "pks-test-sandbox-network";
const POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
/// The probe connects to a documentation address that no network routes. The firewall refuses
/// it with "access denied" (exit 10). A connection that goes through exits 11, and any other
/// error exits 12.
const ARGUMENTS: &str = "-NoProfile -ExecutionPolicy Bypass -Command \"$c = New-Object System.Net.Sockets.TcpClient; try { $c.Connect('192.0.2.1', 80); exit 11 } catch { $e = $_.Exception; while ($e -and -not ($e -is [System.Net.Sockets.SocketException])) { $e = $e.InnerException }; if ($e -and $e.SocketErrorCode -eq [System.Net.Sockets.SocketError]::AccessDenied) { exit 10 }; exit 12 }\"";
/// The last result Task Scheduler reports for a task that has never run (0x41303).
const NEVER_RAN: i32 = 0x0004_1303;

fn require_administrator() {
    let elevated = account::is_elevated().unwrap_or_else(|e| panic!("read the token: {e}"));
    assert!(
        elevated,
        "this test registers a scheduled task: run it from an administrator shell"
    );
}

/// The SID text of a local account.
fn sid_of_account(name: &str) -> String {
    let sid = account::lookup_account_sid(name)
        .unwrap_or_else(|e| panic!("look up the SID of {name}: {e}"))
        .unwrap_or_else(|| panic!("account {name} does not exist"));
    let mut text = PWSTR(std::ptr::null_mut());
    // SAFETY: `sid` holds a complete SID from LookupAccountNameW. The text is freed below.
    let value = unsafe {
        ConvertSidToStringSidW(PSID(sid.as_ptr().cast_mut().cast::<c_void>()), &mut text)
            .unwrap_or_else(|e| panic!("convert the SID of {name} to text: {e}"));
        text.to_string()
            .unwrap_or_else(|e| panic!("decode the SID text: {e}"))
    };
    // SAFETY: the text came from ConvertSidToStringSidW and is freed once.
    let _ = unsafe { LocalFree(Some(HLOCAL(text.0.cast::<c_void>()))) };
    value
}

/// Removes the test task when dropped, so a failed assertion leaves nothing behind.
struct TestTask {
    root: ITaskFolder,
}

impl Drop for TestTask {
    fn drop(&mut self) {
        // SAFETY: deleting the test task by its name; a missing task is ignored.
        let _ = unsafe { self.root.DeleteTask(&BSTR::from(TASK), 0) };
    }
}

/// Registers the probe as `principal`, with the password given to the Task Scheduler only.
fn register_probe(service: &ITaskService, root: &ITaskFolder, principal: &str, password: &str) {
    // SAFETY: each call is one Task Scheduler property or method on objects created here.
    let definition = unsafe { service.NewTask(0) }.unwrap_or_else(|e| panic!("new task: {e}"));
    unsafe {
        let settings = definition
            .Principal()
            .unwrap_or_else(|e| panic!("principal: {e}"));
        settings
            .SetUserId(&BSTR::from(principal))
            .unwrap_or_else(|e| panic!("set the principal: {e}"));
        settings
            .SetLogonType(TASK_LOGON_PASSWORD)
            .unwrap_or_else(|e| panic!("set the logon type: {e}"));
        let actions = definition
            .Actions()
            .unwrap_or_else(|e| panic!("actions: {e}"));
        let action = actions
            .Create(TASK_ACTION_EXEC)
            .unwrap_or_else(|e| panic!("create an action: {e}"));
        let exec: IExecAction = action
            .cast()
            .unwrap_or_else(|e| panic!("cast to an exec action: {e}"));
        exec.SetPath(&BSTR::from(POWERSHELL))
            .unwrap_or_else(|e| panic!("set the program: {e}"));
        exec.SetArguments(&BSTR::from(ARGUMENTS))
            .unwrap_or_else(|e| panic!("set the arguments: {e}"));
    }
    let user = VARIANT::from(BSTR::from(principal));
    let secret = VARIANT::from(BSTR::from(password));
    // SAFETY: the VARIANTs and the definition live for the call. The password goes only to
    // the Task Scheduler, never to a command line.
    unsafe {
        root.RegisterTaskDefinition(
            &BSTR::from(TASK),
            &definition,
            TASK_CREATE_OR_UPDATE.0,
            &user,
            &secret,
            TASK_LOGON_PASSWORD,
            &VARIANT::default(),
        )
    }
    .unwrap_or_else(|e| panic!("register {TASK}: {e}"));
}

#[test]
fn a_task_run_as_the_sandbox_account_does_not_start() {
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let sid = sid_of_account(SANDBOX_ACCOUNT);
    let password = match account::stored_password(SANDBOX_ACCOUNT) {
        Ok(Some(value)) => value,
        Ok(None) => panic!("no stored password for {SANDBOX_ACCOUNT}: install the account first"),
        Err(error) => panic!("read the stored password: {error}"),
    };

    // The firewall filters are installed as they are in a session.
    let engine = Engine::open().unwrap_or_else(|e| panic!("open the WFP engine: {e}"));
    network::install(&engine, &sid).unwrap_or_else(|e| panic!("install the sandbox filters: {e}"));

    let _com = ComGuard::new().unwrap_or_else(|e| panic!("initialize COM: {e}"));
    let root = connect_root().unwrap_or_else(|e| panic!("connect to the Task Scheduler: {e}"));
    // SAFETY: creates the Task Scheduler client object for this test.
    let service: ITaskService =
        unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER) }
            .unwrap_or_else(|e| panic!("create the Task Scheduler client: {e}"));
    let empty = VARIANT::default();
    // SAFETY: an empty VARIANT for each argument means the local machine.
    unsafe { service.Connect(&empty, &empty, &empty, &empty) }
        .unwrap_or_else(|e| panic!("connect the client: {e}"));

    let _cleanup = TestTask { root: root.clone() };
    register_probe(&service, &root, SANDBOX_ACCOUNT, &password);

    // SAFETY: the task was registered above, so the lookup finds it.
    let task =
        unsafe { root.GetTask(&BSTR::from(TASK)) }.unwrap_or_else(|e| panic!("find {TASK}: {e}"));
    // SAFETY: reading the run time, then asking the scheduler to run the task once.
    let before = unsafe { task.LastRunTime() }.unwrap_or_else(|e| panic!("last run time: {e}"));
    unsafe { task.Run(&VARIANT::default()) }.unwrap_or_else(|e| panic!("run {TASK}: {e}"));
    std::thread::sleep(Duration::from_secs(30));

    // SAFETY: reading the state and the run record after the wait.
    let state = unsafe { task.State() }.unwrap_or_else(|e| panic!("task state: {e}"));
    let after = unsafe { task.LastRunTime() }.unwrap_or_else(|e| panic!("last run time: {e}"));
    let last_result =
        unsafe { task.LastTaskResult() }.unwrap_or_else(|e| panic!("last result: {e}"));
    eprintln!(
        "MEASURED task as {SANDBOX_ACCOUNT}: state {} (3 is ready), last run time {before} -> \
         {after}, last result {last_result} (267011 is never ran)",
        state.0
    );
    assert!(
        after.to_bits() == before.to_bits() && last_result == NEVER_RAN,
        "a task run as the sandbox account must not start (no batch logon right): \
         the last run time changed from {before} to {after}, last result {last_result}"
    );
}
