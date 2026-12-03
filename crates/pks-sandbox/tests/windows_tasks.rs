//! Phase 16b, step 16.6: the cleanup removes scheduled tasks that run as the sandbox
//! account, and keeps the tasks of other accounts. The test registers a task for the
//! sandbox account (the password goes to the Task Scheduler through COM, never on a
//! command line) and a control task for SYSTEM. It then runs the cleanup and checks
//! both. Registering tasks needs an administrator shell.
#![cfg(windows)]
// Test-only FFI: the Task Scheduler is used through COM to register the test tasks.
#![allow(unsafe_code)]

mod common;

use ::windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use ::windows::Win32::System::TaskScheduler::{
    IExecAction, ITaskFolder, ITaskService, TASK_ACTION_EXEC, TASK_CREATE_OR_UPDATE,
    TASK_LOGON_PASSWORD, TASK_LOGON_SERVICE_ACCOUNT, TaskScheduler,
};
use ::windows::Win32::System::Variant::VARIANT;
use ::windows::core::{BSTR, Interface};
use pks_sandbox::windows::account::{self, SANDBOX_ACCOUNT};
use pks_sandbox::windows::tasks::{ComGuard, connect_root, remove_account_tasks_report};

const SANDBOX_TASK: &str = "pks-test-sandbox-task";
const CONTROL_TASK: &str = "pks-test-control-task";
const COMMAND: &str = r"C:\Windows\System32\cmd.exe";

fn require_administrator() {
    let elevated = account::is_elevated().unwrap_or_else(|e| panic!("read the token: {e}"));
    assert!(
        elevated,
        "this test registers scheduled tasks: run it from an administrator shell"
    );
}

/// Removes the two test tasks when dropped, so a failed assertion leaves nothing behind.
struct TestTasks {
    root: ITaskFolder,
}

impl Drop for TestTasks {
    fn drop(&mut self) {
        for name in [SANDBOX_TASK, CONTROL_TASK] {
            // SAFETY: deleting a test task by its name; a missing task is ignored.
            let _ = unsafe { self.root.DeleteTask(&BSTR::from(name), 0) };
        }
    }
}

/// Registers a task that runs `COMMAND` as `principal`, with the given logon type.
fn register(
    service: &ITaskService,
    root: &ITaskFolder,
    name: &str,
    principal: &str,
    logon: ::windows::Win32::System::TaskScheduler::TASK_LOGON_TYPE,
    password: Option<&str>,
) {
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
            .SetLogonType(logon)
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
        exec.SetPath(&BSTR::from(COMMAND))
            .unwrap_or_else(|e| panic!("set the program: {e}"));
    }
    let user = VARIANT::from(BSTR::from(principal));
    let secret = match password {
        Some(value) => VARIANT::from(BSTR::from(value)),
        None => VARIANT::default(),
    };
    // SAFETY: the VARIANTs and the definition live for the call. The password goes only
    // to the Task Scheduler, never to a command line.
    unsafe {
        root.RegisterTaskDefinition(
            &BSTR::from(name),
            &definition,
            TASK_CREATE_OR_UPDATE.0,
            &user,
            &secret,
            logon,
            &VARIANT::default(),
        )
    }
    .unwrap_or_else(|e| panic!("register {name}: {e}"));
}

#[test]
fn the_cleanup_removes_the_sandbox_task_and_keeps_the_system_task() {
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let sid = account::lookup_account_sid(SANDBOX_ACCOUNT)
        .unwrap_or_else(|e| panic!("look up {SANDBOX_ACCOUNT}: {e}"))
        .unwrap_or_else(|| panic!("account {SANDBOX_ACCOUNT} does not exist"));
    let password = match account::stored_password(SANDBOX_ACCOUNT) {
        Ok(Some(value)) => value,
        Ok(None) => panic!("no stored password for {SANDBOX_ACCOUNT}: install the account first"),
        Err(error) => panic!("read the stored password: {error}"),
    };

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

    let _cleanup = TestTasks { root: root.clone() };
    register(
        &service,
        &root,
        SANDBOX_TASK,
        SANDBOX_ACCOUNT,
        TASK_LOGON_PASSWORD,
        Some(&password),
    );
    register(
        &service,
        &root,
        CONTROL_TASK,
        "SYSTEM",
        TASK_LOGON_SERVICE_ACCOUNT,
        None,
    );

    let removed =
        remove_account_tasks_report(&sid).unwrap_or_else(|e| panic!("remove the tasks: {e}"));
    assert!(
        removed.iter().any(|item| item.contains(SANDBOX_TASK)),
        "the sandbox account's task must be removed and reported, got {removed:?}"
    );
    assert!(
        !removed.iter().any(|item| item.contains(CONTROL_TASK)),
        "the SYSTEM task must not be reported as removed, got {removed:?}"
    );
    // SAFETY: reads whether the task still exists. An error means it does not.
    let sandbox_left = unsafe { root.GetTask(&BSTR::from(SANDBOX_TASK)) }.is_ok();
    assert!(
        !sandbox_left,
        "the sandbox account's task must be gone after the cleanup"
    );
    // SAFETY: as above, for the control task, which must survive.
    let control_left = unsafe { root.GetTask(&BSTR::from(CONTROL_TASK)) }.is_ok();
    assert!(
        control_left,
        "the SYSTEM task must not be removed: it belongs to another account"
    );
}
