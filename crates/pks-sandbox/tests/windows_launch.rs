//! Phase 16b, step 16.7: the launcher starts a program as the sandbox account, passes
//! the environment it is given, reports the exit code, and ends the whole process tree
//! when the job closes. The desktop grant and revoke run against the real window
//! station. Starting a program as another account needs the stored password, which only
//! an administrator can read, so these tests need an administrator shell.
#![cfg(windows)]

mod common;

use std::path::{Path, PathBuf};

use pks_sandbox::windows::account::{self, SANDBOX_ACCOUNT};
use pks_sandbox::windows::desktop;
use pks_sandbox::windows::launch::{self, Launch, LaunchError};
use pks_sandbox::windows::processes::kill_account_processes;

const CMD: &str = r"C:\Windows\System32\cmd.exe";
const PING: &str = r"C:\Windows\System32\PING.EXE";

fn require_administrator() {
    let elevated = account::is_elevated().unwrap_or_else(|e| panic!("read the token: {e}"));
    assert!(
        elevated,
        "these tests start programs as another account: run them from an administrator shell"
    );
}

fn password() -> String {
    match account::stored_password(SANDBOX_ACCOUNT) {
        Ok(Some(value)) => value,
        Ok(None) => panic!("no stored password for {SANDBOX_ACCOUNT}: install the account first"),
        Err(error) => panic!("read the stored password: {error}"),
    }
}

fn run(program: &str, args: &[&str], env: &[(&str, &str)]) -> launch::Sandboxed {
    let secret = password();
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    let env: Vec<(String, String)> = env
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    let program = PathBuf::from(program);
    launch::start(&Launch {
        account: SANDBOX_ACCOUNT,
        password: &secret,
        program: &program,
        args: &args,
        directory: Path::new(r"C:\Windows\System32"),
        env: &env,
    })
    .unwrap_or_else(|e| panic!("start {}: {e}", program.display()))
}

fn exit_code(running: &launch::Sandboxed) -> u32 {
    match running.wait(20_000) {
        Ok(Some(code)) => code,
        Ok(None) => panic!("the program did not exit within 20 seconds"),
        Err(error) => panic!("wait: {error}"),
    }
}

#[test]
fn the_exit_code_comes_back() {
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let running = run(CMD, &["/c", "exit", "7"], &[]);
    assert_eq!(exit_code(&running), 7);
}

#[test]
fn the_given_environment_reaches_the_program() {
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let set = run(
        CMD,
        &[
            "/c",
            "if",
            "%PKS_LAUNCH_TEST%==yes",
            "(exit",
            "5)",
            "else",
            "(exit",
            "6)",
        ],
        &[("PKS_LAUNCH_TEST", "yes")],
    );
    assert_eq!(
        exit_code(&set),
        5,
        "the variable must be set in the program"
    );
    let unset = run(
        CMD,
        &[
            "/c",
            "if",
            "%PKS_LAUNCH_TEST%==yes",
            "(exit",
            "5)",
            "else",
            "(exit",
            "6)",
        ],
        &[],
    );
    assert_eq!(
        exit_code(&unset),
        6,
        "the variable must not be there without the setting"
    );
}

#[test]
fn the_program_runs_as_the_sandbox_account_with_its_own_profile() {
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    // The program exits 0 only when %USERNAME% is the sandbox account.
    let running = run(
        CMD,
        &[
            "/c",
            "if",
            "/i",
            "%USERNAME%==pks-sandbox",
            "(exit",
            "0)",
            "else",
            "(exit",
            "9)",
        ],
        &[],
    );
    assert_eq!(
        exit_code(&running),
        0,
        "the program must run as {SANDBOX_ACCOUNT}"
    );
}

#[test]
fn closing_the_job_ends_the_program_and_its_children() {
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let sid = account::lookup_account_sid(SANDBOX_ACCOUNT)
        .unwrap_or_else(|e| panic!("look up {SANDBOX_ACCOUNT}: {e}"))
        .unwrap_or_else(|| panic!("account {SANDBOX_ACCOUNT} does not exist"));
    // cmd starts ping as a child, so there are two processes in the job.
    let running = run(CMD, &["/c", PING, "-n", "120", "127.0.0.1"], &[]);
    assert_eq!(
        running.wait(1_500).unwrap_or_else(|e| panic!("wait: {e}")),
        None,
        "the program must still be running"
    );
    drop(running);
    std::thread::sleep(std::time::Duration::from_secs(2));
    let left = kill_account_processes(&sid).unwrap_or_else(|e| panic!("list the processes: {e}"));
    assert_eq!(left, 0, "no process of the account may survive the job");
}

#[test]
fn an_argument_with_a_quote_is_refused() {
    let _sandbox = common::SandboxAccount::ensure();
    let secret = "not-the-password";
    let args = vec!["a\"b".to_owned()];
    let program = PathBuf::from(CMD);
    let result = launch::start(&Launch {
        account: SANDBOX_ACCOUNT,
        password: secret,
        program: &program,
        args: &args,
        directory: Path::new(r"C:\Windows\System32"),
        env: &[],
    });
    assert!(
        matches!(result, Err(LaunchError::BadInput(_))),
        "a quote in an argument must be refused before anything starts"
    );
}

#[test]
fn the_desktop_grant_and_revoke_work_on_the_real_desktop() {
    let _sandbox = common::SandboxAccount::ensure();
    let sid = account::lookup_account_sid(SANDBOX_ACCOUNT)
        .unwrap_or_else(|e| panic!("look up {SANDBOX_ACCOUNT}: {e}"))
        .unwrap_or_else(|| panic!("account {SANDBOX_ACCOUNT} does not exist"));
    desktop::grant(&sid).unwrap_or_else(|e| panic!("grant: {e}"));
    desktop::grant(&sid).unwrap_or_else(|e| panic!("a second grant must also work: {e}"));
    desktop::revoke(&sid).unwrap_or_else(|e| panic!("revoke: {e}"));
    desktop::revoke(&sid).unwrap_or_else(|e| panic!("a second revoke must also work: {e}"));
}
