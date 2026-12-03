//! Phase 16a, step 16.3 (pipe part): the request pipe between the host and the
//! service. The parsing tests check which requests are refused. The round-trip test
//! runs a real pipe server and client, as the owner account, on a throwaway folder.
//! It needs an administrator shell, because the access change needs one. Without
//! it the test fails with a message.
#![cfg(windows)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use pks_sandbox::windows::account::{self, SANDBOX_ACCOUNT};
use pks_sandbox::windows::grant_log::GrantLog;
use pks_sandbox::windows::pipe::{self, Request};

/// A grant record in the temp folder, one per test.
fn log_file() -> PathBuf {
    std::env::temp_dir().join(format!(
        "pks-pipe-log-{}.txt",
        std::process::id() ^ unique_seq()
    ))
}

/// A new empty folder under the temp directory. The caller removes it.
fn temp_folder() -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let path = std::env::temp_dir().join(format!(
        "pks-pipe-test-{:08x}",
        (nanos as u32) ^ std::process::id() ^ unique_seq()
    ));
    if let Err(error) = std::fs::create_dir_all(&path) {
        panic!("create the test folder: {error}");
    }
    path
}

#[test]
fn a_well_formed_request_is_parsed_for_an_ordinary_folder() {
    let _sandbox = common::SandboxAccount::ensure();
    let folder = temp_folder();
    let parsed = pipe::parse_request(&format!("GRANT {}", folder.display()));
    let _ = std::fs::remove_dir_all(&folder);
    assert!(
        matches!(parsed, Ok(Request::Grant(_))),
        "a grant on a temp folder must parse: {parsed:?}"
    );
}

#[test]
fn requests_that_are_not_allowed_are_refused() {
    let _sandbox = common::SandboxAccount::ensure();
    let folder = temp_folder();
    let parsed = pipe::parse_request(&format!("DELETE {}", folder.display()));
    let _ = std::fs::remove_dir_all(&folder);
    assert!(parsed.is_err(), "an unknown word must be refused");
    assert!(
        pipe::parse_request("GRANT").is_err(),
        "no folder must be refused"
    );
    assert!(
        pipe::parse_request("GRANT relative\\folder").is_err(),
        "a relative path must be refused"
    );
    assert!(
        pipe::parse_request("GRANT C:\\").is_err(),
        "a drive root must be refused"
    );
    assert!(
        pipe::parse_request("GRANT C:\\Windows").is_err(),
        "the Windows folder must be refused"
    );
    assert!(
        pipe::parse_request("GRANT C:\\Users\\Public\\no-such-folder-for-pks").is_err(),
        "a folder that does not exist must be refused"
    );
    let with_control = format!("GRANT {}\u{7}", std::env::temp_dir().display());
    assert!(
        pipe::parse_request(&with_control).is_err(),
        "a control character must be refused"
    );
}

/// The pipe has one fixed name and one instance, so tests that run a real server take
/// this lock. The service itself answers one request at a time.
static PIPE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_pipe() -> std::sync::MutexGuard<'static, ()> {
    PIPE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Removes a test folder when the test ends, even after a failed assertion.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn require_administrator() {
    let elevated = match account::is_elevated() {
        Ok(value) => value,
        Err(error) => panic!("read the process token: {error}"),
    };
    assert!(
        elevated,
        "the round trip changes an access list: run this from an administrator shell"
    );
}

#[test]
fn a_grant_and_a_revoke_travel_through_the_pipe_and_change_the_access_list() {
    let _pipe = lock_pipe();
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let folder = temp_folder();
    let _scratch = Scratch(folder.clone());
    let owner_sid = match account::current_user_sid() {
        Ok(text) => text,
        Err(error) => panic!("read the owner SID: {error}"),
    };

    let grant_owner = owner_sid.clone();
    let grant_log = GrantLog::new(log_file());
    let server = std::thread::spawn(move || {
        pipe::serve_one(&grant_owner, &grant_log, &mut pipe::Session::new())
    });
    let granted = send_when_ready(&format!("GRANT {}", folder.display()));
    let served = join(server);
    assert_eq!(granted, "OK", "the grant should be applied");
    assert!(
        served.is_ok(),
        "the server should serve the grant: {served:?}"
    );
    let after_grant = access_list(&folder).to_ascii_lowercase();
    assert!(
        after_grant.contains(&format!(
            "{}:(oi)(ci)",
            SANDBOX_ACCOUNT.to_ascii_lowercase()
        )),
        "the sandbox account should have an entry after the grant:\n{after_grant}"
    );

    let revoke_owner = owner_sid;
    let revoke_log = GrantLog::new(log_file());
    let server = std::thread::spawn(move || {
        pipe::serve_one(&revoke_owner, &revoke_log, &mut pipe::Session::new())
    });
    let revoked = send_when_ready(&format!("REVOKE {}", folder.display()));
    let served = join(server);
    assert_eq!(revoked, "OK", "the revoke should be applied");
    assert!(
        served.is_ok(),
        "the server should serve the revoke: {served:?}"
    );
    let after_revoke = access_list(&folder).to_ascii_lowercase();
    let _ = std::fs::remove_dir_all(&folder);
    let _ = std::fs::remove_file(log_file());
    assert!(
        !after_revoke.contains(&SANDBOX_ACCOUNT.to_ascii_lowercase()),
        "the sandbox account must have no entry after the revoke:\n{after_revoke}"
    );
}

fn join<T>(handle: std::thread::JoinHandle<T>) -> T {
    match handle.join() {
        Ok(value) => value,
        Err(_) => panic!("the server thread panicked"),
    }
}

/// Sends a request, retrying until the server has created the pipe (up to 10 seconds).
fn send_when_ready(line: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match pipe::send(line) {
            Ok(reply) => return reply,
            Err(error) => {
                if Instant::now() >= deadline {
                    panic!("the pipe did not answer: {error}");
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

fn access_list(folder: &Path) -> String {
    match Command::new("icacls").arg(folder).output() {
        Ok(output) => String::from_utf8_lossy(&output.stdout).into_owned(),
        Err(error) => panic!("run icacls: {error}"),
    }
}

/// A number that is different for every call in this test process.
fn unique_seq() -> u32 {
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
}

#[test]
fn the_session_requests_are_parsed() {
    assert!(matches!(
        pipe::parse_request("SESSION START 4242"),
        Ok(Request::SessionStart { host_pid: 4242 })
    ));
    assert!(matches!(
        pipe::parse_request("SESSION END"),
        Ok(Request::SessionEnd)
    ));
}

#[test]
fn a_session_installs_its_filters_once_and_ends_them() {
    let _pipe = lock_pipe();
    let _sandbox = common::SandboxAccount::ensure();
    let elevated = account::is_elevated().unwrap_or_else(|e| panic!("read the token: {e}"));
    assert!(
        elevated,
        "this test installs WFP filters: run it from an administrator shell"
    );
    let log = GrantLog::new(log_file());
    let owner = account::current_user_sid().expect("read the owner SID");
    let me = std::process::id();
    let mut session = pipe::Session::new();
    assert_eq!(
        pipe::handle(
            Request::SessionStart { host_pid: me },
            &log,
            &owner,
            &mut session
        ),
        "OK"
    );
    assert_eq!(
        pipe::handle(
            Request::SessionStart { host_pid: me },
            &log,
            &owner,
            &mut session
        ),
        "ERR a session is already running"
    );
    for _ in 0..2 {
        let reply = pipe::handle(Request::SessionEnd, &log, &owner, &mut session);
        assert!(
            pipe::parse_session_end_reply(&reply).is_ok(),
            "a session end must succeed, the reply was {reply}"
        );
    }
}

#[test]
fn the_password_request_is_parsed() {
    assert!(matches!(
        pipe::parse_request("PASSWORD"),
        Ok(Request::Password)
    ));
}

#[test]
fn the_password_travels_through_the_pipe_and_never_prints() {
    let _pipe = lock_pipe();
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let stored = match account::stored_password(SANDBOX_ACCOUNT) {
        Ok(Some(value)) => value,
        Ok(None) => panic!("no password is stored for {SANDBOX_ACCOUNT}"),
        Err(error) => panic!("read the stored password: {error}"),
    };
    let owner_sid = match account::current_user_sid() {
        Ok(text) => text,
        Err(error) => panic!("read the owner SID: {error}"),
    };
    let log = GrantLog::new(log_file());
    let server =
        std::thread::spawn(move || pipe::serve_one(&owner_sid, &log, &mut pipe::Session::new()));
    // The client side: wait for the pipe, then ask for the password.
    let deadline = Instant::now() + Duration::from_secs(10);
    let received = loop {
        match pipe::fetch_password() {
            Ok(secret) => break secret,
            Err(error) => {
                assert!(
                    Instant::now() < deadline,
                    "the pipe did not answer: {error}"
                );
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    };
    let served = join(server);
    assert!(
        served.is_ok(),
        "the server should serve the request: {served:?}"
    );
    assert_eq!(
        received.expose(),
        stored,
        "the password must arrive unchanged"
    );
    let shown = format!("{received:?}");
    assert!(
        !shown.contains(&stored),
        "the password must never appear in Debug output"
    );
}

#[test]
fn a_session_end_ends_a_program_of_the_account_that_is_still_running() {
    let _pipe = lock_pipe();
    use pks_sandbox::windows::launch::{self, Launch};
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let secret = match account::stored_password(SANDBOX_ACCOUNT) {
        Ok(Some(value)) => value,
        Ok(None) => panic!("no password is stored for {SANDBOX_ACCOUNT}"),
        Err(error) => panic!("read the stored password: {error}"),
    };
    let program = PathBuf::from(r"C:\Windows\System32\PING.EXE");
    let args = vec!["-n".to_owned(), "120".to_owned(), "127.0.0.1".to_owned()];
    let running = launch::start(&Launch {
        account: SANDBOX_ACCOUNT,
        password: &secret,
        program: &program,
        args: &args,
        directory: Path::new(r"C:\Windows\System32"),
        env: &[],
    })
    .unwrap_or_else(|e| panic!("start ping as {SANDBOX_ACCOUNT}: {e}"));
    assert_eq!(
        running.wait(1_000).unwrap_or_else(|e| panic!("wait: {e}")),
        None,
        "the program must be running before the session ends"
    );

    let log = GrantLog::new(log_file());
    let owner = account::current_user_sid().expect("read the owner SID");
    let mut session = pipe::Session::new();
    let reply = pipe::handle(Request::SessionEnd, &log, &owner, &mut session);
    let removed = pipe::parse_session_end_reply(&reply)
        .unwrap_or_else(|text| panic!("the cleanup must succeed, the reply was {text}"));
    assert!(
        removed.iter().any(|item| item.contains("PING.EXE")),
        "the reply must name the program that was ended, got {removed:?}"
    );
    assert_eq!(
        running.wait(10_000).unwrap_or_else(|e| panic!("wait: {e}")),
        Some(1),
        "the session end must end the program (exit code 1 is the cleanup's)"
    );
}

#[test]
fn requests_sent_one_after_another_all_get_an_answer() {
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let _pipe = lock_pipe();
    let owner_sid = account::current_user_sid().expect("read the owner SID");
    let log = GrantLog::new(log_file());
    // The service makes a new pipe instance after each request. A client that sends the
    // next request at once must still get through, with no retry of its own.
    let server = std::thread::spawn(move || {
        let mut session = pipe::Session::new();
        (0..3)
            .map(|_| pipe::serve_one(&owner_sid, &log, &mut session).is_ok())
            .collect::<Vec<_>>()
    });
    let mut replies = Vec::new();
    for _ in 0..3 {
        match pipe::send("PASSWORD") {
            Ok(reply) => replies.push(reply.starts_with("PASSWORD ")),
            Err(error) => panic!("a back-to-back request failed: {error}"),
        }
    }
    assert_eq!(replies, vec![true, true, true]);
    assert_eq!(join(server), vec![true, true, true]);
}

#[test]
fn a_session_whose_host_has_gone_is_replaced_by_the_next_one() {
    let _pipe = lock_pipe();
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let log = GrantLog::new(log_file());
    let owner = account::current_user_sid().expect("read the owner SID");
    // A host that started and exited: its process id is no longer running.
    let mut gone = std::process::Command::new("cmd.exe")
        .args(["/c", "exit"])
        .spawn()
        .expect("start a short process");
    let gone_pid = gone.id();
    let _ = gone.wait();
    let mut session = pipe::Session::new();
    assert_eq!(
        pipe::handle(
            Request::SessionStart { host_pid: gone_pid },
            &log,
            &owner,
            &mut session
        ),
        "OK"
    );
    // The host is gone, so the next start replaces the stale session instead of refusing.
    let me = std::process::id();
    assert_eq!(
        pipe::handle(
            Request::SessionStart { host_pid: me },
            &log,
            &owner,
            &mut session
        ),
        "OK",
        "a stale session must not block the next one"
    );
    let reply = pipe::handle(Request::SessionEnd, &log, &owner, &mut session);
    assert!(
        pipe::parse_session_end_reply(&reply).is_ok(),
        "a session end must succeed, the reply was {reply}"
    );
}
