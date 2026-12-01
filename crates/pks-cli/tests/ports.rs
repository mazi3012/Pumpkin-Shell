//! Port detection by polling (phase 20.1): a listener that starts is reported
//! within 3 seconds, using the real `/proc` listen table.

#![cfg(target_os = "linux")]

use std::net::TcpListener;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[test]
fn a_new_listener_is_reported_within_three_seconds() {
    // The listener belongs to this process, so its listen table is the one
    // `/proc/<pid>/net/tcp` shows for the process.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let pid = i32::try_from(std::process::id()).expect("pid");

    let stop = Arc::new(AtomicBool::new(false));
    let found = Arc::new(Mutex::new(Vec::new()));
    let started = Instant::now();
    let (flag, sink) = (Arc::clone(&stop), Arc::clone(&found));
    let poller = std::thread::spawn(move || {
        pks_detect::ports::poll(
            || pks_sandbox::linux::notify::listening_ports(pid),
            Duration::from_millis(200),
            &flag,
            |changes| {
                if let Ok(mut list) = sink.lock() {
                    list.extend(changes.opened.iter().map(|port| (*port, started.elapsed())));
                }
            },
        );
    });

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let reported = found
            .lock()
            .map(|list| list.iter().any(|(p, _)| *p == port));
        if reported.unwrap_or(false) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    stop.store(true, Ordering::Relaxed);
    poller.join().expect("poller");

    let list = found.lock().expect("lock").clone();
    let hit = list.iter().find(|(p, _)| *p == port);
    let (_, when) = hit.unwrap_or_else(|| panic!("port {port} not reported: {list:?}"));
    assert!(*when <= Duration::from_secs(3), "reported after {when:?}");
    drop(listener);
}

/// A free loopback port, chosen by binding port 0 and releasing it.
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .map(|addr| addr.port())
        .unwrap_or_else(|error| panic!("no free port: {error}"))
}

#[test]
fn only_a_listener_started_from_a_shell_is_offered() {
    use pks_sandbox::linux::notify::{listening_ports, shell_started_listeners};
    use std::process::{Command, Stdio};

    let from_shell = free_port();
    let direct = free_port();
    let server = |port: u16| {
        format!(
            "import socket,time;s=socket.socket();s.bind(('127.0.0.1',{port}));s.listen();time.sleep(10)"
        )
    };
    // `; true` keeps bash running as the parent, so it is a shell in the tree.
    let mut via_shell = Command::new("bash")
        .arg("-c")
        .arg(format!("python3 -c \"{}\"; true", server(from_shell)))
        .stdin(Stdio::null())
        .spawn()
        .expect("start bash");
    let mut no_shell = Command::new("python3")
        .arg("-c")
        .arg(server(direct))
        .stdin(Stdio::null())
        .spawn()
        .expect("start python3");

    let root = i32::try_from(std::process::id()).expect("pid");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut seen = Vec::new();
    while Instant::now() < deadline {
        seen = shell_started_listeners(root);
        if seen.contains(&from_shell) && listening_ports(root).contains(&direct) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // Both listeners are up, so the direct one's absence is a real result.
    assert!(
        listening_ports(root).contains(&direct),
        "the direct listener did not start"
    );
    let _ = via_shell.kill();
    let _ = no_shell.kill();
    let _ = via_shell.wait();
    let _ = no_shell.wait();
    assert!(seen.contains(&from_shell), "shell port missing: {seen:?}");
    assert!(
        !seen.contains(&direct),
        "a listener with no shell was offered: {seen:?}"
    );
}

/// The sandbox has its own network namespace, while the root process the
/// launcher knows (the outer bwrap) is in the host's. A listener in the inner
/// namespace must still be found. This test caught nothing before, because it
/// ran everything in one namespace; Kiro showed no popup in a real session.
#[test]
fn a_listener_in_its_own_network_namespace_is_offered() {
    use pks_sandbox::linux::notify::shell_started_listeners;
    use std::process::{Command, Stdio};

    let port = free_port();
    let code = format!(
        "import socket,time;s=socket.socket();s.bind(('127.0.0.1',{port}));s.listen();time.sleep(10)"
    );
    // bash is the shell; unshare runs python3 in a new user and network namespace.
    let mut child = Command::new("bash")
        .arg("-c")
        .arg(format!(
            "unshare --user --map-root-user --net python3 -c \"{code}\"; true"
        ))
        .stdin(Stdio::null())
        .spawn()
        .expect("start bash");

    let root = i32::try_from(std::process::id()).expect("pid");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut seen = Vec::new();
    while Instant::now() < deadline && !seen.contains(&port) {
        seen = shell_started_listeners(root);
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(seen.contains(&port), "port {port} not found: {seen:?}");
}
