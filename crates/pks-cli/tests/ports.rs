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
            |port| {
                if let Ok(mut list) = sink.lock() {
                    list.push((port, started.elapsed()));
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
