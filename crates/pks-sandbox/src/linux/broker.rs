//! The host side of the brokers (PRD §6.1, Phase 12). The sandbox asks for an
//! action, and the host decides whether to perform it.
//!
//! Wire format: one request line per connection, fields separated by tabs.
//! - `open<TAB><url>`
//! - `push<TAB><remote><TAB><branch>`
//!
//! The reply is one line: `ok<TAB><detail>`, `denied<TAB><detail>` or
//! `error<TAB><detail>`. Every field is checked here before anything is
//! shown to the user or passed to a program.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub use crate::broker::{Decision, Handler, Request, parse, respond};

/// Longest request line accepted. A longer line is refused, not cut short.
const MAX_LINE: u64 = 4096;

/// Serves requests on `listener` until `stop` is set. Requests are handled one
/// at a time, because each may wait for the user.
///
/// # Errors
/// Fails when the listener cannot be set up.
pub fn serve(
    listener: UnixListener,
    handler: Arc<dyn Handler + Send + Sync>,
    stop: Arc<AtomicBool>,
) -> std::io::Result<()> {
    listener.set_nonblocking(true)?;
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = answer(stream, handler.as_ref());
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn answer(mut stream: UnixStream, handler: &dyn Handler) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut line = String::new();
    let read = BufReader::new(stream.try_clone()?.take(MAX_LINE + 1)).read_line(&mut line)?;
    let reply = if read as u64 > MAX_LINE {
        "error\tthe request is too long".to_owned()
    } else {
        respond(line.trim_end_matches(['\r', '\n']), handler)
    };
    stream.write_all(reply.as_bytes())?;
    stream.write_all(b"\n")
}

/// Sends one request line from inside the sandbox and returns the reply line.
/// The host may take a while to answer (the user is asked), so the wait is
/// long.
///
/// # Errors
/// Fails when the broker socket cannot be reached or no reply comes.
pub fn request(socket: &std::path::Path, line: &str) -> Result<String, String> {
    let mut stream =
        UnixStream::connect(socket).map_err(|e| format!("the broker is not reachable: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(300)))
        .map_err(|e| format!("cannot set a timeout: {e}"))?;
    stream
        .write_all(format!("{line}\n").as_bytes())
        .map_err(|e| format!("cannot send the request: {e}"))?;
    let mut reply = String::new();
    BufReader::new(stream)
        .read_line(&mut reply)
        .map_err(|e| format!("no reply from the broker: {e}"))?;
    Ok(reply.trim_end_matches(['\r', '\n']).to_owned())
}

/// Host side of the callback relay (Phase 12, OAuth sign-in). Each connection
/// to the host's loopback port is passed to the in-sandbox agent's socket, and
/// from there to the IDE's own listener on the same port.
///
/// # Errors
/// Fails when the listener cannot be set up.
pub fn callback_host(
    listener: std::net::TcpListener,
    agent_socket: std::path::PathBuf,
    stop: Arc<AtomicBool>,
) -> std::io::Result<()> {
    listener.set_nonblocking(true)?;
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((tcp, _)) => {
                let _ = tcp.set_nonblocking(false);
                // A connection the agent refuses is dropped; the sign-in then
                // fails visibly in the browser, not silently.
                if let Ok(unix) = UnixStream::connect(&agent_socket) {
                    std::thread::spawn(move || crate::linux::relay::pipe(tcp, unix));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// The in-sandbox side of the callback relay. Listens on `socket` (in the
/// shared broker directory) and passes each connection to `target`, the IDE's
/// listener inside the sandbox. Runs until the sandbox ends.
///
/// # Errors
/// Fails when the socket cannot be created.
pub fn sandbox_callback(
    socket: &std::path::Path,
    target: std::net::SocketAddr,
) -> std::io::Result<()> {
    // A socket left by an earlier run is replaced.
    let _ = std::fs::remove_file(socket);
    let listener = UnixListener::bind(socket)?;
    for stream in listener.incoming() {
        let Ok(unix) = stream else { continue };
        std::thread::spawn(move || {
            // The IDE may not be listening yet; the host then sees the
            // connection close.
            if let Ok(tcp) = std::net::TcpStream::connect(target) {
                crate::linux::relay::pipe(tcp, unix);
            }
        });
    }
    Ok(())
}

/// Host side of port publishing (PRD FR-PUB). Each connection to the host
/// port is passed to the in-sandbox agent, with the port as its first line.
///
/// # Errors
/// Fails when the listener stops accepting.
pub fn publish_host(
    listener: std::net::TcpListener,
    agent_socket: std::path::PathBuf,
    port: u16,
    stop: Arc<AtomicBool>,
) -> std::io::Result<()> {
    listener.set_nonblocking(true)?;
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((tcp, _)) => {
                let _ = tcp.set_nonblocking(false);
                // The agent is not up, or refuses: the browser sees the close.
                if let Ok(mut unix) = UnixStream::connect(&agent_socket)
                    && unix.write_all(format!("{port}\n").as_bytes()).is_ok()
                {
                    std::thread::spawn(move || crate::linux::relay::pipe(tcp, unix));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
/// The in-sandbox side of port publishing (PRD FR-PUB). Listens on `socket`.
/// For each connection it reads the port from the first line, then passes the
/// connection to that port on the sandbox's own loopback. Only the host writes
/// to this socket, and the host writes only ports the user published.
///
/// # Errors
/// Fails when the socket cannot be created.
pub fn sandbox_publish(socket: &std::path::Path) -> std::io::Result<()> {
    let _ = std::fs::remove_file(socket);
    let listener = UnixListener::bind(socket)?;
    for stream in listener.incoming() {
        let Ok(mut unix) = stream else { continue };
        std::thread::spawn(move || {
            let _ = unix.set_read_timeout(Some(Duration::from_secs(5)));
            let Some(port) = read_port(&mut unix) else {
                return;
            };
            let _ = unix.set_read_timeout(None);
            // Nothing listening on the port: the host sees the close.
            if let Ok(tcp) = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)) {
                crate::linux::relay::pipe(tcp, unix);
            }
        });
    }
    Ok(())
}
/// Reads the port written as the first line: decimal digits, then a newline.
/// `None` for anything else, including port 0 and text too long for a port.
#[must_use]
pub fn read_port(stream: &mut UnixStream) -> Option<u16> {
    let mut line = Vec::with_capacity(6);
    let mut byte = [0u8; 1];
    loop {
        if stream.read(&mut byte).ok()? == 0 {
            return None;
        }
        if byte[0] == b'\n' {
            break;
        }
        if line.len() >= 5 {
            return None;
        }
        line.push(byte[0]);
    }
    let port: u16 = std::str::from_utf8(&line).ok()?.parse().ok()?;
    (port != 0).then_some(port)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_port_accepts_a_port_and_refuses_anything_else() {
        for (text, expected) in [
            ("3000\n", Some(3000)),
            ("0\n", None),
            ("70000\n", None),
            ("abc\n", None),
            ("3000", None),
        ] {
            let (mut sender, mut receiver) = UnixStream::pair().expect("a socket pair");
            sender.write_all(text.as_bytes()).expect("write");
            drop(sender);
            assert_eq!(read_port(&mut receiver), expected, "{text:?}");
        }
    }

    /// A TCP server on loopback that echoes what it reads.
    fn echo_server() -> std::io::Result<u16> {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut stream = stream;
                    let mut buffer = [0u8; 64];
                    while let Ok(n) = stream.read(&mut buffer) {
                        if n == 0 || stream.write_all(&buffer[..n]).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        Ok(port)
    }

    #[test]
    fn a_published_port_reaches_the_sandbox_server_and_back() -> std::io::Result<()> {
        let app_port = echo_server()?;
        let dir = tempfile::tempdir()?;
        let socket = dir.path().join("publish.sock");
        let agent_socket = socket.clone();
        std::thread::spawn(move || {
            let _ = sandbox_publish(&agent_socket);
        });
        while !socket.exists() {
            std::thread::sleep(Duration::from_millis(10));
        }
        let host = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let host_port = host.local_addr()?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        std::thread::spawn(move || {
            let _ = publish_host(host, socket, app_port, flag);
        });
        let mut browser = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, host_port))?;
        browser.set_read_timeout(Some(Duration::from_secs(5)))?;
        browser.write_all(b"hello")?;
        let mut reply = [0u8; 5];
        browser.read_exact(&mut reply)?;
        stop.store(true, Ordering::Relaxed);
        assert_eq!(&reply, b"hello");
        Ok(())
    }

    #[test]
    fn a_published_port_with_nothing_listening_closes_instead_of_hanging() -> std::io::Result<()> {
        // Bind and drop a listener to get a port that is free now.
        let closed = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?
            .local_addr()?
            .port();
        let dir = tempfile::tempdir()?;
        let socket = dir.path().join("publish.sock");
        let agent_socket = socket.clone();
        std::thread::spawn(move || {
            let _ = sandbox_publish(&agent_socket);
        });
        while !socket.exists() {
            std::thread::sleep(Duration::from_millis(10));
        }
        let host = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let host_port = host.local_addr()?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        std::thread::spawn(move || {
            let _ = publish_host(host, socket, closed, flag);
        });
        let mut browser = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, host_port))?;
        browser.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut buffer = [0u8; 8];
        let read = browser.read(&mut buffer)?;
        stop.store(true, Ordering::Relaxed);
        assert_eq!(read, 0, "the browser sees the connection close");
        Ok(())
    }

    #[test]
    fn requests_travel_over_a_unix_socket() -> std::io::Result<()> {
        use std::io::{BufRead, BufReader};
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("broker.sock");
        let listener = UnixListener::bind(&path)?;
        let stop = Arc::new(AtomicBool::new(false));
        let handler: Arc<dyn Handler + Send + Sync> = Arc::new(FakeSync);
        let flag = Arc::clone(&stop);
        let server = std::thread::spawn(move || serve(listener, handler, flag));

        let mut client = UnixStream::connect(&path)?;
        client.write_all(b"open\thttps://a.example/\n")?;
        let mut reply = String::new();
        BufReader::new(&client).read_line(&mut reply)?;
        assert_eq!(reply.trim_end(), "ok\tdone");

        stop.store(true, Ordering::Relaxed);
        let _ = server.join();
        Ok(())
    }

    /// `Fake` without interior mutability, so it can be shared across threads.
    struct FakeSync;
    impl Handler for FakeSync {
        fn approve(&self, _: &Request) -> Decision {
            Decision::Allow
        }
        fn copy_url(&self, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn warn(&self, _: &str) {}
        fn open_url(&self, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn push(&self, _: &str, _: &str) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn an_overlong_line_is_refused() -> std::io::Result<()> {
        use std::io::{BufRead, BufReader};
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("broker.sock");
        let listener = UnixListener::bind(&path)?;
        let stop = Arc::new(AtomicBool::new(false));
        let handler: Arc<dyn Handler + Send + Sync> = Arc::new(FakeSync);
        let flag = Arc::clone(&stop);
        let server = std::thread::spawn(move || serve(listener, handler, flag));

        let mut client = UnixStream::connect(&path)?;
        let long = format!("open\thttps://a.example/{}\n", "x".repeat(8000));
        // The server may close before the whole line is sent; the reply is
        // what matters.
        let _ = client.write_all(long.as_bytes());
        let mut reply = String::new();
        BufReader::new(&client).read_line(&mut reply)?;
        assert!(reply.starts_with("error"), "{reply}");

        stop.store(true, Ordering::Relaxed);
        let _ = server.join();
        Ok(())
    }
}
