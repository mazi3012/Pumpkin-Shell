//! The accept loops: serve the proxy on a Unix socket (Linux) or on a loopback TCP port
//! (Windows) until asked to stop.
//!
//! On Linux the sandbox reaches the proxy through a relay to a Unix socket. On Windows
//! there is no relay: the sandbox account connects to `127.0.0.1` directly, and the
//! network filters allow only the proxy and mirror ports for that account.

use std::io;
use std::net::{IpAddr, TcpListener};
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use crate::engine::{Client, Engine};

/// How long a client may take to send its request head.
const CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(50);

/// Accepts connections until `stop` is set. Each connection runs on its own
/// thread. Returns when the flag is seen.
///
/// # Errors
/// Fails if the listener cannot be switched to non-blocking mode.
#[cfg(unix)]
pub fn serve(listener: UnixListener, engine: Arc<Engine>, stop: Arc<AtomicBool>) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    accept_loop(
        &engine,
        &stop,
        || listener.accept().map(|(stream, _)| stream),
        |stream| {
            // The accepted stream must block, with a timeout on the head.
            stream.set_nonblocking(false)?;
            stream.set_read_timeout(Some(CLIENT_READ_TIMEOUT))
        },
    )
}

/// Accepts connections on a loopback TCP listener until `stop` is set. The listener must
/// be bound to a loopback address: the proxy has no other protection, so anything else
/// is refused.
///
/// # Errors
/// Fails if the listener is not on a loopback address, or cannot be switched to
/// non-blocking mode.
pub fn serve_tcp(
    listener: TcpListener,
    engine: Arc<Engine>,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    require_loopback(&listener)?;
    listener.set_nonblocking(true)?;
    accept_loop(
        &engine,
        &stop,
        || listener.accept().map(|(stream, _)| stream),
        |stream| {
            stream.set_nonblocking(false)?;
            stream.set_read_timeout(Some(CLIENT_READ_TIMEOUT))
        },
    )
}

/// Refuses a listener that is reachable from another machine.
fn require_loopback(listener: &TcpListener) -> io::Result<()> {
    match listener.local_addr()?.ip() {
        IpAddr::V4(ip) if ip.is_loopback() => Ok(()),
        IpAddr::V6(ip) if ip.is_loopback() => Ok(()),
        other => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("the proxy listens only on loopback, not on {other}"),
        )),
    }
}

/// The accept loop shared by both listener kinds. `accept` returns the next client,
/// `prepare` makes it blocking with a read timeout; a client that cannot be prepared
/// is dropped.
fn accept_loop<C: Client>(
    engine: &Arc<Engine>,
    stop: &AtomicBool,
    mut accept: impl FnMut() -> io::Result<C>,
    prepare: impl Fn(&C) -> io::Result<()>,
) -> io::Result<()> {
    while !stop.load(Ordering::Relaxed) {
        match accept() {
            Ok(stream) => {
                if prepare(&stream).is_err() {
                    continue;
                }
                let engine = Arc::clone(engine);
                thread::spawn(move || engine.handle(stream));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => thread::sleep(POLL),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Asker, Config, Dialer, Resolver, SystemResolver};
    use pks_core::Finding;
    use pks_core::net::HostPort;
    use pks_core::policy::Mode;
    use std::collections::BTreeSet;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::sync::Mutex;

    struct NoAnswer;
    impl Asker for NoAnswer {
        fn ask(&self, _: &HostPort) -> Option<crate::engine::Answer> {
            None
        }
    }

    struct NeverDial;
    impl Dialer for NeverDial {
        fn dial(&self, _: SocketAddr, _: Duration) -> io::Result<TcpStream> {
            Err(io::Error::other("the test never dials out"))
        }
    }

    fn engine(findings: Arc<Mutex<Vec<Finding>>>) -> Arc<Engine> {
        Arc::new(Engine::new(Config {
            allow: BTreeSet::new(),
            host_ports: BTreeSet::new(),
            mode: Mode::Enforce,
            resolver: Arc::new(SystemResolver) as Arc<dyn Resolver>,
            dialer: Arc::new(NeverDial),
            asker: Arc::new(NoAnswer),
            events: Arc::new(move |finding| {
                if let Ok(mut list) = findings.lock() {
                    list.push(finding);
                }
            }),
            hold: Duration::from_millis(10),
        }))
    }

    #[test]
    fn the_tcp_loop_answers_and_an_unlisted_endpoint_is_refused() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let findings = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let served = engine(Arc::clone(&findings));
        let server = thread::spawn(move || serve_tcp(listener, served, flag));

        let mut client = TcpStream::connect(address)?;
        client.set_read_timeout(Some(Duration::from_secs(10)))?;
        client.write_all(b"CONNECT example.invalid:443 HTTP/1.1\r\n\r\n")?;
        let mut reply = String::new();
        client.read_to_string(&mut reply)?;
        assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");

        stop.store(true, Ordering::Relaxed);
        let ended = server
            .join()
            .map_err(|_| io::Error::other("the server panicked"))?;
        assert!(ended.is_ok(), "{ended:?}");
        Ok(())
    }

    #[test]
    fn the_tcp_loop_refuses_a_listener_that_is_not_on_loopback() -> io::Result<()> {
        let listener = TcpListener::bind("0.0.0.0:0")?;
        let findings = Arc::new(Mutex::new(Vec::new()));
        let result = serve_tcp(listener, engine(findings), Arc::new(AtomicBool::new(true)));
        assert!(
            matches!(&result, Err(e) if e.kind() == io::ErrorKind::PermissionDenied),
            "{result:?}"
        );
        Ok(())
    }
}
