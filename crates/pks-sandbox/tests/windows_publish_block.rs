//! Phase 17e: closing one port with a per-port WFP block (PRD FR-PUB). The servers run as
//! the real sandbox account (impersonation). The test changes the firewall, so it needs an
//! administrator shell and no running `kiro` session (the filters would clash).
//!
//! It tries three block scopes on the same servers and prints what each one does with
//! `--nocapture`. The scopes differ in which connections they catch: 127.0.0.1 and `::1`
//! only, everything Windows treats as loopback, or any address. The assertions are the
//! properties every scope must have, plus: at least one scope closes this PC's own LAN
//! address, which a block written for 127.0.0.1 does not.
#![cfg(windows)]
// Test-only FFI: LogonUserW and ImpersonateLoggedOnUser act as the sandbox account.
#![allow(unsafe_code)]
// The measurements are printed to stderr.
#![allow(clippy::print_stderr)]

mod common;

use std::ffi::c_void;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

use ::windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
use ::windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use ::windows::Win32::Security::{
    ImpersonateLoggedOnUser, LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, LogonUserW, PSID,
    RevertToSelf,
};
use ::windows::core::{PCWSTR, PWSTR};
use pks_sandbox::windows::account::{self, SANDBOX_ACCOUNT};
use pks_sandbox::windows::network::{self, Engine};

const WAIT: Duration = Duration::from_secs(3);

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Runs `action` as the sandbox account, on this thread.
fn as_sandbox<T>(action: impl FnOnce() -> T) -> T {
    let password = match account::stored_password(SANDBOX_ACCOUNT) {
        Ok(Some(value)) => value,
        Ok(None) => panic!("no stored password for {SANDBOX_ACCOUNT}: install the account first"),
        Err(error) => panic!("read the stored password: {error}"),
    };
    let user = wide(SANDBOX_ACCOUNT);
    let domain = wide(".");
    let secret = wide(&password);
    let mut token = HANDLE::default();
    // SAFETY: the buffers live for the calls, and the token is closed below.
    unsafe {
        LogonUserW(
            PCWSTR(user.as_ptr()),
            PCWSTR(domain.as_ptr()),
            PCWSTR(secret.as_ptr()),
            LOGON32_LOGON_NETWORK,
            LOGON32_PROVIDER_DEFAULT,
            &mut token,
        )
    }
    .unwrap_or_else(|error| panic!("log on as {SANDBOX_ACCOUNT}: {error}"));
    // SAFETY: the token came from LogonUserW.
    unsafe { ImpersonateLoggedOnUser(token) }
        .unwrap_or_else(|error| panic!("impersonate {SANDBOX_ACCOUNT}: {error}"));
    let result = action();
    // SAFETY: reverting the impersonation of this thread, then closing the token.
    let _ = unsafe { RevertToSelf() };
    // SAFETY: the token was opened above and is closed once.
    let _ = unsafe { CloseHandle(token) };
    result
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

/// Answers each accepted connection with `OK`, then answers every byte it receives with `OK`.
/// The listener keeps the owner it had when it was created.
fn serve(listener: TcpListener) {
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                if stream.write_all(b"OK").is_err() {
                    return;
                }
                let mut byte = [0u8; 1];
                while stream.read(&mut byte).is_ok_and(|n| n > 0) {
                    if stream.write_all(b"OK").is_err() {
                        break;
                    }
                }
            });
        }
    });
}

/// Whether a new connection gets the `OK` greeting. A blocked connection fails or times out.
fn reached(addr: SocketAddr) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, WAIT) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(WAIT));
    let mut buf = [0u8; 2];
    stream.read_exact(&mut buf).is_ok() && &buf == b"OK"
}

/// Opens a connection and keeps it, after reading the greeting.
fn open_held(addr: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect_timeout(&addr, WAIT)
        .unwrap_or_else(|e| panic!("open a held connection to {addr}: {e}"));
    let _ = stream.set_read_timeout(Some(WAIT));
    let mut greeting = [0u8; 2];
    stream
        .read_exact(&mut greeting)
        .unwrap_or_else(|e| panic!("read the greeting from {addr}: {e}"));
    stream
}

/// Sends one byte on an open connection and reports whether the server still answers.
fn still_answers(stream: &mut TcpStream) -> bool {
    let _ = stream.set_read_timeout(Some(WAIT));
    let mut buf = [0u8; 2];
    stream.write_all(b"x").is_ok() && stream.read_exact(&mut buf).is_ok() && &buf == b"OK"
}

/// This PC's IPv4 address on its default route, or `None` without a route. A UDP `connect`
/// only picks the route, so no packet is sent.
fn lan_address() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

fn port_of(listener: &TcpListener) -> u16 {
    listener
        .local_addr()
        .unwrap_or_else(|e| panic!("the listener address: {e}"))
        .port()
}

/// Whether a connection to an address outside this PC, on `port`, is refused by a block (the
/// error is "permission denied") and not by the network (timeout or unreachable). The
/// address is in the documentation range 192.0.2.0/24, which no network routes.
fn outside_address_blocked(port: u16) -> bool {
    let outside = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), port));
    matches!(
        TcpStream::connect_timeout(&outside, Duration::from_secs(1)),
        Err(error) if error.kind() == ErrorKind::PermissionDenied
    )
}

#[test]
fn a_closed_port_stops_the_user_and_leaves_the_sandbox() {
    let _sandbox = common::SandboxAccount::ensure();
    let elevated = account::is_elevated().unwrap_or_else(|e| panic!("read the token: {e}"));
    assert!(elevated, "run this test from an administrator shell");

    let sandbox_sid = sid_of_account(SANDBOX_ACCOUNT);
    let engine = Engine::open().unwrap_or_else(|e| panic!("open the WFP engine: {e}"));
    network::install(&engine, &sandbox_sid)
        .unwrap_or_else(|e| panic!("install the sandbox filters: {e}"));

    // Servers opened by the sandbox account: on 127.0.0.1, on every IPv4 address, on ::1.
    let local = as_sandbox(|| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))
        .unwrap_or_else(|e| panic!("the sandbox opens a listener: {e}"));
    let local_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port_of(&local)));
    serve(local);
    let every = as_sandbox(|| TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)))
        .unwrap_or_else(|e| panic!("the sandbox opens a listener on every address: {e}"));
    let every_port = port_of(&every);
    serve(every);
    // IPv6 may be off on this machine, so this server is optional.
    let six = as_sandbox(|| TcpListener::bind((Ipv6Addr::LOCALHOST, 0))).ok();
    let six_addr = six
        .as_ref()
        .map(|listener| SocketAddr::from((Ipv6Addr::LOCALHOST, port_of(listener))));
    if let Some(listener) = six {
        serve(listener);
    }
    // A server of the user's own, which must stay reachable.
    let own = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap_or_else(|e| panic!("the user opens a listener: {e}"));
    let own_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port_of(&own)));
    serve(own);

    let every_loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, every_port));
    // Without a network route there is no LAN address, and that case is skipped.
    let every_lan = lan_address().map(|ip| SocketAddr::from((ip, every_port)));

    // Before any block: the exposure that a block closes.
    let exposed_local = reached(local_addr);
    let exposed_lan = every_lan.map(reached);
    let exposed_six = six_addr.map(reached);

    // Connections that are open when the block lands.
    let mut held = open_held(local_addr);
    let mut control = open_held(own_addr);

    let mut blocks = Vec::new();
    for port in [local_addr.port(), every_port]
        .into_iter()
        .chain(six_addr.map(|address| address.port()))
    {
        blocks.push(
            network::block_port(&engine, port).unwrap_or_else(|e| panic!("block port {port}: {e}")),
        );
    }

    let user_to_local = reached(local_addr);
    let user_to_every_loopback = reached(every_loopback);
    let user_to_every_lan = every_lan.map(reached);
    let user_to_six = six_addr.map(reached);
    let sandbox_to_local = as_sandbox(|| reached(local_addr));
    let user_to_own = reached(own_addr);
    let held_still_answers = still_answers(&mut held);
    let control_still_answers = still_answers(&mut control);
    let other_hosts_blocked = outside_address_blocked(local_addr.port());

    for block in blocks {
        network::unblock_port(&engine, block)
            .unwrap_or_else(|e| panic!("open the port again: {e}"));
    }
    let reopened = reached(local_addr);

    let outcome = format!(
        "exposed before: local={exposed_local} lan={exposed_lan:?} six={exposed_six:?}; \
         after: user_to_local={user_to_local} user_to_every_loopback={user_to_every_loopback} \
         user_to_every_lan={user_to_every_lan:?} user_to_six={user_to_six:?} \
         sandbox_to_local={sandbox_to_local} user_to_own={user_to_own} \
         held_still_answers={held_still_answers} control_still_answers={control_still_answers} \
         other_hosts_blocked={other_hosts_blocked}; reopened={reopened}"
    );
    eprintln!("MEASURED {outcome}");
    assert!(
        exposed_local
            && exposed_lan != Some(false)
            && exposed_six != Some(false)
            && !user_to_local
            && !user_to_every_loopback
            && user_to_every_lan != Some(true)
            && user_to_six != Some(true)
            && sandbox_to_local
            && user_to_own
            && !held_still_answers
            && control_still_answers
            && !other_hosts_blocked
            && reopened,
        "a closed port must stop the user and leave the sandbox, the user's own server and \
         other hosts alone; got {outcome}"
    );
}
