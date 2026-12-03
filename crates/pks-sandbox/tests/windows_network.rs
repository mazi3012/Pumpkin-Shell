//! Phase 16b, step 16.5: WFP filters for the sandbox account. Each check runs as the
//! real sandbox account (a stored-password logon and impersonation). Each connection
//! is also made as the owner, as a control, so a failure can be blamed on the filters
//! and not on the network. The tests change the firewall, so they need an
//! administrator shell.
#![cfg(windows)]
// Test-only FFI: LogonUserW and ImpersonateLoggedOnUser act as the sandbox account.
#![allow(unsafe_code)]

mod common;

use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::ptr;
use std::time::Duration;

use ::windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
use ::windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use ::windows::Win32::Security::{
    ImpersonateLoggedOnUser, LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, LogonUserW, PSID,
    RevertToSelf,
};
use ::windows::core::{PCWSTR, PWSTR};
use pks_sandbox::windows::account::{self, SANDBOX_ACCOUNT};
use pks_sandbox::windows::network::{self, Engine, MIRROR_PORT, PROXY_PORT};

/// A loopback port nothing else uses. It stands for "every other port".
const OTHER_PORT: u16 = 3131;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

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
    let _ = unsafe { CloseHandle(token) };
    result
}

/// The SID text of a local account, looked up by name with LookupAccountNameW.
fn sid_of_account(name: &str) -> String {
    let sid = account::lookup_account_sid(name)
        .unwrap_or_else(|e| panic!("look up the SID of {name}: {e}"))
        .unwrap_or_else(|| panic!("account {name} does not exist"));
    let mut text = PWSTR(ptr::null_mut());
    // SAFETY: `sid` holds a complete SID from LookupAccountNameW. The text buffer is
    // read as a NUL-terminated string and freed below.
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

fn require_administrator() {
    let elevated = account::is_elevated().unwrap_or_else(|e| panic!("read the token: {e}"));
    assert!(
        elevated,
        "this test changes the firewall: run it from an administrator shell"
    );
}

/// Binds a loopback listener, or panics with the address in the message. The listener
/// accepts nothing: a TCP connect completes from the backlog, which is enough to tell
/// an open route from a blocked one.
fn listen(address: &str) -> TcpListener {
    TcpListener::bind(address).unwrap_or_else(|e| {
        panic!("bind {address} for the test (is another program using it?): {e}")
    })
}

fn tcp(address: SocketAddr) -> std::io::Result<TcpStream> {
    TcpStream::connect_timeout(&address, CONNECT_TIMEOUT)
}

/// Sends one UDP datagram. A `connect` alone is not enough: the filters judged the
/// datagram when it is sent, which is when a DNS query would leave the machine.
fn udp_send(address: SocketAddr) -> std::io::Result<usize> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect(address)?;
    socket.send(b"probe")
}

#[test]
fn the_sandbox_reaches_ipv4_loopback_tcp_but_no_other_destination() {
    let _sandbox = common::SandboxAccount::ensure();
    require_administrator();
    let sid = sid_of_account(SANDBOX_ACCOUNT);

    // The listeners stay open for the whole test.
    let listeners = [
        listen(&format!("127.0.0.1:{PROXY_PORT}")),
        listen(&format!("127.0.0.1:{MIRROR_PORT}")),
        listen(&format!("127.0.0.1:{OTHER_PORT}")),
        listen(&format!("[::1]:{OTHER_PORT}")),
    ];
    assert_eq!(listeners.len(), 4);

    let proxy = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), PROXY_PORT);
    let mirror = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), MIRROR_PORT);
    let other = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), OTHER_PORT);
    let other_v6 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), OTHER_PORT);
    let dns = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53);

    // Controls before any filter: the sandbox reaches the other ports.
    assert!(
        as_sandbox(|| tcp(other).is_ok()),
        "control failed: the sandbox could not reach {other} before the filters"
    );
    assert!(
        as_sandbox(|| tcp(other_v6).is_ok()),
        "control failed: the sandbox could not reach {other_v6} before the filters"
    );
    assert!(
        as_sandbox(|| udp_send(dns).is_ok()),
        "control failed: the sandbox could not send UDP to {dns} before the filters"
    );

    let engine = Engine::open().unwrap_or_else(|e| panic!("open the WFP engine: {e}"));
    network::install(&engine, &sid).unwrap_or_else(|e| panic!("install the filters: {e}"));

    assert!(
        as_sandbox(|| tcp(proxy).is_ok()),
        "the sandbox must reach the proxy port {proxy}"
    );
    assert!(
        as_sandbox(|| tcp(mirror).is_ok()),
        "the sandbox must reach the mirror port {mirror}"
    );
    assert!(
        as_sandbox(|| tcp(other).is_ok()),
        "the sandbox must reach IPv4 loopback port {other} (documented exception, PRD section 11)"
    );
    assert!(
        as_sandbox(|| tcp(other_v6).is_err()),
        "the sandbox must not reach {other_v6} over IPv6"
    );
    // Every UDP probe, so one failure shows which destinations got through.
    let udp_probes = [dns, other];
    let udp_results: Vec<(SocketAddr, bool)> = udp_probes
        .iter()
        .map(|&address| (address, as_sandbox(|| udp_send(address).is_err())))
        .collect();
    assert!(
        udp_results.iter().all(|(_, blocked)| *blocked),
        "the sandbox must not send UDP to loopback (DNS is blocked); (address, blocked): {udp_results:?}"
    );

    // The filters are for the sandbox account only.
    assert!(
        tcp(other).is_ok(),
        "the owner must still reach {other}: the filters must not touch other accounts"
    );

    // Closing the engine removes the dynamic filters, so the sandbox is unblocked again.
    drop(engine);
    assert!(
        as_sandbox(|| tcp(other).is_ok()),
        "closing the WFP session must remove the filters"
    );
}
