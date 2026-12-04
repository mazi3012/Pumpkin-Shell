//! Loopback listeners that the sandbox account opened (Phase 17e.2, PRD FR-PUB).
//!
//! The service asks Windows for the TCP listeners and their owning processes, keeps the ones
//! that belong to the sandbox account, and reports the ports that appeared since the last
//! look. Each new port is then blocked for other accounts (`network::block_port`), so nothing
//! but the sandbox can connect to it until the user approves it. The service runs the check
//! on a short interval (see DECISIONS 2026-12-04 for the measured gap).

use std::collections::{BTreeSet, HashMap};

use ::windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use ::windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, TCP_TABLE_OWNER_PID_LISTENER,
};
use ::windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use super::network::CALLBACK_PORT;
use super::processes::pid_runs_as;

/// The state value that Windows uses for a listening socket (MIB_TCP_STATE_LISTEN).
const STATE_LISTEN: u32 = 2;
/// Size of one IPv4 row of the owner table: state, local address, local port, remote address,
/// remote port, owning process ID. Six 32-bit fields.
const ROW_V4: usize = 24;
/// Size of one IPv6 row: two 16-byte addresses and four more 32-bit fields.
const ROW_V6: usize = 56;

/// Why the listeners could not be read.
#[derive(Debug, thiserror::Error)]
pub enum ListenerError {
    /// A Windows call returned an error code.
    #[error("{context} failed with Windows error {code}")]
    Api {
        /// The call that failed.
        context: &'static str,
        /// The Windows error code.
        code: u32,
    },
}

/// One listening socket: the process that owns it, and its local port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Listener {
    pid: u32,
    port: u16,
}

/// The loopback and other listeners of the sandbox account, as ports, sorted, without
/// repeats. IPv4 and IPv6 are both read.
///
/// # Errors
/// Fails when Windows does not return the TCP table.
pub fn sandbox_listeners(account_sid: &[u8]) -> Result<Vec<u16>, ListenerError> {
    let mut listeners = table_v4()?;
    listeners.extend(table_v6()?);
    let mut owned: HashMap<u32, bool> = HashMap::new();
    let mut ports = BTreeSet::new();
    for listener in listeners {
        let runs_as_sandbox = *owned
            .entry(listener.pid)
            .or_insert_with(|| pid_runs_as(listener.pid, account_sid));
        if runs_as_sandbox {
            ports.insert(listener.port);
        }
    }
    Ok(ports.into_iter().collect())
}

/// Whether a port may be offered to the user (and blocked until then). The sign-in callback
/// port must stay reachable from the browser, so it is never offered. Ports below 1024 are not
/// offered, as on Linux (PRD FR-PUB).
#[must_use]
pub fn offerable(port: u16) -> bool {
    (1024..=65535).contains(&port) && port != CALLBACK_PORT
}

/// Remembers the sandbox's listening ports between two looks.
#[derive(Debug, Default)]
pub struct PortWatch {
    seen: BTreeSet<u16>,
}

impl PortWatch {
    /// Takes the ports that listen now. Returns the offerable ports that are new since the last
    /// call. A port that stopped listening is forgotten, so a new listener on it counts as new.
    pub fn update(&mut self, listening: &[u16]) -> Vec<u16> {
        let current: BTreeSet<u16> = listening.iter().copied().collect();
        let new = current
            .iter()
            .copied()
            .filter(|port| !self.seen.contains(port) && offerable(*port))
            .collect();
        self.seen = current;
        new
    }
}

fn table_v4() -> Result<Vec<Listener>, ListenerError> {
    let buffer = owner_table(u32::from(AF_INET.0))?;
    Ok(parse_rows(&buffer, ROW_V4, 8, 0, 20))
}

fn table_v6() -> Result<Vec<Listener>, ListenerError> {
    let buffer = owner_table(u32::from(AF_INET6.0))?;
    // The IPv6 row keeps its port at offset 20 and its state at 48 (a 32-bit field each).
    Ok(parse_rows(&buffer, ROW_V6, 20, 48, 52))
}

/// The owner table for one address family, as the bytes Windows wrote.
fn owner_table(family: u32) -> Result<Vec<u8>, ListenerError> {
    let class = TCP_TABLE_OWNER_PID_LISTENER;
    let mut size = 0u32;
    // SAFETY: a null buffer with a size pointer asks Windows only for the size it needs.
    let first = unsafe { GetExtendedTcpTable(None, &mut size, false, family, class, 0) };
    if first != ERROR_INSUFFICIENT_BUFFER.0 {
        return Err(ListenerError::Api {
            context: "GetExtendedTcpTable",
            code: first,
        });
    }
    let mut buffer = vec![0u8; size as usize];
    // SAFETY: `buffer` is `size` bytes long, the size the first call asked for.
    let code = unsafe {
        GetExtendedTcpTable(
            Some(buffer.as_mut_ptr().cast()),
            &mut size,
            false,
            family,
            class,
            0,
        )
    };
    if code != 0 {
        return Err(ListenerError::Api {
            context: "GetExtendedTcpTable",
            code,
        });
    }
    buffer.truncate(size as usize);
    Ok(buffer)
}

/// The listening rows of an owner table. The table starts with a count of rows. Each row is
/// `row_len` bytes, and the port is in network byte order in the low 16 bits of its field.
fn parse_rows(
    buffer: &[u8],
    row_len: usize,
    port_at: usize,
    state_at: usize,
    pid_at: usize,
) -> Vec<Listener> {
    let count = read_u32(buffer, 0).unwrap_or(0) as usize;
    let mut listeners = Vec::new();
    for index in 0..count {
        let start = 4 + index * row_len;
        let Some(row) = buffer.get(start..start + row_len) else {
            break;
        };
        if read_u32(row, state_at) != Some(STATE_LISTEN) {
            continue;
        }
        let port_field = read_u32(row, port_at).unwrap_or(0);
        let port = u16::from_be((port_field & 0xffff) as u16);
        let pid = read_u32(row, pid_at).unwrap_or(0);
        listeners.push(Listener { pid, port });
    }
    listeners
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let field: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(field))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A table with one IPv4 row, as Windows lays it out: count, then the row fields.
    fn one_v4_row(state: u32, port: u16, pid: u32) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(1u32.to_le_bytes());
        bytes.extend(state.to_le_bytes());
        bytes.extend(0x0100_007fu32.to_le_bytes());
        bytes.extend(u32::from(port.to_be()).to_le_bytes());
        bytes.extend([0u8; 8]);
        bytes.extend(pid.to_le_bytes());
        bytes
    }

    #[test]
    fn a_listening_row_gives_its_port_and_its_process() {
        let rows = parse_rows(&one_v4_row(STATE_LISTEN, 8080, 1234), ROW_V4, 8, 0, 20);
        assert_eq!(
            rows,
            vec![Listener {
                pid: 1234,
                port: 8080
            }]
        );
    }

    #[test]
    fn a_row_that_is_not_listening_is_skipped() {
        let established = one_v4_row(5, 8080, 1234);
        assert!(parse_rows(&established, ROW_V4, 8, 0, 20).is_empty());
    }

    #[test]
    fn only_ports_from_1024_up_and_not_the_callback_port_are_offered() {
        assert!(offerable(8766));
        assert!(offerable(1024));
        assert!(!offerable(1023));
        assert!(!offerable(CALLBACK_PORT));
    }

    #[test]
    fn a_new_port_is_offered_once_and_a_returning_port_counts_as_new_again() {
        let mut watch = PortWatch::default();
        assert_eq!(watch.update(&[8766, 9000]), vec![8766, 9000]);
        assert!(watch.update(&[8766, 9000]).is_empty());
        assert_eq!(watch.update(&[9000, 9100]), vec![9100]);
        // 8766 stopped listening above, so when it listens again it is new.
        assert_eq!(watch.update(&[8766, 9000, 9100]), vec![8766]);
    }

    #[test]
    fn the_callback_port_is_never_offered() {
        let mut watch = PortWatch::default();
        assert!(watch.update(&[CALLBACK_PORT, 80]).is_empty());
    }
}
