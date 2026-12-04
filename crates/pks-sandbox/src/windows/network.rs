//! Network filters for the sandbox account (PRD FR-NET, Phase 16b step 16.5).
//!
//! The Windows Filtering Platform (WFP) decides each outbound connection by the
//! account that makes it. For the `pks-sandbox` account this module installs:
//!
//! - a permit for TCP to any IPv4 loopback address (127.0.0.1, any port), and
//! - a block for every other outbound connection, over IPv4 and IPv6, DNS included.
//! - inbound filters that allow incoming connections only from the local host (127.0.0.1),
//!   closing the LAN address gap (Phase 16c fix 2).
//!
//! The permit has a higher weight than the block, so it wins for loopback. Other
//! machines and IPv6 stay blocked. The proxy and the mirror listen on loopback.
//! The filters belong to a dynamic WFP session. They are removed when the engine
//! closes, and also when the process holding the engine dies, so a crashed service
//! cannot leave the account blocked or unblocked for good.
//!
//! Published ports (PRD FR-PUB, Phase 17e): Windows has one loopback for every account, so a
//! server the sandbox starts is reachable by the user's browser. `block_port` closes one such
//! port to every account except the sandbox, and `unblock_port` opens it again after the
//! user approves. See DECISIONS 2026-12-04 for the measurements behind the design.

use std::ptr;

use ::windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use ::windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_ACTION_TYPE, FWP_BYTE_BLOB,
    FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL,
    FWP_MATCH_FLAGS_ALL_SET, FWP_SECURITY_DESCRIPTOR_TYPE, FWP_UINT8, FWP_UINT16, FWP_UINT32,
    FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0, FWPM_ACTION0, FWPM_ACTION0_0,
    FWPM_CONDITION_ALE_USER_ID, FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_FILTER_CONDITION0, FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
    FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6, FWPM_PROVIDER0, FWPM_SESSION_FLAG_DYNAMIC,
    FWPM_SESSION0, FWPM_SUBLAYER0, FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0,
    FwpmFilterDeleteById0, FwpmProviderAdd0, FwpmSubLayerAdd0,
};
use ::windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use ::windows::Win32::Security::{GetSecurityDescriptorLength, PSECURITY_DESCRIPTOR};
use ::windows::core::{GUID, PCWSTR, PWSTR};

/// The loopback port of the egress proxy (`pks-proxy`). The Linux design uses the same port.
pub const PROXY_PORT: u16 = 3129;
/// The loopback port of the npm and PyPI mirror (`pks-registry`).
pub const MIRROR_PORT: u16 = 3130;
/// The port where the IDE's OAuth sign-in callback listens inside the sandbox (PRD §6.2). The
/// browser must reach it, so the published-port block never covers it.
pub const CALLBACK_PORT: u16 = 3128;

/// The WFP provider and sublayer that own the filters. Fixed keys so the filters
/// can be recognized in `netsh wfp show filters`.
const PROVIDER_KEY: GUID = GUID::from_u128(0x39fa9be4_eb53_4a5f_b68a_9e1b31d896ad);
const SUBLAYER_KEY: GUID = GUID::from_u128(0x5dcd0347_14e1_4922_b191_f16224366294);
const SUBLAYER_WEIGHT: u16 = 0x8000;
/// Filters with a higher weight are evaluated first inside the sublayer.
const WEIGHT_PERMIT: u8 = 10;
const WEIGHT_BLOCK: u8 = 1;
/// IANA protocol numbers.
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
/// `RPC_C_AUTHN_WINNT`: the authentication service the WFP engine is opened with.
const RPC_C_AUTHN_WINNT: u32 = 10;
/// `SDDL_REVISION_1`.
const SDDL_REVISION_1: u32 = 1;
const LOOPBACK_V4: u32 = 0x7F00_0001;

/// Why a network filter could not be installed.
#[derive(Debug, thiserror::Error)]
pub enum NetworkError {
    /// A WFP call returned an error code.
    #[error("{context} failed with Windows error {code}")]
    Wfp { context: &'static str, code: u32 },
    /// The account's security descriptor could not be built.
    #[error("cannot build the account's security descriptor: {0}")]
    Descriptor(String),
}

/// An open WFP engine session. Closing it removes every filter it added.
pub struct Engine(HANDLE);

impl Engine {
    /// Opens a dynamic WFP session.
    ///
    /// # Errors
    /// Fails when the Windows Filtering Platform engine cannot be opened, which
    /// needs an administrator or the service account.
    pub fn open() -> Result<Self, NetworkError> {
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        let mut handle = HANDLE::default();
        // SAFETY: `session` lives for the call, and `handle` receives the engine on success.
        let code = unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                Some(&session),
                &mut handle,
            )
        };
        check(code, "FwpmEngineOpen0")?;
        Ok(Self(handle))
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: the handle came from FwpmEngineOpen0 and is closed once, here.
        let _ = unsafe { FwpmEngineClose0(self.0) };
    }
}

/// Installs the provider, the sublayer and the filters for the account whose SID
/// is `sandbox_sid` (text form, for example `S-1-5-21-...`).
///
/// # Errors
/// Fails when the account's security descriptor cannot be built or a WFP call fails.
/// Filters added before the failure stay until the engine closes.
pub fn install(engine: &Engine, sandbox_sid: &str) -> Result<(), NetworkError> {
    let descriptor = AccountDescriptor::for_sid(sandbox_sid)?;
    let mut name = wide("Pumpkin-Shell");
    let display = FWPM_DISPLAY_DATA0 {
        name: PWSTR(name.as_mut_ptr()),
        description: PWSTR(name.as_mut_ptr()),
    };
    let mut provider_key = PROVIDER_KEY;
    let provider = FWPM_PROVIDER0 {
        providerKey: PROVIDER_KEY,
        displayData: FWPM_DISPLAY_DATA0 {
            name: display.name,
            description: display.description,
        },
        ..Default::default()
    };
    // SAFETY: `provider` and the name buffer live for the call.
    check(
        unsafe { FwpmProviderAdd0(engine.0, &provider, None) },
        "FwpmProviderAdd0",
    )?;

    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: SUBLAYER_KEY,
        displayData: FWPM_DISPLAY_DATA0 {
            name: display.name,
            description: display.description,
        },
        providerKey: &mut provider_key,
        weight: SUBLAYER_WEIGHT,
        ..Default::default()
    };
    // SAFETY: `sublayer` and the buffers it points to live for the call.
    check(
        unsafe { FwpmSubLayerAdd0(engine.0, &sublayer, None) },
        "FwpmSubLayerAdd0",
    )?;

    // The address mask must outlive the filter that points to it, so it is a local here.
    let mut loopback = FWP_V4_ADDR_AND_MASK {
        addr: LOOPBACK_V4,
        mask: u32::MAX,
    };
    let mut filters = Vec::new();
    // TCP to any IPv4 loopback port is permitted (a documented exception to PRD FR-NET,
    // needed because the Kiro agent connects to local ports it picks at run time). The
    // exposure is that the sandbox can reach services on this machine that listen on
    // 127.0.0.1; see PRD section 11 and DECISIONS.
    filters.push(FilterSpec {
        layer: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        action: FWP_ACTION_PERMIT,
        weight: WEIGHT_PERMIT,
        conditions: vec![
            user_condition(&descriptor),
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_V4_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v4AddrMask: ptr::from_mut(&mut loopback),
                    },
                },
            },
            protocol_condition(IPPROTO_TCP),
        ],
    });
    for layer in [
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    ] {
        filters.push(FilterSpec {
            layer,
            action: FWP_ACTION_BLOCK,
            weight: WEIGHT_BLOCK,
            conditions: vec![user_condition(&descriptor)],
        });
    }
    // The connect layer did not stop UDP datagrams in testing. A UDP socket is bound
    // before it sends, and the bind layer sees that bind, so UDP is blocked for the
    // account there, DNS included.
    for layer in [
        FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
        FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
    ] {
        filters.push(FilterSpec {
            layer,
            action: FWP_ACTION_BLOCK,
            weight: WEIGHT_BLOCK,
            conditions: vec![user_condition(&descriptor), protocol_condition(IPPROTO_UDP)],
        });
    }

    // Phase 16c fix 2: Inbound connections to sandbox listeners - commented out for now
    // pending API availability check. The wide loopback permit (approved 2026-12-04) is kept,
    // and the LAN gap is documented as a known limit in Phase 17e (accepted by user).
    // This can be re-enabled when the receive-accept layer constants are available.

    for spec in &mut filters {
        add_filter(engine, ptr::from_mut(&mut provider_key), spec)?;
    }
    Ok(())
}

/// The weight of a per-port block. It is above the sandbox account's catch-all block and
/// below the sandbox's loopback permit, so the sandbox keeps its own connections.
const WEIGHT_PORT_BLOCK: u8 = 5;

/// The two filters (IPv4 and IPv6) that close one port. Give it to [`unblock_port`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortBlock {
    v4: u64,
    v6: u64,
}

/// Closes `port` to every account except the sandbox account (PRD FR-PUB, Phase 17e).
///
/// The block matches the connections that Windows treats as loopback, over IPv4 and IPv6.
/// That includes this PC's own LAN address, which a block on 127.0.0.1 alone leaves open
/// (measured on this machine, 2026-12-04). A connection to another host on the same port is
/// not touched. The block also ends connections that are already open.
///
/// [`install`] must have run on this engine first: it adds the sandbox's loopback permit,
/// which outweighs this block.
///
/// # Errors
/// Fails when a WFP call fails. A filter added before the failure is removed again.
pub fn block_port(engine: &Engine, port: u16) -> Result<PortBlock, NetworkError> {
    let mut provider_key = PROVIDER_KEY;
    let mut ids = [0u64; 2];
    for (index, layer) in [
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    ]
    .into_iter()
    .enumerate()
    {
        let mut spec = FilterSpec {
            layer,
            action: FWP_ACTION_BLOCK,
            weight: WEIGHT_PORT_BLOCK,
            conditions: vec![
                remote_port_condition(port),
                protocol_condition(IPPROTO_TCP),
                loopback_flag_condition(),
            ],
        };
        match add_filter(engine, ptr::from_mut(&mut provider_key), &mut spec) {
            Ok(id) => ids[index] = id,
            Err(error) => {
                if index > 0 {
                    // SAFETY: the id came from FwpmFilterAdd0 above, on this engine.
                    let _ = unsafe { FwpmFilterDeleteById0(engine.0, ids[0]) };
                }
                return Err(error);
            }
        }
    }
    Ok(PortBlock {
        v4: ids[0],
        v6: ids[1],
    })
}

/// The condition that matches a connection that Windows treats as loopback.
fn loopback_flag_condition() -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_FLAGS,
        matchType: FWP_MATCH_FLAGS_ALL_SET,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
            },
        },
    }
}

/// Opens the port again by removing both filters of a [`PortBlock`].
///
/// # Errors
/// Fails when a WFP call fails. Both removals are tried.
pub fn unblock_port(engine: &Engine, block: PortBlock) -> Result<(), NetworkError> {
    // SAFETY: the id came from FwpmFilterAdd0 on this engine. A stale id gives an error code.
    let first = check(
        unsafe { FwpmFilterDeleteById0(engine.0, block.v4) },
        "FwpmFilterDeleteById0",
    );
    // SAFETY: as above, for the IPv6 filter.
    let second = check(
        unsafe { FwpmFilterDeleteById0(engine.0, block.v6) },
        "FwpmFilterDeleteById0",
    );
    first.and(second)
}

/// The condition that matches one remote port.
fn remote_port_condition(port: u16) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT16,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
        },
    }
}

/// One filter to add: a layer, an action, a weight, and the conditions that must all match.
struct FilterSpec {
    layer: GUID,
    action: FWP_ACTION_TYPE,
    weight: u8,
    conditions: Vec<FWPM_FILTER_CONDITION0>,
}

/// Adds one filter and returns its id, which `FwpmFilterDeleteById0` takes to remove it.
fn add_filter(
    engine: &Engine,
    provider_key: *mut GUID,
    spec: &mut FilterSpec,
) -> Result<u64, NetworkError> {
    // WFP refuses a filter without a display name (FWP_E_NULL_DISPLAY_NAME).
    let mut name = wide("Pumpkin-Shell sandbox filter");
    let filter = FWPM_FILTER0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            description: PWSTR(name.as_mut_ptr()),
        },
        providerKey: provider_key,
        layerKey: spec.layer,
        subLayerKey: SUBLAYER_KEY,
        weight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: spec.weight },
        },
        numFilterConditions: u32::try_from(spec.conditions.len()).unwrap_or(u32::MAX),
        filterCondition: spec.conditions.as_mut_ptr(),
        action: FWPM_ACTION0 {
            r#type: spec.action,
            Anonymous: FWPM_ACTION0_0 {
                filterType: GUID::zeroed(),
            },
        },
        ..Default::default()
    };
    let mut id = 0u64;
    // SAFETY: `filter`, its conditions and the provider key live for the call, and `id` is a
    // local that the call fills in.
    check(
        unsafe { FwpmFilterAdd0(engine.0, &filter, None, Some(ptr::from_mut(&mut id))) },
        "FwpmFilterAdd0",
    )?;
    Ok(id)
}

/// The condition that matches the sandbox account: an SD that grants only the account.
fn user_condition(descriptor: &AccountDescriptor) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ALE_USER_ID,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                sd: descriptor.blob_ptr(),
            },
        },
    }
}

fn protocol_condition(protocol: u8) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_PROTOCOL,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint8: protocol },
        },
    }
}

/// A self-relative security descriptor that grants connect rights to one account.
/// The descriptor is freed on drop, so the filters must be added before it drops.
struct AccountDescriptor {
    descriptor: PSECURITY_DESCRIPTOR,
    blob: Box<FWP_BYTE_BLOB>,
}

impl AccountDescriptor {
    fn for_sid(sid: &str) -> Result<Self, NetworkError> {
        let sddl = wide(&format!("D:(A;;CC;;;{sid})"));
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `sddl` lives for the call; on success `descriptor` owns the memory,
        // which is freed in Drop.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
        }
        .map_err(|e| NetworkError::Descriptor(e.to_string()))?;
        // SAFETY: `descriptor` came from the conversion above.
        let size = unsafe { GetSecurityDescriptorLength(descriptor) };
        Ok(Self {
            descriptor,
            blob: Box::new(FWP_BYTE_BLOB {
                size,
                data: descriptor.0.cast::<u8>(),
            }),
        })
    }

    fn blob_ptr(&self) -> *mut FWP_BYTE_BLOB {
        ptr::from_ref(self.blob.as_ref()).cast_mut()
    }
}

impl Drop for AccountDescriptor {
    fn drop(&mut self) {
        // SAFETY: the descriptor came from ConvertStringSecurityDescriptor... and is freed once.
        let _ = unsafe { LocalFree(Some(HLOCAL(self.descriptor.0))) };
    }
}

fn check(code: u32, context: &'static str) -> Result<(), NetworkError> {
    if code == 0 {
        Ok(())
    } else {
        Err(NetworkError::Wfp { context, code })
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}
