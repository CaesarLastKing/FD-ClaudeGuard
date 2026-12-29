//! Application-scoped Windows socket policy. A dynamic session owns the filters
//! for their entire lifetime. The policy cannot cover delegated sockets or DNS,
//! and a session drop removes its filters; callers must account for both.

use std::ffi::c_void;
use std::net::{IpAddr, SocketAddr};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::core::{w, GUID};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::{UuidCreate, RPC_C_AUTHN_WINNT, RPC_S_UUID_LOCAL_ONLY};

const NAME: *mut u16 = w!("FD Claude Guard isolated proxy session").cast_mut();
const IPPROTO_TCP: u8 = 6;

#[derive(Clone, Copy, Debug)]
pub(super) struct WfpError {
    pub(super) operation: &'static str,
    pub(super) code: u32,
}

fn checked(operation: &'static str, code: u32) -> Result<(), WfpError> {
    if code == 0 {
        Ok(())
    } else {
        Err(WfpError { operation, code })
    }
}

pub(super) struct EgressSession {
    handle: HANDLE,
}

impl EgressSession {
    pub(super) fn open() -> Result<Self, WfpError> {
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        session.txnWaitTimeoutInMSec = 1500;
        let mut handle = null_mut();
        checked("engine_open", unsafe {
            FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut handle)
        })?;
        Ok(Self { handle })
    }

    pub(super) fn check_write_access(&self) -> Result<(), WfpError> {
        checked("transaction_begin", unsafe {
            FwpmTransactionBegin0(self.handle, 0)
        })?;
        checked("transaction_abort", unsafe {
            FwpmTransactionAbort0(self.handle)
        })
    }

    // Called by the isolated Windows fixture until application containment is approved.
    // An installed policy is block-only, so it never overrides existing Windows blocks.
    #[allow(dead_code)]
    pub(super) fn restrict_application(
        &self,
        executable: &Path,
        proxy: SocketAddr,
    ) -> Result<(), WfpError> {
        let path: Vec<u16> = executable.as_os_str().encode_wide().chain([0]).collect();
        let mut app_id = null_mut();
        checked("application_id", unsafe {
            FwpmGetAppIdFromFileName0(path.as_ptr(), &mut app_id)
        })?;
        let app_id = ApplicationId(app_id);
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        let uuid_status = unsafe { UuidCreate(&mut sublayer.subLayerKey) };
        if uuid_status != RPC_S_UUID_LOCAL_ONLY {
            checked("sublayer_uuid", uuid_status as u32)?;
        }
        sublayer.displayData.name = NAME;
        sublayer.weight = 0xe000;

        checked("transaction_begin", unsafe {
            FwpmTransactionBegin0(self.handle, 0)
        })?;
        let result = self
            .add_application_policy(&sublayer, &app_id, proxy)
            .and_then(|()| {
                checked("transaction_commit", unsafe {
                    FwpmTransactionCommit0(self.handle)
                })
            });
        if result.is_err() {
            checked("transaction_abort", unsafe {
                FwpmTransactionAbort0(self.handle)
            })?;
        }
        result
    }

    fn add_application_policy(
        &self,
        sublayer: &FWPM_SUBLAYER0,
        app_id: &ApplicationId,
        proxy: SocketAddr,
    ) -> Result<(), WfpError> {
        checked("sublayer_add", unsafe {
            FwpmSubLayerAdd0(self.handle, sublayer, null_mut())
        })?;
        let mut address6 = FWP_BYTE_ARRAY16 {
            byteArray16: [0; 16],
        };
        let (family, other_family, address_type, address_value) = match proxy.ip() {
            IpAddr::V4(ip) => (
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWP_UINT32,
                FWP_CONDITION_VALUE0_0 {
                    uint32: u32::from(ip),
                },
            ),
            IpAddr::V6(ip) => {
                address6.byteArray16 = ip.octets();
                (
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    FWP_BYTE_ARRAY16_TYPE,
                    FWP_CONDITION_VALUE0_0 {
                        byteArray16: &mut address6,
                    },
                )
            }
        };
        let application = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id.0 },
            },
        };
        let key = sublayer.subLayerKey;
        for mismatch in [
            different(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                address_type,
                address_value,
            ),
            different(
                FWPM_CONDITION_IP_REMOTE_PORT,
                FWP_UINT16,
                FWP_CONDITION_VALUE0_0 {
                    uint16: proxy.port(),
                },
            ),
            different(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_UINT8,
                FWP_CONDITION_VALUE0_0 { uint8: IPPROTO_TCP },
            ),
        ] {
            self.add_block(family, key, &mut [application, mismatch])?;
        }
        self.add_block(other_family, key, &mut [application])
    }

    fn add_block(
        &self,
        layer: GUID,
        sublayer: GUID,
        conditions: &mut [FWPM_FILTER_CONDITION0],
    ) -> Result<(), WfpError> {
        let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        filter.displayData.name = NAME;
        filter.layerKey = layer;
        filter.subLayerKey = sublayer;
        filter.weight.r#type = FWP_EMPTY;
        filter.action.r#type = FWP_ACTION_BLOCK;
        filter.numFilterConditions = conditions.len() as u32;
        filter.filterCondition = conditions.as_mut_ptr();
        checked("filter_add", unsafe {
            FwpmFilterAdd0(self.handle, &filter, null_mut(), null_mut())
        })
    }
}

impl Drop for EgressSession {
    fn drop(&mut self) {
        let status = unsafe { FwpmEngineClose0(self.handle) };
        if status != 0 {
            crate::logger::log_swallow("proxy_profile", "wfp_session_close_failed", &status);
        }
    }
}

struct ApplicationId(*mut FWP_BYTE_BLOB);

impl Drop for ApplicationId {
    fn drop(&mut self) {
        let mut allocation = self.0.cast::<c_void>();
        unsafe { FwpmFreeMemory0(&mut allocation) };
    }
}

fn different(
    key: GUID,
    kind: FWP_DATA_TYPE,
    value: FWP_CONDITION_VALUE0_0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: key,
        matchType: FWP_MATCH_NOT_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    }
}
