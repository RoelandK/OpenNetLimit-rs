//! Reads the network the PC is on from Windows' Network List Manager: the profile names of the
//! connected networks and the cost of the connection traffic goes out on.

use crate::sys::{self, Guid};
use onl_core::models::NetworkState;
use std::ffi::c_void;
use std::ptr;

const CLSID_NETWORK_LIST_MANAGER: Guid = Guid::new(0xDCB00C01, 0x570F, 0x4A9B, [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B]);
const IID_I_NETWORK_LIST_MANAGER: Guid = Guid::new(0xDCB00000, 0x570F, 0x4A9B, [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B]);
const IID_I_NETWORK_COST_MANAGER: Guid = Guid::new(0xDCB00008, 0x570F, 0x4A9B, [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B]);
const CLSCTX_ALL: u32 = 23;
const COINIT_APARTMENTTHREADED: u32 = 0x2;
const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;
const ENUM_CONNECTED: i32 = 0x1;

const COST_FIXED: u32 = 0x2;
const COST_VARIABLE: u32 = 0x4;
const COST_OVER_DATA_LIMIT: u32 = 0x10000;
const COST_ROAMING: u32 = 0x40000;

const SLOT_RELEASE: usize = 2;
// Dual interfaces inherit IDispatch's four methods after IUnknown.
const SLOT_GET_NETWORKS: usize = 7;
const SLOT_ENUM_NEXT: usize = 8;
const SLOT_NETWORK_GET_NAME: usize = 7;
// INetworkCostManager is a plain IUnknown-based interface.
const SLOT_GET_COST: usize = 3;

struct ComPtr(*mut *const c_void);

impl ComPtr {
    fn as_raw(&self) -> *mut c_void {
        self.0 as *mut c_void
    }

    unsafe fn method<F: Copy>(&self, slot: usize) -> F {
        let vtbl = *self.0 as *const *const c_void;
        let raw = *vtbl.add(slot);
        std::mem::transmute_copy::<*const c_void, F>(&raw)
    }

    unsafe fn call0(&self, slot: usize) -> i32 {
        let f: extern "system" fn(*mut c_void) -> i32 = self.method(slot);
        f(self.as_raw())
    }

    fn release(self) {
        unsafe {
            let _ = self.call0(SLOT_RELEASE);
        }
    }
}

/// Metered as Settings means it: a fixed or variable cost (a data plan, or "Metered connection"
/// turned on for the network), roaming, or past the plan's limit.
pub fn is_metered(cost: u32) -> bool {
    cost & (COST_FIXED | COST_VARIABLE | COST_OVER_DATA_LIMIT | COST_ROAMING) != 0
}

/// The network as Windows has it now. Err when the list can't be read.
pub fn read() -> Result<NetworkState, String> {
    unsafe {
        let hr = sys::CoInitializeEx(ptr::null_mut(), COINIT_APARTMENTTHREADED);
        let uninit = hr == 0 || hr == 1; // S_OK or S_FALSE
        if hr < 0 && hr != RPC_E_CHANGED_MODE {
            return Err(format!("CoInitializeEx failed (0x{:08X})", hr as u32));
        }
        let result = read_inner();
        if uninit {
            sys::CoUninitialize();
        }
        result
    }
}

unsafe fn read_inner() -> Result<NetworkState, String> {
    let mut raw: *mut c_void = ptr::null_mut();
    let hr = sys::CoCreateInstance(
        &CLSID_NETWORK_LIST_MANAGER,
        ptr::null_mut(),
        CLSCTX_ALL,
        &IID_I_NETWORK_LIST_MANAGER,
        &mut raw,
    );
    if hr < 0 || raw.is_null() {
        return Err(format!("NetworkListManager is unavailable (0x{:08X})", hr as u32));
    }
    let manager = ComPtr(raw as *mut *const c_void);
    let cost = get_cost(&manager);
    let names = connected_names(&manager);
    manager.release();
    let names = names?;
    Ok(NetworkState { metered_by_user: None,
        metered: cost.is_some_and(is_metered),
        network_names: names,
    })
}

/// The cost of the connection traffic goes out on, or None when this Windows has no cost manager.
unsafe fn get_cost(manager: &ComPtr) -> Option<u32> {
    let mut raw: *mut c_void = ptr::null_mut();
    let qi: extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32 = manager.method(0);
    if qi(manager.as_raw(), &IID_I_NETWORK_COST_MANAGER, &mut raw) < 0 || raw.is_null() {
        return None;
    }
    let costs = ComPtr(raw as *mut *const c_void);
    let get_cost: extern "system" fn(*mut c_void, *mut u32, *mut c_void) -> i32 = costs.method(SLOT_GET_COST);
    let mut cost: u32 = 0;
    let hr = get_cost(costs.as_raw(), &mut cost, ptr::null_mut());
    costs.release();
    (hr >= 0).then_some(cost)
}

unsafe fn connected_names(manager: &ComPtr) -> Result<Vec<String>, String> {
    let get_networks: extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> i32 = manager.method(SLOT_GET_NETWORKS);
    let mut enum_raw: *mut c_void = ptr::null_mut();
    let hr = get_networks(manager.as_raw(), ENUM_CONNECTED, &mut enum_raw);
    if hr < 0 || enum_raw.is_null() {
        return Err(format!("GetNetworks failed (0x{:08X})", hr as u32));
    }
    let enumerator = ComPtr(enum_raw as *mut *const c_void);
    let mut names: Vec<String> = Vec::new();
    let next: extern "system" fn(*mut c_void, u32, *mut *mut c_void, *mut u32) -> i32 = enumerator.method(SLOT_ENUM_NEXT);
    loop {
        let mut network_raw: *mut c_void = ptr::null_mut();
        let mut fetched: u32 = 0;
        let hr = next(enumerator.as_raw(), 1, &mut network_raw, &mut fetched);
        if hr < 0 || fetched == 0 || network_raw.is_null() {
            break;
        }
        let network = ComPtr(network_raw as *mut *const c_void);
        let get_name: extern "system" fn(*mut c_void, *mut *mut u16) -> i32 = network.method(SLOT_NETWORK_GET_NAME);
        let mut bstr: *mut u16 = ptr::null_mut();
        let hr = get_name(network.as_raw(), &mut bstr);
        if hr >= 0 && !bstr.is_null() {
            let mut len = 0usize;
            while *bstr.add(len) != 0 {
                len += 1;
            }
            let name = String::from_utf16_lossy(std::slice::from_raw_parts(bstr, len));
            sys::SysFreeString(bstr);
            let trimmed = name.trim();
            if !trimmed.is_empty() && !names.iter().any(|n| n == trimmed) {
                names.push(trimmed.to_string());
            }
        }
        network.release();
    }
    enumerator.release();
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metered_cost_bits() {
        assert!(!is_metered(0));
        assert!(is_metered(COST_FIXED));
        assert!(is_metered(COST_VARIABLE));
        assert!(is_metered(COST_OVER_DATA_LIMIT));
        assert!(is_metered(COST_ROAMING));
        assert!(!is_metered(0x1)); // unrestricted
    }

    #[test]
    fn reads_network_state_on_this_pc() {
        let state = read().expect("Network List Manager read");
        // Names may be empty on a disconnected machine, but reading must not fail.
        assert!(state.network_names.len() <= 64);
    }
}
