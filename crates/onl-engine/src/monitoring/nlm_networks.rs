//! Reads the network the PC is on from Windows' Network List Manager: the profile names of the
//! connected networks and the cost of the connection traffic goes out on. It also subscribes to
//! the Network List Manager's connection-point events, so a network or cost change is noticed
//! without waiting for the fallback poll.

use crate::sys::{self, Guid};
use onl_core::models::NetworkState;
use parking_lot::Mutex;
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::thread::ThreadId;

const CLSID_NETWORK_LIST_MANAGER: Guid = Guid::new(0xDCB00C01, 0x570F, 0x4A9B, [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B]);
const IID_I_NETWORK_LIST_MANAGER: Guid = Guid::new(0xDCB00000, 0x570F, 0x4A9B, [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B]);
const IID_I_NETWORK_COST_MANAGER: Guid = Guid::new(0xDCB00008, 0x570F, 0x4A9B, [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B]);
const IID_I_CONNECTION_POINT_CONTAINER: Guid = Guid::new(0xB196B284, 0xBAB4, 0x101A, [0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07]);
const IID_I_UNKNOWN: Guid = Guid::new(0x0000_0000, 0x0000, 0x0000, [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46]);
/// The IID of the network events, which every Windows with a network list raises.
pub const NETWORK_EVENTS_ID: Guid = Guid::new(0xDCB00004, 0x570F, 0x4A9B, [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B]);
/// The IID of the cost events, which Windows Server doesn't raise.
pub const COST_EVENTS_ID: Guid = Guid::new(0xDCB00009, 0x570F, 0x4A9B, [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B]);
const CLSCTX_ALL: u32 = 23;
const COINIT_APARTMENTTHREADED: u32 = 0x2;
const COINIT_MULTITHREADED: u32 = 0x0;
const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;
const E_NOINTERFACE: i32 = 0x8000_4002u32 as i32;
const E_POINTER: i32 = 0x8000_4003u32 as i32;
const ENUM_CONNECTED: i32 = 0x1;

const COST_FIXED: u32 = 0x2;
const COST_VARIABLE: u32 = 0x4;
const COST_OVER_DATA_LIMIT: u32 = 0x10000;
const COST_ROAMING: u32 = 0x40000;

const SLOT_QUERY_INTERFACE: usize = 0;
#[cfg(test)]
const SLOT_ADD_REF: usize = 1;
const SLOT_RELEASE: usize = 2;
// Dual interfaces inherit IDispatch's four methods after IUnknown.
const SLOT_GET_NETWORKS: usize = 7;
const SLOT_ENUM_NEXT: usize = 8;
const SLOT_NETWORK_GET_NAME: usize = 7;
// INetworkCostManager is a plain IUnknown-based interface.
const SLOT_GET_COST: usize = 3;
// IConnectionPointContainer is a plain IUnknown-based interface.
const SLOT_FIND_CONNECTION_POINT: usize = 4;
// IConnectionPoint is a plain IUnknown-based interface.
const SLOT_ADVISE: usize = 5;
const SLOT_UNADVISE: usize = 6;

/// A notice for the network watcher that something changed; it should read the network again.
pub type ChangedFn = Arc<dyn Fn() + Send + Sync>;

/// A live subscription to Windows' network notices. Disposing is idempotent.
pub trait WatchSubscription: Send + Sync {
    fn dispose(&self);
}

struct ComPtr(*mut *const c_void);

impl ComPtr {
    fn from_raw(raw: *mut c_void) -> Self {
        Self(raw as *mut *const c_void)
    }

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

    unsafe fn query_interface(&self, iid: &Guid, out: *mut *mut c_void) -> i32 {
        let f: extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32 =
            self.method(SLOT_QUERY_INTERFACE);
        f(self.as_raw(), iid, out)
    }

    unsafe fn find_connection_point(&self, iid: &Guid, out: *mut *mut c_void) -> i32 {
        let f: extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32 =
            self.method(SLOT_FIND_CONNECTION_POINT);
        f(self.as_raw(), iid, out)
    }

    unsafe fn advise(&self, sink: *mut c_void, cookie: *mut u32) -> i32 {
        let f: extern "system" fn(*mut c_void, *mut c_void, *mut u32) -> i32 = self.method(SLOT_ADVISE);
        f(self.as_raw(), sink, cookie)
    }

    unsafe fn unadvise(&self, cookie: u32) -> i32 {
        let f: extern "system" fn(*mut c_void, u32) -> i32 = self.method(SLOT_UNADVISE);
        f(self.as_raw(), cookie)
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
    let manager = ComPtr::from_raw(raw);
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
    if manager.query_interface(&IID_I_NETWORK_COST_MANAGER, &mut raw) < 0 || raw.is_null() {
        return None;
    }
    let costs = ComPtr::from_raw(raw);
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
    let enumerator = ComPtr::from_raw(enum_raw);
    let mut names: Vec<String> = Vec::new();
    let next: extern "system" fn(*mut c_void, u32, *mut *mut c_void, *mut u32) -> i32 = enumerator.method(SLOT_ENUM_NEXT);
    loop {
        let mut network_raw: *mut c_void = ptr::null_mut();
        let mut fetched: u32 = 0;
        let hr = next(enumerator.as_raw(), 1, &mut network_raw, &mut fetched);
        if hr < 0 || fetched == 0 || network_raw.is_null() {
            break;
        }
        let network = ComPtr::from_raw(network_raw);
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

// ---------------------------------------------------------------------------------------------
// Network List Manager event subscription
// ---------------------------------------------------------------------------------------------

/// Remembers that this thread called CoInitializeEx for the subscription, so Dispose can balance
/// it when it runs on the same thread. If it runs elsewhere the COM initialization is left for
/// the thread to release at exit; the Network List Manager object itself is MTA and safe to
/// unadvise from another thread.
struct ComApartment {
    thread: ThreadId,
}

impl ComApartment {
    fn finish(self) {
        if self.thread == std::thread::current().id() {
            unsafe { sys::CoUninitialize() };
        }
    }
}

/// Asks Windows to call `changed` when a network comes, goes or changes, or the connection's
/// cost does. It's called on a thread of Windows' choosing and only says something moved: read
/// the network again to see what. None when Windows wouldn't take the subscription, so the
/// caller should fall back to polling.
pub fn watch(changed: ChangedFn) -> Option<Box<dyn WatchSubscription>> {
    unsafe {
        let hr = sys::CoInitializeEx(ptr::null_mut(), COINIT_MULTITHREADED);
        let uninit = hr == 0 || hr == 1; // S_OK or S_FALSE
        if hr < 0 && hr != RPC_E_CHANGED_MODE {
            eprintln!(
                "Windows won't say when the network changes, so it's read every few seconds instead: CoInitializeEx failed (0x{:08X})",
                hr as u32
            );
            return None;
        }
        let apartment = uninit.then(|| ComApartment {
            thread: std::thread::current().id(),
        });
        let mut raw: *mut c_void = ptr::null_mut();
        let hr = sys::CoCreateInstance(
            &CLSID_NETWORK_LIST_MANAGER,
            ptr::null_mut(),
            CLSCTX_ALL,
            &IID_I_NETWORK_LIST_MANAGER,
            &mut raw,
        );
        if hr < 0 || raw.is_null() {
            eprintln!(
                "Windows won't say when the network changes, so it's read every few seconds instead: NetworkListManager is unavailable (0x{:08X})",
                hr as u32
            );
            if let Some(apartment) = apartment {
                apartment.finish();
            }
            return None;
        }
        advise(ComPtr::from_raw(raw), changed, apartment)
    }
}

/// Subscribes to each kind of event the connection point container raises, and takes ownership
/// of the manager. One the container doesn't raise, or whose point refuses the sink, is passed
/// over: Windows Server has no cost events, and asking for them must not leave the network
/// events unwatched too.
unsafe fn advise(
    manager: ComPtr,
    changed: ChangedFn,
    apartment: Option<ComApartment>,
) -> Option<Box<dyn WatchSubscription>> {
    let mut container_raw: *mut c_void = ptr::null_mut();
    let hr = manager.query_interface(&IID_I_CONNECTION_POINT_CONTAINER, &mut container_raw);
    if hr < 0 || container_raw.is_null() {
        eprintln!(
            "Windows won't say when the network changes, so it's read every few seconds instead: the Network List Manager has no connection points (0x{:08X})",
            hr as u32
        );
        manager.release();
        if let Some(apartment) = apartment {
            apartment.finish();
        }
        return None;
    }
    let container = ComPtr::from_raw(container_raw);
    let sink = create_event_sink(changed);
    let mut advised: Vec<(ComPtr, u32)> = Vec::new();
    let mut refused: Vec<String> = Vec::new();
    for (iid, label) in [(COST_EVENTS_ID, "cost"), (NETWORK_EVENTS_ID, "network")] {
        let mut point_raw: *mut c_void = ptr::null_mut();
        let hr = container.find_connection_point(&iid, &mut point_raw);
        if hr < 0 || point_raw.is_null() {
            refused.push(format!("{label} events: FindConnectionPoint failed (0x{:08X})", hr as u32));
            continue;
        }
        let point = ComPtr::from_raw(point_raw);
        let mut cookie: u32 = 0;
        let hr = point.advise(sink.network as *mut c_void, &mut cookie);
        if hr < 0 {
            refused.push(format!("{label} events: Advise failed (0x{:08X})", hr as u32));
            point.release();
            continue;
        }
        advised.push((point, cookie));
    }
    container.release();
    if advised.is_empty() {
        eprintln!(
            "Windows won't say when the network changes, so it's read every few seconds instead: The Network List Manager took no subscription ({}).",
            refused.join("; ")
        );
        sink_release_owner(sink.network as *mut c_void);
        manager.release();
        if let Some(apartment) = apartment {
            apartment.finish();
        }
        return None;
    }
    Some(Box::new(ComSubscription {
        disposed: AtomicBool::new(false),
        manager: Mutex::new(Some(manager)),
        advised: Mutex::new(advised),
        sink: sink.network as *mut c_void,
        apartment: Mutex::new(apartment),
    }))
}

struct ComSubscription {
    disposed: AtomicBool,
    manager: Mutex<Option<ComPtr>>,
    advised: Mutex<Vec<(ComPtr, u32)>>,
    sink: *mut c_void,
    apartment: Mutex<Option<ComApartment>>,
}

// COM interface pointers are only used to unadvise and release the MTA Network List Manager
// object; the event sink itself is free-threaded (manual reference count + atomics).
unsafe impl Send for ComSubscription {}
unsafe impl Sync for ComSubscription {}

impl WatchSubscription for ComSubscription {
    fn dispose(&self) {
        if self.disposed.swap(true, Ordering::SeqCst) {
            return;
        }
        // The subscription may be disposed on a thread that never entered COM; make sure
        // Unadvise/Release calls on the Network List Manager proxies are allowed there.
        let extra_init = unsafe { sys::CoInitializeEx(ptr::null_mut(), COINIT_MULTITHREADED) };
        let extra_uninit = extra_init == 0 || extra_init == 1;
        let advised = std::mem::take(&mut *self.advised.lock());
        for (point, cookie) in advised {
            unsafe {
                let _ = point.unadvise(cookie);
            }
            point.release();
        }
        unsafe {
            sink_release_owner(self.sink);
        }
        let manager = self.manager.lock().take();
        if let Some(manager) = manager {
            manager.release();
        }
        if extra_uninit {
            unsafe { sys::CoUninitialize() };
        }
        let apartment = self.apartment.lock().take();
        if let Some(apartment) = apartment {
            apartment.finish();
        }
    }
}

impl Drop for ComSubscription {
    fn drop(&mut self) {
        self.dispose();
    }
}

// The sink object exposes IUnknown, INetworkEvents and INetworkCostManagerEvents through two
// interface headers sharing one reference-counted state. Windows calls the methods on a thread
// of its choosing; every one only asks the watcher to read the network again.

struct SinkInterfaces {
    network: *mut ComHeader,
}

#[repr(C)]
struct ComHeader {
    vtbl: *const c_void,
    state: *mut SinkState,
}

struct SinkState {
    changed: ChangedFn,
    refs: AtomicU32,
    network: *mut ComHeader,
    cost: *mut ComHeader,
}

#[repr(C)]
struct NetworkSinkVtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    network_added: unsafe extern "system" fn(*mut c_void, Guid) -> i32,
    network_deleted: unsafe extern "system" fn(*mut c_void, Guid) -> i32,
    network_connectivity_changed: unsafe extern "system" fn(*mut c_void, Guid, i32) -> i32,
    network_property_changed: unsafe extern "system" fn(*mut c_void, Guid, i32) -> i32,
}

#[repr(C)]
struct CostSinkVtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    cost_changed: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) -> i32,
    data_plan_status_changed: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
}

static NETWORK_SINK_VTBL: NetworkSinkVtbl = NetworkSinkVtbl {
    query_interface: sink_query_interface,
    add_ref: sink_add_ref,
    release: sink_release,
    network_added: sink_network_added,
    network_deleted: sink_network_deleted,
    network_connectivity_changed: sink_network_connectivity_changed,
    network_property_changed: sink_network_property_changed,
};

static COST_SINK_VTBL: CostSinkVtbl = CostSinkVtbl {
    query_interface: sink_query_interface,
    add_ref: sink_add_ref,
    release: sink_release,
    cost_changed: sink_cost_changed,
    data_plan_status_changed: sink_data_plan_status_changed,
};

fn create_event_sink(changed: ChangedFn) -> SinkInterfaces {
    let state = Box::into_raw(Box::new(SinkState {
        changed,
        refs: AtomicU32::new(1),
        network: ptr::null_mut(),
        cost: ptr::null_mut(),
    }));
    let network = Box::into_raw(Box::new(ComHeader {
        vtbl: &NETWORK_SINK_VTBL as *const NetworkSinkVtbl as *const c_void,
        state,
    }));
    let cost = Box::into_raw(Box::new(ComHeader {
        vtbl: &COST_SINK_VTBL as *const CostSinkVtbl as *const c_void,
        state,
    }));
    unsafe {
        (*state).network = network;
        (*state).cost = cost;
    }
    SinkInterfaces { network }
}

unsafe fn sink_state(this: *mut c_void) -> *mut SinkState {
    (*((this as *mut ComHeader))).state
}

unsafe fn sink_notify(this: *mut c_void) {
    let state = sink_state(this);
    let changed = (*state).changed.clone();
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| changed()));
}

unsafe extern "system" fn sink_query_interface(
    this: *mut c_void,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> i32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    *out = ptr::null_mut();
    if this.is_null() {
        return E_POINTER;
    }
    let iid = *riid;
    let state = sink_state(this);
    let answer = if iid == IID_I_UNKNOWN {
        this
    } else if iid == NETWORK_EVENTS_ID {
        (*state).network as *mut c_void
    } else if iid == COST_EVENTS_ID {
        (*state).cost as *mut c_void
    } else {
        return E_NOINTERFACE;
    };
    *out = answer;
    (*state).refs.fetch_add(1, Ordering::SeqCst);
    0
}

unsafe extern "system" fn sink_add_ref(this: *mut c_void) -> u32 {
    if this.is_null() {
        return 0;
    }
    let state = sink_state(this);
    (*state).refs.fetch_add(1, Ordering::SeqCst) + 1
}

unsafe extern "system" fn sink_release(this: *mut c_void) -> u32 {
    if this.is_null() {
        return 0;
    }
    let state = sink_state(this);
    let previous = (*state).refs.fetch_sub(1, Ordering::SeqCst);
    if previous == 1 {
        let released = Box::from_raw(state);
        let network = released.network;
        let cost = released.cost;
        drop(released);
        if !network.is_null() {
            drop(Box::from_raw(network));
        }
        if !cost.is_null() {
            drop(Box::from_raw(cost));
        }
        0
    } else {
        previous - 1
    }
}

unsafe fn sink_release_owner(network: *mut c_void) {
    if !network.is_null() {
        let _ = sink_release(network);
    }
}

extern "system" fn sink_network_added(this: *mut c_void, _network_id: Guid) -> i32 {
    unsafe { sink_notify(this) };
    0
}

extern "system" fn sink_network_deleted(this: *mut c_void, _network_id: Guid) -> i32 {
    unsafe { sink_notify(this) };
    0
}

extern "system" fn sink_network_connectivity_changed(
    this: *mut c_void,
    _network_id: Guid,
    _connectivity: i32,
) -> i32 {
    unsafe { sink_notify(this) };
    0
}

extern "system" fn sink_network_property_changed(
    this: *mut c_void,
    _network_id: Guid,
    _flags: i32,
) -> i32 {
    unsafe { sink_notify(this) };
    0
}

extern "system" fn sink_cost_changed(
    this: *mut c_void,
    _cost: u32,
    _destination: *mut c_void,
) -> i32 {
    unsafe { sink_notify(this) };
    0
}

extern "system" fn sink_data_plan_status_changed(
    this: *mut c_void,
    _destination: *mut c_void,
) -> i32 {
    unsafe { sink_notify(this) };
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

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

    // Minimal in-process COM fakes for IConnectionPointContainer, IConnectionPoint and the sink.
    // They let the advise/event/fallback paths be tested on any Windows without a live network.

    #[repr(C)]
    struct FakeContainer {
        vtbl: *const FakeContainerVtbl,
        state: *mut FakeListState,
    }

    #[repr(C)]
    struct FakeContainerVtbl {
        query_interface: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        enum_connection_points: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
        find_connection_point: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    }

    #[repr(C)]
    struct FakeConnectionPoint {
        vtbl: *const FakeConnectionPointVtbl,
        state: *mut FakePointState,
    }

    #[repr(C)]
    struct FakeConnectionPointVtbl {
        query_interface: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        get_connection_interface: unsafe extern "system" fn(*mut c_void, *mut Guid) -> i32,
        get_connection_point_container: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
        advise: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut u32) -> i32,
        unadvise: unsafe extern "system" fn(*mut c_void, u32) -> i32,
        enum_connections: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
    }

    struct FakeListState {
        raises_cost: bool,
        raises_network: bool,
        cost_sink_refused: bool,
        points: Vec<*mut FakeConnectionPoint>,
    }

    struct FakePointState {
        iid: Guid,
        refuses_sink: bool,
        advised: u32,
        unadvised: u32,
        last_cookie: u32,
        sink: *mut c_void,
    }

    struct FakeNetworkList {
        container: *mut FakeContainer,
        state: *mut FakeListState,
    }

    unsafe extern "system" fn fake_container_qi(
        this: *mut c_void,
        riid: *const Guid,
        out: *mut *mut c_void,
    ) -> i32 {
        if riid.is_null() || out.is_null() {
            return E_POINTER;
        }
        let iid = *riid;
        if iid == IID_I_UNKNOWN || iid == IID_I_CONNECTION_POINT_CONTAINER {
            *out = this;
            let vtbl = *(this as *mut *const *const c_void);
            let raw = *vtbl.add(SLOT_ADD_REF);
            let add_ref: unsafe extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute_copy(&raw);
            add_ref(this);
            0
        } else {
            *out = ptr::null_mut();
            E_NOINTERFACE
        }
    }

    unsafe extern "system" fn fake_container_add_ref(_this: *mut c_void) -> u32 {
        1
    }

    unsafe extern "system" fn fake_container_release(_this: *mut c_void) -> u32 {
        0
    }

    unsafe extern "system" fn fake_container_enum(_this: *mut c_void, _out: *mut c_void) -> i32 {
        E_NOINTERFACE
    }

    unsafe extern "system" fn fake_find_connection_point(
        this: *mut c_void,
        riid: *const Guid,
        out: *mut *mut c_void,
    ) -> i32 {
        if riid.is_null() || out.is_null() {
            return E_POINTER;
        }
        let state = &mut *((*(this as *mut FakeContainer)).state);
        let iid = *riid;
        let raises = if iid == COST_EVENTS_ID {
            state.raises_cost
        } else if iid == NETWORK_EVENTS_ID {
            state.raises_network
        } else {
            false
        };
        if !raises {
            *out = ptr::null_mut();
            return 0x8004_0200u32 as i32; // CONNECT_E_NOCONNECTION
        }
        let point_state = Box::into_raw(Box::new(FakePointState {
            iid,
            refuses_sink: iid == COST_EVENTS_ID && state.cost_sink_refused,
            advised: 0,
            unadvised: 0,
            last_cookie: 0,
            sink: ptr::null_mut(),
        }));
        let point = Box::into_raw(Box::new(FakeConnectionPoint {
            vtbl: &FAKE_POINT_VTBL,
            state: point_state,
        }));
        state.points.push(point);
        *out = point as *mut c_void;
        0
    }

    static FAKE_CONTAINER_VTBL: FakeContainerVtbl = FakeContainerVtbl {
        query_interface: fake_container_qi,
        add_ref: fake_container_add_ref,
        release: fake_container_release,
        enum_connection_points: fake_container_enum,
        find_connection_point: fake_find_connection_point,
    };

    static FAKE_POINT_VTBL: FakeConnectionPointVtbl = FakeConnectionPointVtbl {
        query_interface: fake_point_qi,
        add_ref: fake_point_add_ref,
        release: fake_point_release,
        get_connection_interface: fake_point_iid,
        get_connection_point_container: fake_point_container,
        advise: fake_point_advise,
        unadvise: fake_point_unadvise,
        enum_connections: fake_point_enum,
    };

    unsafe extern "system" fn fake_point_qi(
        this: *mut c_void,
        riid: *const Guid,
        out: *mut *mut c_void,
    ) -> i32 {
        if riid.is_null() || out.is_null() {
            return E_POINTER;
        }
        let iid = *riid;
        if iid == IID_I_UNKNOWN {
            *out = this;
            0
        } else {
            *out = ptr::null_mut();
            E_NOINTERFACE
        }
    }

    unsafe extern "system" fn fake_point_add_ref(_this: *mut c_void) -> u32 {
        1
    }

    unsafe extern "system" fn fake_point_release(_this: *mut c_void) -> u32 {
        0
    }

    unsafe extern "system" fn fake_point_iid(this: *mut c_void, out: *mut Guid) -> i32 {
        if out.is_null() {
            return E_POINTER;
        }
        *out = (*(*(this as *mut FakeConnectionPoint)).state).iid;
        0
    }

    unsafe extern "system" fn fake_point_container(_this: *mut c_void, out: *mut *mut c_void) -> i32 {
        if out.is_null() {
            return E_POINTER;
        }
        *out = ptr::null_mut();
        E_NOINTERFACE
    }

    unsafe extern "system" fn fake_point_advise(
        this: *mut c_void,
        sink: *mut c_void,
        cookie: *mut u32,
    ) -> i32 {
        if cookie.is_null() {
            return E_POINTER;
        }
        let point = &mut *(this as *mut FakeConnectionPoint);
        let state = &mut *point.state;
        if state.refuses_sink {
            return E_NOINTERFACE;
        }
        // Like Windows: ask the sink for the event interface and hold the reference QI returns.
        let sink_state = sink_state(sink);
        let event_iface = if state.iid == COST_EVENTS_ID {
            (*sink_state).cost
        } else {
            (*sink_state).network
        };
        let mut accepted: *mut c_void = ptr::null_mut();
        let vtbl = *((*sink_state).network as *mut *const *const c_void);
        let raw = *vtbl.add(SLOT_QUERY_INTERFACE);
        let qi: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32 =
            std::mem::transmute_copy(&raw);
        let hr = qi(event_iface as *mut c_void, &state.iid, &mut accepted);
        if hr < 0 {
            return hr;
        }
        state.advised += 1;
        let cookie_value = state.advised + 6;
        state.sink = accepted;
        state.last_cookie = cookie_value;
        *cookie = cookie_value;
        0
    }

    unsafe extern "system" fn fake_point_unadvise(this: *mut c_void, cookie: u32) -> i32 {
        let point = &mut *(this as *mut FakeConnectionPoint);
        let state = &mut *point.state;
        if cookie != state.last_cookie {
            return 0x8004_0202u32 as i32; // CONNECT_E_NOCONNECTION
        }
        if !state.sink.is_null() {
            let vtbl = *(state.sink as *mut *const *const c_void);
            let raw = *vtbl.add(SLOT_RELEASE);
            let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute_copy(&raw);
            release(state.sink);
            state.sink = ptr::null_mut();
        }
        state.unadvised += 1;
        0
    }

    unsafe extern "system" fn fake_point_enum(_this: *mut c_void, _out: *mut c_void) -> i32 {
        E_NOINTERFACE
    }

    impl FakeNetworkList {
        fn new(raises_cost: bool, raises_network: bool, cost_sink_refused: bool) -> Self {
            let state = Box::into_raw(Box::new(FakeListState {
                raises_cost,
                raises_network,
                cost_sink_refused,
                points: Vec::new(),
            }));
            let container = Box::into_raw(Box::new(FakeContainer {
                vtbl: &FAKE_CONTAINER_VTBL,
                state,
            }));
            Self { container, state }
        }

        fn raw(&self) -> *mut c_void {
            self.container as *mut c_void
        }

        fn iids(&self) -> Vec<Guid> {
            unsafe {
                (*self.state)
                    .points
                    .iter()
                    .map(|point| (*(**point).state).iid)
                    .collect()
            }
        }

        fn advised(&self, iid: Guid) -> u32 {
            let mut total = 0;
            unsafe {
                for point in &(*self.state).points {
                    let state = &*(**point).state;
                    if state.iid == iid {
                        total += state.advised;
                    }
                }
            }
            total
        }

        fn unadvised(&self, iid: Guid) -> u32 {
            let mut total = 0;
            unsafe {
                for point in &(*self.state).points {
                    let state = &*(**point).state;
                    if state.iid == iid {
                        total += state.unadvised;
                    }
                }
            }
            total
        }

        fn point_count(&self) -> usize {
            unsafe { (*self.state).points.len() }
        }

        /// Calls a vtable slot on the advised sink of the point for `iid`, as Windows would.
        fn fire(&self, iid: Guid, slot: usize) -> bool {
            unsafe {
                let mut found = None;
                for point in &(*self.state).points {
                    let point = *point;
                    let state = &*(*point).state;
                    if state.iid == iid {
                        found = Some((point, state.sink));
                        break;
                    }
                }
                let Some((_, sink)) = found else { return false };
                if sink.is_null() {
                    return false;
                }
                let vtbl = *(sink as *mut *const *const c_void);
                let raw = *vtbl.add(slot);
                let f: unsafe extern "system" fn(*mut c_void) -> i32 = std::mem::transmute_copy(&raw);
                f(sink);
                true
            }
        }
    }

    impl Drop for FakeNetworkList {
        fn drop(&mut self) {
            unsafe {
                for point in &(*self.state).points {
                    drop(Box::from_raw(*point));
                }
                drop(Box::from_raw(self.container));
                drop(Box::from_raw(self.state));
            }
        }
    }

    #[test]
    fn a_network_list_without_cost_events_still_has_its_network_events_watched() {
        let list = FakeNetworkList::new(false, true, false);
        let changes = Arc::new(AtomicUsize::new(0));
        let c = changes.clone();
        let subscription = unsafe {
            advise(
                ComPtr::from_raw(list.raw()),
                Arc::new(move || {
                    c.fetch_add(1, Ordering::SeqCst);
                }),
                None,
            )
        };

        let subscription = subscription.expect("network events subscription");
        assert_eq!(list.iids(), vec![NETWORK_EVENTS_ID]);
        assert_eq!(list.advised(NETWORK_EVENTS_ID), 1);
        assert!(list.fire(NETWORK_EVENTS_ID, 3));
        assert_eq!(changes.load(Ordering::SeqCst), 1);
        subscription.dispose();
        assert_eq!(list.unadvised(NETWORK_EVENTS_ID), 1);
    }

    #[test]
    fn a_network_list_whose_cost_point_refuses_the_sink_still_has_its_network_events_watched() {
        let list = FakeNetworkList::new(true, true, true);
        let subscription = unsafe {
            advise(
                ComPtr::from_raw(list.raw()),
                Arc::new(|| {}),
                None,
            )
        };

        let subscription = subscription.expect("network events subscription");
        assert_eq!(list.advised(NETWORK_EVENTS_ID), 1);
        assert_eq!(list.advised(COST_EVENTS_ID), 0);
        subscription.dispose();
        assert_eq!(list.unadvised(NETWORK_EVENTS_ID), 1);
        assert_eq!(list.unadvised(COST_EVENTS_ID), 0);
    }

    #[test]
    fn a_network_list_with_both_kinds_of_events_has_both_watched() {
        let list = FakeNetworkList::new(true, true, false);
        let subscription = unsafe {
            advise(
                ComPtr::from_raw(list.raw()),
                Arc::new(|| {}),
                None,
            )
        };

        let subscription = subscription.expect("both subscriptions");
        assert_eq!(list.iids(), vec![COST_EVENTS_ID, NETWORK_EVENTS_ID]);
        assert_eq!(list.advised(COST_EVENTS_ID), 1);
        assert_eq!(list.advised(NETWORK_EVENTS_ID), 1);
        subscription.dispose();
        assert_eq!(list.unadvised(COST_EVENTS_ID), 1);
        assert_eq!(list.unadvised(NETWORK_EVENTS_ID), 1);
    }

    #[test]
    fn a_network_list_that_raises_no_events_returns_none_for_the_fallback_poll() {
        let list = FakeNetworkList::new(false, false, false);
        let subscription = unsafe {
            advise(
                ComPtr::from_raw(list.raw()),
                Arc::new(|| {}),
                None,
            )
        };

        assert!(subscription.is_none());
        assert_eq!(list.point_count(), 0);
    }

    #[test]
    fn every_network_event_method_triggers_the_change_callback() {
        let list = FakeNetworkList::new(true, true, false);
        let changes = Arc::new(AtomicUsize::new(0));
        let c = changes.clone();
        let subscription = unsafe {
            advise(
                ComPtr::from_raw(list.raw()),
                Arc::new(move || {
                    c.fetch_add(1, Ordering::SeqCst);
                }),
                None,
            )
        };
        let subscription = subscription.expect("subscriptions");

        for slot in [3, 4, 5, 6] {
            assert!(list.fire(NETWORK_EVENTS_ID, slot));
        }
        let before = changes.load(Ordering::SeqCst);
        for slot in [3, 4] {
            assert!(list.fire(COST_EVENTS_ID, slot));
        }
        assert_eq!(changes.load(Ordering::SeqCst), 6);
        assert_eq!(before, 4);
        subscription.dispose();
        // Disposing twice is safe and doesn't unadvise again.
        subscription.dispose();
        assert_eq!(list.unadvised(NETWORK_EVENTS_ID), 1);
        assert_eq!(list.unadvised(COST_EVENTS_ID), 1);
    }

    #[test]
    fn the_windows_network_list_takes_a_subscription_and_lets_it_go() {
        // Live COM: asks to be told of changes, then stops asking. A failure should be visible.
        let subscription = watch(Arc::new(|| {}));
        assert!(subscription.is_some(), "Network List Manager subscription");
        if let Some(subscription) = subscription {
            subscription.dispose();
        }
    }
}
