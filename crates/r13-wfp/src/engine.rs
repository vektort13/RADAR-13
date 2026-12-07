//! Engine session, transactions and per-application filters.
//!
//! # Lifetime of everything this module creates
//!
//! An [`Engine`] is opened for one object set ([`WfpMode`]; the keys, the
//! flags and their reasons are in the [`crate::mode`] module):
//!
//! * [`Engine::open_dynamic`], the same as [`Engine::open`]`(WfpMode::Dev)`,
//!   opens the filtering engine with `FWPM_SESSION_FLAG_DYNAMIC`. Every
//!   object added through it (the Dev provider, its sublayer, every filter)
//!   belongs to that session and is deleted by the Base Filtering Engine when
//!   the session ends: when the [`Engine`] is dropped, or when the process
//!   exits or is killed. Its objects carry no flag at all.
//! * [`Engine::open`]`(WfpMode::Installed)` and `(WfpMode::Lab)` open a
//!   session **without** that flag, and every object added through it carries
//!   its `PERSISTENT` flag: it stays in the engine's store after the session,
//!   the process and (per Microsoft) a reboot, until RADAR-13 deletes it
//!   ([`Engine::set_blocked_apps`] or [`crate::purge()`]). Closing such a
//!   session removes nothing. Because a non-persistent object added through a
//!   non-dynamic session would live until the engine restarts, no call of
//!   this crate adds one: the flags come from the mode and nothing else (unit
//!   tests pin them).
//!
//! No set ever uses boot-time filters. (One more session exists internally:
//! the engine refuses an option write in a dynamic session, so
//! [`Engine::set_port_scan_drop_events`] opens a private non-dynamic session
//! for a single `FwpmEngineSetOption0` call and closes it; no object can be
//! added through it. See the [`crate::options`] module.)
//!
//! The consequence for Dev is **fail-open**: if the process that holds the
//! session dies, every Dev block disappears with it and the previously
//! blocked programs can connect again. For Installed and Lab it is
//! **fail-closed**: the blocks stay while no RADAR-13 process runs.
//!
//! Dynamic objects are private to their session in one more way, measured on
//! Windows 11 26200: a second session cannot add a filter that references the
//! provider or sublayer of the first (see
//! [`Engine::ensure_provider_and_sublayer`]). One process, one Dev engine
//! session, is the supported arrangement. Persistent objects belong to no
//! session: any session of the same set (any elevated process) may use and
//! delete them.
//!
//! # Scope of a filter
//!
//! The only ways to add a filter are [`Transaction::add_app_filter`] and
//! [`Transaction::add_scoped_app_filter`]. Every filter they produce has the
//! condition `FWPM_CONDITION_ALE_APP_ID` equal to the given [`AppId`], as its
//! first condition, and at most one more: `FWPM_CONDITION_ALE_USER_ID`
//! matching one [`UserSid`] (a security-descriptor match; see the
//! [`crate::user`] module). Nothing else can be expressed: no filter without
//! the application condition, no second user, no other field. So a mistake
//! in a caller cannot block or permit traffic of programs it did not name; a
//! user condition can only narrow a filter to fewer processes. In the Lab
//! set the application must lie under a `target` directory
//! ([`crate::lab_path_allowed`]).
//!
//! # Ownership
//!
//! "Own" means "provider key equals the provider key of the engine's mode"
//! ([`WfpMode::provider_key`]). The crate deletes only own filters
//! ([`Transaction::remove_filter`] checks before deleting) and never modifies
//! an object; a Dev engine never deletes an Installed or Lab object, and the
//! reverse. It never touches Windows Firewall rules or profiles. Of the
//! engine's options it writes only the port-scanning drop bit of the
//! net-event keywords, on request ([`crate::options`]); it reads other
//! filters only to classify their drops ([`Engine::filter_facts`]) and to
//! count other sets' objects ([`Engine::objects_of`]).

use std::cell::{Cell, RefCell};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_FLAG_CALLOUT, FWP_ACTION_TYPE, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0,
    FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_SECURITY_DESCRIPTOR_TYPE, FWP_UINT16, FWP_UINT32, FWP_UINT64,
    FWP_VALUE0, FWP_VALUE0_0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_ALE_USER_ID,
    FWPM_CONDITION_IP_LOCAL_PORT, FWPM_DISPLAY_DATA0, FWPM_ENGINE_COLLECT_NET_EVENTS,
    FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS, FWPM_ENGINE_OPTION, FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAG_BOOTTIME,
    FWPM_FILTER_FLAG_PERSISTENT, FWPM_FILTER0, FWPM_LAYER0, FWPM_PROVIDER_FLAG_PERSISTENT, FWPM_PROVIDER0,
    FWPM_SESSION0, FWPM_SUBLAYER_FLAG_PERSISTENT, FWPM_SUBLAYER_MPSSVC_WF, FWPM_SUBLAYER0, FwpmEngineClose0,
    FwpmEngineGetOption0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0, FwpmFilterDeleteById0,
    FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFilterGetById0, FwpmLayerGetByKey0, FwpmProviderAdd0,
    FwpmProviderGetByKey0, FwpmSubLayerAdd0, FwpmSubLayerGetByKey0, FwpmTransactionAbort0, FwpmTransactionBegin0,
    FwpmTransactionCommit0,
};
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::core::{PCWSTR, PWSTR};

use crate::appid::{AppId, MAX_APP_ID_BYTES, decode_nt_path};
use crate::blockset::BlockSet;
use crate::error::{NameProblem, PathProblem, WfpError, check, code};
use crate::ffi::{BfeMemory, copy_blob, read_wide, to_wide_nul};
use crate::guid::Guid;
use crate::inbound::FilterFacts;
use crate::layer::{Action, Layer};
use crate::mode::{WfpMode, lab_path_allowed};
use crate::user::{MAX_DESCRIPTOR_BYTES, UserSid, user_descriptor, user_of_descriptor};

/// Longest filter display name accepted, in UTF-16 code units.
pub const MAX_NAME_UNITS: usize = 255;

/// Largest number of own filters [`Engine::list_own_filters`] returns. If
/// more exist the call fails with [`WfpError::TooManyFilters`].
pub const MAX_LISTED_FILTERS: usize = 65_536;

/// How long the engine waits for another session's transaction to finish
/// before `begin_transaction` fails with `FWP_E_TIMEOUT`, in milliseconds.
pub const TXN_WAIT_TIMEOUT_MS: u32 = 5_000;

// The flags of sessions, providers, sublayers and filters come from
// `WfpMode` (`session_flags`, `provider_flags`, `sublayer_flags`,
// `filter_flags`) and nowhere else.

const PROVIDER_DESCRIPTION: &str = "RADAR-13 local security monitor";
const SUBLAYER_DESCRIPTION: &str = "Per-application restrictions added by RADAR-13";
const FILTER_DESCRIPTION: &str = "RADAR-13 application rule";

/// Filters requested per `FwpmFilterEnum0` call.
const ENUM_PAGE: u32 = 256;
/// Sanity limit on the number of filters one scan walks through; a healthy
/// engine holds a few thousand.
const MAX_SCANNED_FILTERS: u64 = 4_000_000;
/// Conditions inspected per filter when looking for the application or the
/// user condition.
const MAX_CONDITIONS_READ: usize = 64;
/// Code units read from a display name returned by the engine.
const MAX_NAME_READ: usize = 1024;

/// Run-time identifier of a filter, assigned by the engine when the filter is
/// added.
///
/// It is the value a net event carries as `filterId`, so a
/// [`crate::NetDrop`] can be matched to the rule that caused it. It is valid
/// until the filter is deleted or the Base Filtering Engine restarts; it is
/// not stable across reboots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FilterId(pub u64);

/// What [`Engine::ensure_provider_and_sublayer`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ensured {
    /// The provider did not exist and was created by this call.
    pub provider_created: bool,
    /// The sublayer did not exist and was created by this call.
    pub sublayer_created: bool,
}

/// One own filter as the engine reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FilterInfo {
    /// Run-time id of the filter; the value net events report.
    pub id: FilterId,
    /// The filter's management key (a GUID generated by the engine).
    pub key: Guid,
    /// Display name given when the filter was added.
    pub name: String,
    /// The layer, when it is one of the four this crate uses.
    pub layer: Option<Layer>,
    /// The layer's management key, whatever it is.
    pub layer_key: Guid,
    /// The action, when it is a plain block or permit.
    pub action: Option<Action>,
    /// NT path from the filter's first application condition
    /// (`FWPM_CONDITION_ALE_APP_ID` equal to an identifier), if it has one.
    pub app_path: Option<String>,
    /// The user of the filter's first user condition
    /// (`FWPM_CONDITION_ALE_USER_ID`, equal, with a security descriptor of
    /// the shape this crate builds; see [`crate::user`]), if it has one.
    /// `None` for a machine-wide filter, and also for a user condition of any
    /// other shape (then `conditions` tells that the filter has more than the
    /// application condition). Left out of the JSON form when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<UserSid>,
    /// Number of conditions on the filter. Filters added by this crate have
    /// one (application) or two (application and user).
    pub conditions: u32,
    /// The weight requested when the filter was added.
    pub weight: Option<u64>,
    /// The filter is in the sublayer of the object set it was listed for
    /// ([`WfpMode::sublayer_key`]).
    pub in_own_sublayer: bool,
    /// `FWPM_FILTER_FLAG_PERSISTENT` is set. True exactly for the filters
    /// this crate adds in a persistent set (Installed, Lab).
    pub persistent: bool,
    /// `FWPM_FILTER_FLAG_BOOTTIME` is set. Never true for filters added by
    /// this crate.
    pub boot_time: bool,
}

/// Everything of one RADAR-13 object set in the engine, as seen by one
/// session ([`Engine::own_objects`], [`Engine::objects_of`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OwnObjects {
    /// The set that was listed.
    pub mode: WfpMode,
    /// The set's provider ([`WfpMode::provider_key`]) exists.
    pub provider_present: bool,
    /// The provider exists and carries `FWPM_PROVIDER_FLAG_PERSISTENT`.
    pub provider_persistent: bool,
    /// The set's sublayer ([`WfpMode::sublayer_key`]) exists.
    pub sublayer_present: bool,
    /// The sublayer exists and carries `FWPM_SUBLAYER_FLAG_PERSISTENT`.
    pub sublayer_persistent: bool,
    /// Every filter whose provider key is the set's, in any layer and any
    /// sublayer.
    pub filters: Vec<FilterInfo>,
    /// Number of filters (own and foreign) the scan walked through.
    pub filters_scanned: u64,
}

impl OwnObjects {
    /// Number of objects of the set: filters, plus one for the provider and
    /// one for the sublayer when present. Zero means the set has left no
    /// trace in the engine.
    pub fn count(&self) -> usize {
        self.filters.len() + usize::from(self.provider_present) + usize::from(self.sublayer_present)
    }
}

/// The engine's net-event settings, as read. The crate never switches
/// collection; of the keywords it changes only the port-scanning drop bit,
/// on request ([`Engine::set_port_scan_drop_events`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct NetEventOptions {
    /// `FWPM_ENGINE_COLLECT_NET_EVENTS`: the engine records net events at
    /// all. When false, no [`crate::NetDrop`] can be delivered.
    pub collection_enabled: bool,
    /// `FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS`: bit mask of the optional
    /// event classes the engine also collects (`FWPM_NET_EVENT_KEYWORD_*`:
    /// 1 inbound multicast, 2 inbound broadcast, 4 capability drop,
    /// 8 capability allow, 16 classify allow, 32 port-scanning drop; see the
    /// [`crate::options`] module). Ordinary classify drops do not depend on
    /// it; the silent drops of the port-scanning prevention do (bit 32).
    pub match_any_keywords: u32,
}

/// Weights of the two sublayers whose relative order decides which filter a
/// drop is attributed to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct SublayerWeights {
    /// Weight of the sublayer of the engine's object set, or `None` when it
    /// does not exist.
    pub own: Option<u16>,
    /// Weight of the Windows Firewall sublayer (`FWPM_SUBLAYER_MPSSVC_WF`),
    /// or `None` when it does not exist.
    pub windows_firewall: Option<u16>,
}

/// What the engine reports about one sublayer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SublayerInfo {
    /// The weight in force.
    pub weight: u16,
    /// `FWPM_SUBLAYER0::flags`.
    pub flags: u32,
    /// The provider the sublayer names, if any.
    pub provider: Option<Guid>,
}

/// A session with the Base Filtering Engine for one object set
/// ([`WfpMode`]).
///
/// Dropping the value closes the session. For [`WfpMode::Dev`] that deletes
/// every object added through it; for the persistent sets it deletes
/// nothing. See the [module documentation](self) for what that implies.
///
/// The type is neither `Send` nor `Sync`: open and use it on one thread. Net
/// events can still be consumed on other threads through a
/// [`crate::NetDropQueue`].
#[derive(Debug)]
pub struct Engine {
    handle: HANDLE,
    /// The object set this session works on.
    mode: WfpMode,
    /// Dev: this session created the provider and sublayer (in a transaction
    /// that committed). Persistent sets: this session created or adopted
    /// them in a transaction that committed.
    owner: Cell<bool>,
    /// Persistent sets only: the block set the last successful
    /// [`Engine::set_blocked_apps`] committed, the baseline of the next drift
    /// report. `None` before the first one and after [`Engine::purge`].
    applied: RefCell<Option<BlockSet>>,
}

impl Engine {
    /// Opens a dynamic session with the local filtering engine for the Dev
    /// object set: the same as [`Engine::open`]`(WfpMode::Dev)`.
    ///
    /// # Errors
    /// As for [`Engine::open`].
    pub fn open_dynamic() -> Result<Engine, WfpError> {
        Engine::open(WfpMode::Dev)
    }

    /// Opens a session with the local filtering engine for the object set
    /// `mode`: dynamic for [`WfpMode::Dev`], not dynamic for
    /// [`WfpMode::Installed`] and [`WfpMode::Lab`] (see the
    /// [module documentation](self) and the [`crate::mode`] module).
    ///
    /// The call itself adds nothing to the engine. Opening succeeds for any
    /// user who may read the engine; adding objects and subscribing to net
    /// events later require an elevated administrator and fail with
    /// [`WfpError::AccessDenied`] otherwise.
    ///
    /// # Errors
    /// * [`WfpError::AccessDenied`] when the caller may not open the engine
    ///   at all (reason code `wfp.access_denied`);
    /// * [`WfpError::EngineUnavailable`] for every other failure of the open
    ///   call, with its raw code: typically the Base Filtering Engine service
    ///   is not running (`EPT_S_NOT_REGISTERED`, `RPC_S_SERVER_UNAVAILABLE`).
    ///   Reason code `wfp.engine_unavailable`. This path was not produced in
    ///   the lab (it needs a stopped engine); the mapping is pinned by a unit
    ///   test on the raw codes.
    pub fn open(mode: WfpMode) -> Result<Engine, WfpError> {
        const CALL: &str = "FwpmEngineOpen0";
        let mut name = to_wide_nul(mode.provider_name());
        let mut description = to_wide_nul(mode.session_description());
        let session = session_for(mode, &mut name, &mut description);
        let mut handle = HANDLE::default();
        // SAFETY: a null server name selects the local engine; `session`
        // points to a fully initialised structure whose string pointers refer
        // to the two NUL-terminated buffers above, alive for the whole call;
        // `handle` is a valid out-pointer.
        let result = unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, Some(&session), &mut handle) };
        open_result(result)?;
        if handle.is_invalid() {
            return Err(WfpError::MalformedReply { call: CALL });
        }
        Ok(Engine { handle, mode, owner: Cell::new(false), applied: RefCell::new(None) })
    }

    /// The object set this session works on.
    pub fn mode(&self) -> WfpMode {
        self.mode
    }

    pub(crate) fn raw_handle(&self) -> HANDLE {
        self.handle
    }

    /// The block set the last successful [`Engine::set_blocked_apps`] of a
    /// persistent set committed.
    pub(crate) fn applied(&self) -> &RefCell<Option<BlockSet>> {
        &self.applied
    }

    /// Forgets what this session created or applied (after a purge).
    pub(crate) fn forget_state(&self) {
        self.owner.set(false);
        self.applied.replace(None);
    }

    /// Starts a read/write transaction on this session.
    ///
    /// Changes made through the returned guard become visible to the network
    /// stack together when [`Transaction::commit`] succeeds, or not at all:
    /// dropping the guard without committing aborts the transaction. A
    /// session has at most one transaction; a second call while one is open
    /// fails with [`WfpError::TransactionInProgress`]. While a transaction is
    /// open the engine blocks write transactions of all other sessions, so
    /// keep it short.
    pub fn begin_transaction(&self) -> Result<Transaction<'_>, WfpError> {
        // SAFETY: `self.handle` is the open engine handle owned by `self`;
        // flags 0 request a read/write transaction.
        let result = unsafe { FwpmTransactionBegin0(self.handle, 0) };
        check("FwpmTransactionBegin0", result)?;
        Ok(Transaction { engine: self, finished: false })
    }

    /// Makes sure the provider and the sublayer of the engine's object set
    /// exist ([`WfpMode::provider_key`], [`WfpMode::sublayer_key`], names and
    /// weight from the [`crate::mode`] module; for Dev: [`crate::PROVIDER_KEY`]
    /// named "RADAR-13" and [`crate::SUBLAYER_KEY`] named "RADAR-13
    /// application rules", weight [`crate::SUBLAYER_WEIGHT`]), creating what
    /// is missing in one transaction of its own. In a persistent set both are
    /// created with their `PERSISTENT` flag.
    ///
    /// Must be called before the first [`Transaction::add_app_filter`] and
    /// outside any open transaction (it fails with
    /// [`WfpError::TransactionInProgress`] inside one). Calling it again on
    /// the same engine is harmless and reports that nothing was created.
    ///
    /// **Dev:** the objects are dynamic: they belong to the session that
    /// created them. When the report says an object already existed although
    /// this engine did not create it, another live session owns it. Measured
    /// on Windows 11 26200.9974: adding a filter from this session then fails
    /// with `FWP_E_WRONG_SESSION` ([`WfpError::OwnedByAnotherSession`]), and
    /// so does deleting the other session's filters. Run one Dev engine
    /// session per machine.
    ///
    /// **Installed, Lab:** objects that already exist were left by an earlier
    /// session (the service before a restart or a crash) and are adopted:
    /// persistent objects belong to no session.
    pub fn ensure_provider_and_sublayer(&self) -> Result<Ensured, WfpError> {
        let transaction = self.begin_transaction()?;
        let ensured = self.ensure_in_transaction()?;
        transaction.commit()?;
        if self.mode.is_persistent() || (ensured.provider_created && ensured.sublayer_created) {
            self.mark_owner();
        }
        Ok(ensured)
    }

    /// Whether this session may add filters under its set's provider and
    /// sublayer, by this session's own bookkeeping (it does not ask the
    /// engine).
    ///
    /// **Dev:** whether this session created the provider and sublayer, by
    /// [`Engine::ensure_provider_and_sublayer`] or
    /// [`Engine::set_blocked_apps`], in a transaction that committed. `false`
    /// after a successful `ensure_provider_and_sublayer` means the objects
    /// were already there: another live RADAR-13 session owns them, and this
    /// session can add nothing (reason code `wfp.owned_by_another_session`).
    ///
    /// **Installed, Lab:** whether one of those two calls has committed on
    /// this session (creating or adopting the objects). `false` again after
    /// [`Engine::purge`].
    pub fn is_owner(&self) -> bool {
        self.owner.get()
    }

    /// Records that this session created (Dev) or created or adopted
    /// (persistent sets) both objects and the transaction has committed.
    pub(crate) fn mark_owner(&self) {
        self.owner.set(true);
    }

    /// Adds the provider and the sublayer inside the transaction the caller
    /// has open (see [`Engine::ensure_provider_and_sublayer`] for the
    /// stand-alone form).
    pub(crate) fn ensure_in_transaction(&self) -> Result<Ensured, WfpError> {
        let provider_created = self.add_provider()?;
        let sublayer_created =
            self.add_sublayer(self.mode.sublayer_key(), self.mode.sublayer_name(), self.mode.sublayer_weight())?;
        Ok(Ensured { provider_created, sublayer_created })
    }

    /// Adds the provider of the engine's set. `Ok(false)` when it already
    /// exists.
    fn add_provider(&self) -> Result<bool, WfpError> {
        let mut name = to_wide_nul(self.mode.provider_name());
        let mut description = to_wide_nul(PROVIDER_DESCRIPTION);
        let provider = FWPM_PROVIDER0 {
            providerKey: self.mode.provider_key().to_windows(),
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                description: PWSTR(description.as_mut_ptr()),
            },
            flags: self.mode.provider_flags(),
            ..Default::default()
        };
        // SAFETY: the handle is open; `provider` is fully initialised and its
        // string pointers refer to live NUL-terminated buffers; a null
        // security descriptor selects the default one.
        let result = unsafe { FwpmProviderAdd0(self.handle, &provider, None) };
        created_or_exists("FwpmProviderAdd0", result)
    }

    /// Adds a sublayer owned by the provider of the engine's set, with the
    /// set's sublayer flags. `Ok(false)` when a sublayer with this key
    /// already exists.
    fn add_sublayer(&self, key: Guid, name: &str, weight: u16) -> Result<bool, WfpError> {
        let mut name = to_wide_nul(name);
        let mut description = to_wide_nul(SUBLAYER_DESCRIPTION);
        let mut provider = self.mode.provider_key().to_windows();
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: key.to_windows(),
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                description: PWSTR(description.as_mut_ptr()),
            },
            flags: self.mode.sublayer_flags(),
            providerKey: &raw mut provider,
            weight,
            ..Default::default()
        };
        // SAFETY: the handle is open; `sublayer` is fully initialised; its
        // pointers refer to locals that outlive the call.
        let result = unsafe { FwpmSubLayerAdd0(self.handle, &sublayer, None) };
        created_or_exists("FwpmSubLayerAdd0", result)
    }

    /// Adds one filter described by `spec` and returns its run-time id.
    fn add_filter(&self, spec: &FilterSpec<'_>) -> Result<FilterId, WfpError> {
        const CALL: &str = "FwpmFilterAdd0";
        let mut id = 0u64;
        let result = with_filter(spec, |filter| {
            // SAFETY: the handle is open; `filter` and everything it points
            // to are kept alive by `with_filter` for the duration of this
            // closure; `id` is a valid out-pointer; a null security
            // descriptor selects the default one.
            unsafe { FwpmFilterAdd0(self.handle, filter, None, Some(&mut id)) }
        })?;
        match result {
            code::PROVIDER_NOT_FOUND | code::SUBLAYER_NOT_FOUND => Err(WfpError::NotPrepared { call: CALL }),
            other => check(CALL, other).map(|()| FilterId(id)),
        }
    }

    /// Reads one filter by run-time id: its description relative to the
    /// engine's set, and whether its provider key is the set's. `Ok(None)`
    /// when it does not exist.
    fn filter_by_id(&self, id: FilterId) -> Result<Option<(FilterInfo, bool)>, WfpError> {
        const CALL: &str = "FwpmFilterGetById0";
        let mut raw: *mut FWPM_FILTER0 = std::ptr::null_mut();
        // SAFETY: the handle is open and `raw` is a valid out-pointer.
        let result = unsafe { FwpmFilterGetById0(self.handle, id.0, &mut raw) };
        // SAFETY: on success `raw` is an engine allocation to be released
        // with `FwpmFreeMemory0`; otherwise it is null.
        let memory = unsafe { BfeMemory::adopt(raw) };
        if result == code::FILTER_NOT_FOUND {
            return Ok(None);
        }
        check(CALL, result)?;
        let filter = memory.get().ok_or(WfpError::MalformedReply { call: CALL })?;
        // SAFETY: `filter` was written by the WFP client library and stays
        // alive while `memory` does.
        Ok(Some(unsafe { (read_filter(filter, self.mode), is_own(filter, self.mode)) }))
    }

    /// Deletes one filter after reading it back and checking that its
    /// provider key is the engine's set's.
    pub(crate) fn remove_own_filter(&self, id: FilterId) -> Result<(), WfpError> {
        match self.filter_by_id(id)? {
            None => return Err(WfpError::FilterNotFound { id: id.0 }),
            Some((_, false)) => return Err(WfpError::ForeignFilter { id: id.0 }),
            Some((_, true)) => {}
        }
        // SAFETY: the handle is open; the id was just confirmed to name a
        // filter whose provider is the engine's set's.
        let result = unsafe { FwpmFilterDeleteById0(self.handle, id.0) };
        if result == code::FILTER_NOT_FOUND {
            return Err(WfpError::FilterNotFound { id: id.0 });
        }
        check("FwpmFilterDeleteById0", result)
    }

    /// Reads what [`crate::inbound`] needs to know about *any* filter, own or
    /// foreign, by run-time id, with one engine call (`FwpmFilterGetById0`).
    ///
    /// `Ok(None)` when no filter has this id: it was deleted (a net event
    /// arrives up to a second after the drop, and other products remove
    /// filters too), or the id is 0, which names no filter. Nothing is
    /// modified.
    pub fn filter_facts(&self, id: FilterId) -> Result<Option<FilterFacts>, WfpError> {
        const CALL: &str = "FwpmFilterGetById0";
        let mut raw: *mut FWPM_FILTER0 = std::ptr::null_mut();
        // SAFETY: the handle is open and `raw` is a valid out-pointer.
        let result = unsafe { FwpmFilterGetById0(self.handle, id.0, &mut raw) };
        // SAFETY: on success `raw` is an engine allocation to be released
        // with `FwpmFreeMemory0`; otherwise it is null.
        let memory = unsafe { BfeMemory::adopt(raw) };
        if result == code::FILTER_NOT_FOUND {
            return Ok(None);
        }
        check(CALL, result)?;
        let filter = memory.get().ok_or(WfpError::MalformedReply { call: CALL })?;
        // SAFETY: `filter` was written by the WFP client library and stays
        // alive while `memory` does.
        Ok(Some(unsafe { read_facts(filter) }))
    }

    /// Looks up one filter of the engine's set by run-time id with a single
    /// engine call.
    ///
    /// Returns `Ok(None)` when no filter has this id (it was removed, or the
    /// Dev session that owned it has ended) *and* when the id belongs to a
    /// filter of another provider, including another RADAR-13 set. This is
    /// the cheap way to check that a rule is still in force;
    /// [`Engine::list_own_filters`] walks the whole engine.
    pub fn own_filter(&self, id: FilterId) -> Result<Option<FilterInfo>, WfpError> {
        Ok(self.filter_by_id(id)?.and_then(|(info, own)| own.then_some(info)))
    }

    /// Lists every filter whose provider key is the engine's set's
    /// ([`WfpMode::provider_key`]), whichever session added it and in
    /// whichever layer it sits.
    ///
    /// The call walks through *all* filters of the engine and keeps the own
    /// ones, so its cost grows with the total number of filters on the
    /// machine (measured on Windows 11 26200: 843 filters, about 50 ms). It
    /// is not a snapshot: filters added or removed by other sessions during
    /// the walk may or may not be included. Called inside an open transaction
    /// of this session it also shows that transaction's uncommitted changes.
    ///
    /// # Errors
    /// [`WfpError::TooManyFilters`] when more than [`MAX_LISTED_FILTERS`] own
    /// filters exist.
    pub fn list_own_filters(&self) -> Result<Vec<FilterInfo>, WfpError> {
        self.scan_filters(self.mode).map(|(filters, _)| filters)
    }

    /// [`Engine::objects_of`] the engine's own set. On a machine where no
    /// session of the Dev set is alive and no persistent objects were left,
    /// everything is expected to be absent/empty.
    pub fn own_objects(&self) -> Result<OwnObjects, WfpError> {
        self.objects_of(self.mode)
    }

    /// Reports whether the provider and the sublayer of the object set
    /// `mode` exist (and carry their `PERSISTENT` flag) and lists the set's
    /// filters, whatever the engine's own set is.
    ///
    /// Read-only: nothing is added, modified or deleted, so a session of any
    /// set may count the objects of every set (the lab does that before and
    /// after a run). Cost, consistency and the cap as for
    /// [`Engine::list_own_filters`].
    pub fn objects_of(&self, mode: WfpMode) -> Result<OwnObjects, WfpError> {
        let provider = self.provider_flags(mode.provider_key())?;
        let sublayer = self.sublayer_info(mode.sublayer_key())?;
        let (filters, filters_scanned) = self.scan_filters(mode)?;
        Ok(OwnObjects {
            mode,
            provider_present: provider.is_some(),
            provider_persistent: provider.is_some_and(|flags| flags & FWPM_PROVIDER_FLAG_PERSISTENT != 0),
            sublayer_present: sublayer.is_some(),
            sublayer_persistent: sublayer.is_some_and(|info| info.flags & FWPM_SUBLAYER_FLAG_PERSISTENT != 0),
            filters,
            filters_scanned,
        })
    }

    /// The facts ([`FilterFacts`]) of every filter of the engine, own or
    /// foreign, for which `keep` returns true, in the engine's enumeration
    /// order. Nothing is modified.
    ///
    /// Cost and consistency as for [`Engine::list_own_filters`]: the call
    /// walks all filters of the machine.
    ///
    /// # Errors
    /// [`WfpError::TooManyFilters`] when more than [`MAX_LISTED_FILTERS`]
    /// filters are kept.
    pub fn filter_facts_where(&self, mut keep: impl FnMut(&FilterFacts) -> bool) -> Result<Vec<FilterFacts>, WfpError> {
        let mut kept = Vec::new();
        self.walk_filters(|filter| {
            // SAFETY: `walk_filters` hands out filters written by the WFP
            // client library, alive for this call.
            let facts = unsafe { read_facts(filter) };
            if keep(&facts) {
                if kept.len() >= MAX_LISTED_FILTERS {
                    return Err(WfpError::TooManyFilters { limit: MAX_LISTED_FILTERS });
                }
                kept.push(facts);
            }
            Ok(())
        })?;
        Ok(kept)
    }

    fn scan_filters(&self, mode: WfpMode) -> Result<(Vec<FilterInfo>, u64), WfpError> {
        let mut own = Vec::new();
        let scanned = self.walk_filters(|filter| {
            // SAFETY: `walk_filters` hands out filters written by the WFP
            // client library, alive for this call.
            if unsafe { is_own(filter, mode) } {
                // SAFETY: as above.
                push_bounded(&mut own, unsafe { read_filter(filter, mode) }, MAX_LISTED_FILTERS)?;
            }
            Ok(())
        })?;
        Ok((own, scanned))
    }

    /// Calls `visit` for every filter of the engine and returns how many
    /// there were. The reference is valid only during the call.
    pub(crate) fn walk_filters(
        &self,
        mut visit: impl FnMut(&FWPM_FILTER0) -> Result<(), WfpError>,
    ) -> Result<u64, WfpError> {
        const CALL: &str = "FwpmFilterEnum0";
        let mut enum_handle = HANDLE::default();
        // SAFETY: the handle is open; a null template enumerates every
        // filter; `enum_handle` is a valid out-pointer.
        let result = unsafe { FwpmFilterCreateEnumHandle0(self.handle, None, &mut enum_handle) };
        check("FwpmFilterCreateEnumHandle0", result)?;
        let _guard = FilterEnumGuard { engine: self.handle, handle: enum_handle };

        let mut scanned = 0u64;
        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
            let mut returned = 0u32;
            // SAFETY: both handles are open (the guard destroys the
            // enumeration handle only after the loop); the two out-pointers
            // are valid.
            let result = unsafe { FwpmFilterEnum0(self.handle, enum_handle, ENUM_PAGE, &mut entries, &mut returned) };
            // SAFETY: on success `entries` is one engine allocation holding
            // the pointer array and the filters; otherwise it is null.
            let page = unsafe { BfeMemory::adopt(entries) };
            check(CALL, result)?;
            if returned == 0 {
                break;
            }
            if page.as_ptr().is_null() || returned > ENUM_PAGE {
                return Err(WfpError::MalformedReply { call: CALL });
            }
            for index in 0..returned as usize {
                // SAFETY: the engine returned `returned` (<= ENUM_PAGE)
                // entries, so `index` is inside the pointer array owned by
                // `page`.
                let entry = unsafe { *page.as_ptr().add(index) };
                // SAFETY: each entry is null or points to a filter inside
                // the same allocation, alive while `page` is.
                let Some(filter) = (unsafe { entry.as_ref() }) else {
                    continue;
                };
                scanned += 1;
                visit(filter)?;
            }
            if returned < ENUM_PAGE {
                break;
            }
            if scanned > MAX_SCANNED_FILTERS {
                return Err(WfpError::MalformedReply { call: CALL });
            }
        }
        Ok(scanned)
    }

    /// The flags of the provider with this key, or `None` when it does not
    /// exist.
    pub(crate) fn provider_flags(&self, key: Guid) -> Result<Option<u32>, WfpError> {
        const CALL: &str = "FwpmProviderGetByKey0";
        let key = key.to_windows();
        let mut raw: *mut FWPM_PROVIDER0 = std::ptr::null_mut();
        // SAFETY: the handle is open; `key` and `raw` are valid for the call.
        let result = unsafe { FwpmProviderGetByKey0(self.handle, &key, &mut raw) };
        // SAFETY: on success `raw` is an engine allocation; otherwise null.
        let memory = unsafe { BfeMemory::adopt(raw) };
        if result == code::PROVIDER_NOT_FOUND {
            return Ok(None);
        }
        check(CALL, result)?;
        let provider = memory.get().ok_or(WfpError::MalformedReply { call: CALL })?;
        Ok(Some(provider.flags))
    }

    /// What the engine says about the sublayer with this key, or `None` when
    /// it does not exist.
    pub(crate) fn sublayer_info(&self, key: Guid) -> Result<Option<SublayerInfo>, WfpError> {
        const CALL: &str = "FwpmSubLayerGetByKey0";
        let key = key.to_windows();
        let mut raw: *mut FWPM_SUBLAYER0 = std::ptr::null_mut();
        // SAFETY: the handle is open; `key` and `raw` are valid for the call.
        let result = unsafe { FwpmSubLayerGetByKey0(self.handle, &key, &mut raw) };
        // SAFETY: on success `raw` is an engine allocation; otherwise null.
        let memory = unsafe { BfeMemory::adopt(raw) };
        if result == code::SUBLAYER_NOT_FOUND {
            return Ok(None);
        }
        check(CALL, result)?;
        let sublayer = memory.get().ok_or(WfpError::MalformedReply { call: CALL })?;
        // SAFETY: `providerKey` of a sublayer returned by the engine is null
        // or points to a GUID inside the same allocation, alive while
        // `memory` is.
        let provider = unsafe { sublayer.providerKey.as_ref() }.map(Guid::from_windows);
        Ok(Some(SublayerInfo { weight: sublayer.weight, flags: sublayer.flags, provider }))
    }

    /// Weight of the sublayer with this key, or `None` when it does not exist.
    fn sublayer_weight(&self, key: Guid) -> Result<Option<u16>, WfpError> {
        Ok(self.sublayer_info(key)?.map(|info| info.weight))
    }

    /// Reads the weights of the sublayer of the engine's set and of the
    /// Windows Firewall sublayer.
    ///
    /// The order does not change *whether* traffic is blocked (a block in
    /// either sublayer blocks). It decides which filter a drop is attributed
    /// to when both would block: the sublayer with the higher weight is
    /// evaluated first and its hard block ends the evaluation, so the net
    /// event names that sublayer's filter.
    pub fn sublayer_weights(&self) -> Result<SublayerWeights, WfpError> {
        Ok(SublayerWeights {
            own: self.sublayer_weight(self.mode.sublayer_key())?,
            windows_firewall: self.sublayer_weight(Guid::from_windows(&FWPM_SUBLAYER_MPSSVC_WF))?,
        })
    }

    /// Asks the running engine for the run-time identifier of `layer`.
    /// Expected to equal [`Layer::runtime_id`]; exposed so that a service can
    /// verify the built-in numbering at start-up instead of trusting it.
    pub fn layer_runtime_id(&self, layer: Layer) -> Result<u16, WfpError> {
        self.layer_runtime_id_by_key(layer.key())
    }

    /// Asks the running engine for the run-time identifier of the layer with
    /// this management key (any layer, for example one of
    /// [`crate::BUILTIN_LAYERS`]).
    ///
    /// # Errors
    /// [`WfpError::Api`] with `FWP_E_LAYER_NOT_FOUND` for an unknown key.
    pub fn layer_runtime_id_by_key(&self, key: Guid) -> Result<u16, WfpError> {
        const CALL: &str = "FwpmLayerGetByKey0";
        let key = key.to_windows();
        let mut raw: *mut FWPM_LAYER0 = std::ptr::null_mut();
        // SAFETY: the handle is open; `key` and `raw` are valid for the call.
        let result = unsafe { FwpmLayerGetByKey0(self.handle, &key, &mut raw) };
        // SAFETY: on success `raw` is an engine allocation; otherwise null.
        let memory = unsafe { BfeMemory::adopt(raw) };
        check(CALL, result)?;
        let info = memory.get().ok_or(WfpError::MalformedReply { call: CALL })?;
        Ok(info.layerId)
    }

    /// Reads whether the engine collects net events and which optional event
    /// classes are switched on. The crate never changes these options: when
    /// collection is off it is reported here and by
    /// [`WfpError::NetEventsDisabled`] on subscription, not "fixed".
    pub fn net_event_options(&self) -> Result<NetEventOptions, WfpError> {
        Ok(NetEventOptions {
            collection_enabled: self.option_u32(FWPM_ENGINE_COLLECT_NET_EVENTS)? != 0,
            match_any_keywords: self.option_u32(FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS)?,
        })
    }

    /// Whether the engine collects net events right now
    /// (`FWPM_ENGINE_COLLECT_NET_EVENTS`), read with one engine call.
    ///
    /// When this is `false`, refusals still happen but none is reported: no
    /// [`crate::NetDrop`] is delivered, so the service must show the `wfp`
    /// source as degraded with the reason `wfp.net_events_disabled` instead
    /// of showing "no blocked attempts". The crate never switches collection
    /// on (that would change the configuration of the machine).
    ///
    /// The option belongs to the engine, not to this session, and an
    /// administrator can change it at any time (`netsh wfp set options
    /// netevents=off`), so the answer describes the moment of the call. A
    /// service should ask at start and again whenever it reports health.
    /// Measured on Windows 11 26200.9974: collection is on by default.
    pub fn net_events_collected(&self) -> Result<bool, WfpError> {
        Ok(self.option_u32(FWPM_ENGINE_COLLECT_NET_EVENTS)? != 0)
    }

    /// [`Engine::net_events_collected`] as a health check:
    /// `Err(`[`WfpError::NetEventsDisabled`]`)` when collection is off, so
    /// that [`WfpError::reason`] yields `wfp.net_events_disabled` on the same
    /// path as every other failure.
    pub fn check_net_events(&self) -> Result<(), WfpError> {
        if self.net_events_collected()? { Ok(()) } else { Err(WfpError::NetEventsDisabled) }
    }

    pub(crate) fn option_u32(&self, option: FWPM_ENGINE_OPTION) -> Result<u32, WfpError> {
        const CALL: &str = "FwpmEngineGetOption0";
        let mut raw: *mut FWP_VALUE0 = std::ptr::null_mut();
        // SAFETY: the handle is open and `raw` is a valid out-pointer.
        let result = unsafe { FwpmEngineGetOption0(self.handle, option, &mut raw) };
        // SAFETY: on success `raw` is an engine allocation; otherwise null.
        let memory = unsafe { BfeMemory::adopt(raw) };
        check(CALL, result)?;
        let value = memory.get().ok_or(WfpError::MalformedReply { call: CALL })?;
        if value.r#type != FWP_UINT32 {
            return Err(WfpError::MalformedReply { call: CALL });
        }
        // SAFETY: the type tag says the union holds a `u32`.
        Ok(unsafe { value.Anonymous.uint32 })
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: `self.handle` was returned by `FwpmEngineOpen0`, is closed
        // nowhere else, and no borrow of the engine (transaction,
        // subscription) can still exist when `drop` runs. Closing ends the
        // session; for a dynamic (Dev) session the engine then deletes the
        // session's objects, for a persistent set it deletes nothing.
        // A failure cannot be handled here and leaves nothing to release.
        let _ = unsafe { FwpmEngineClose0(self.handle) };
    }
}

/// An open read/write transaction; the only place where filters are added
/// and removed.
///
/// Everything done through one guard is applied atomically by
/// [`Transaction::commit`]. Dropping the guard without committing aborts the
/// transaction and none of its changes take effect.
#[derive(Debug)]
#[must_use = "a transaction that is dropped without commit() is aborted"]
pub struct Transaction<'e> {
    engine: &'e Engine,
    finished: bool,
}

impl Transaction<'_> {
    /// Adds a filter that applies `action` to the connection attempts of one
    /// executable at one layer, in the sublayer of the engine's object set.
    ///
    /// * `app` scopes the filter to one image path; there is no way to add a
    ///   filter without it. In the Lab set the path must lie under a
    ///   `target` directory ([`crate::lab_path_allowed`]).
    /// * `weight` orders filters *inside the set's sublayer*: among the
    ///   filters that match an attempt, the one with the highest weight
    ///   decides. Two filters with equal weight are ordered by the engine in
    ///   an unspecified way, so give a block and a permit for the same
    ///   program different weights. Weight has no influence on other
    ///   sublayers.
    /// * `name` is shown by system tools (`netsh wfp show filters`); it must
    ///   be non-empty, free of NUL and at most [`MAX_NAME_UNITS`] UTF-16
    ///   code units.
    ///
    /// The filter is persistent exactly when the set is (Installed, Lab) and
    /// never boot-time. It takes effect when the transaction commits. From
    /// then on it decides new connection attempts of the program, and it also
    /// reaches connections the program already has: the engine re-authorises
    /// an existing flow at its next packet, so a new `Block` cuts established
    /// connections of that program (measured; see "Existing connections" in
    /// the crate documentation).
    ///
    /// The filter is machine-wide: it reaches every process started from the
    /// image, whoever runs it. [`Transaction::add_scoped_app_filter`] adds one
    /// that reaches one user's processes only.
    ///
    /// # Errors
    /// [`WfpError::InvalidName`]; [`WfpError::LabAppRefused`];
    /// [`WfpError::NotPrepared`] when the provider or sublayer is missing;
    /// [`WfpError::AccessDenied`] without elevation; [`WfpError::Api`]
    /// otherwise.
    pub fn add_app_filter(
        &self,
        layer: Layer,
        app: &AppId,
        action: Action,
        weight: u64,
        name: &str,
    ) -> Result<FilterId, WfpError> {
        self.add_scoped_app_filter(layer, app, None, action, weight, name)
    }

    /// [`Transaction::add_app_filter`] with a user scope: with `Some(user)`
    /// the filter gets a second condition, `FWPM_CONDITION_ALE_USER_ID`
    /// matching `user` (an access check against the descriptor of the
    /// [`crate::user`] module), so it decides only the attempts of processes
    /// whose token carries that user (or that group; see the module). `None`
    /// is exactly [`Transaction::add_app_filter`].
    ///
    /// Everything else, including the errors, as for
    /// [`Transaction::add_app_filter`].
    pub fn add_scoped_app_filter(
        &self,
        layer: Layer,
        app: &AppId,
        user: Option<&UserSid>,
        action: Action,
        weight: u64,
        name: &str,
    ) -> Result<FilterId, WfpError> {
        let mode = self.engine.mode;
        self.engine.add_filter(&FilterSpec {
            mode,
            sublayer: mode.sublayer_key(),
            layer,
            action,
            weight,
            name,
            app,
            user,
        })
    }

    /// Deletes a filter of the engine's object set.
    ///
    /// The filter is looked up first and deleted only if its provider key is
    /// the set's ([`WfpMode::provider_key`]); a filter of the system, of
    /// another product or of another RADAR-13 set is refused with
    /// [`WfpError::ForeignFilter`] and left untouched. Removing a block is
    /// the "user allowed" step of the deny/retry sequence: after the commit,
    /// a new attempt by the program is no longer stopped by it. Connections
    /// that the block has already cut do not come back.
    ///
    /// # Errors
    /// [`WfpError::FilterNotFound`] when no such filter exists (for example
    /// because the Dev session that owned it has ended);
    /// [`WfpError::ForeignFilter`] when it is not a filter of this set;
    /// [`WfpError::OwnedByAnotherSession`] when it is a Dev filter of
    /// another live session.
    pub fn remove_filter(&self, id: FilterId) -> Result<(), WfpError> {
        self.engine.remove_own_filter(id)
    }

    /// Applies every change made through this guard, atomically.
    ///
    /// On failure nothing is applied: the transaction is aborted when the
    /// consumed guard is dropped.
    pub fn commit(mut self) -> Result<(), WfpError> {
        // SAFETY: the engine handle is open for the lifetime of the borrow
        // held by `self`, and this session has a transaction in progress.
        let result = unsafe { FwpmTransactionCommit0(self.engine.handle) };
        check("FwpmTransactionCommit0", result)?;
        self.finished = true;
        Ok(())
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if !self.finished {
            // SAFETY: the engine handle is open for the lifetime of the
            // borrow held by `self`. If the transaction is already gone
            // (a failed commit may have ended it) the call only returns
            // FWP_E_NO_TXN_IN_PROGRESS, which is ignored.
            let _ = unsafe { FwpmTransactionAbort0(self.engine.handle) };
        }
    }
}

/// Destroys a filter enumeration handle when the scan ends, however it ends.
struct FilterEnumGuard {
    engine: HANDLE,
    handle: HANDLE,
}

impl Drop for FilterEnumGuard {
    fn drop(&mut self) {
        // SAFETY: `handle` was returned by `FwpmFilterCreateEnumHandle0` on
        // `engine`, which is still open because the guard lives inside a
        // method that borrows the `Engine`; it is destroyed exactly once.
        let _ = unsafe { FwpmFilterDestroyEnumHandle0(self.engine, self.handle) };
    }
}

/// Everything that distinguishes one filter this crate adds from another.
struct FilterSpec<'a> {
    /// The object set: provider key and flags.
    mode: WfpMode,
    /// The sublayer: the set's, except in live tests of arbitration.
    sublayer: Guid,
    layer: Layer,
    action: Action,
    weight: u64,
    name: &'a str,
    app: &'a AppId,
    /// The user scope; `None` for a machine-wide filter.
    user: Option<&'a UserSid>,
}

/// Builds the session description passed to `FwpmEngineOpen0` for `mode`:
/// its flags are [`WfpMode::session_flags`] (dynamic for Dev only).
fn session_for(mode: WfpMode, name: &mut [u16], description: &mut [u16]) -> FWPM_SESSION0 {
    FWPM_SESSION0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            description: PWSTR(description.as_mut_ptr()),
        },
        flags: mode.session_flags(),
        txnWaitTimeoutInMSec: TXN_WAIT_TIMEOUT_MS,
        ..Default::default()
    }
}

/// Validates a filter display name and encodes it as NUL-terminated UTF-16.
fn encode_name(name: &str) -> Result<Vec<u16>, WfpError> {
    let invalid = |reason| WfpError::InvalidName { reason };
    if name.is_empty() {
        return Err(invalid(NameProblem::Empty));
    }
    if name.contains('\0') {
        return Err(invalid(NameProblem::ContainsNul));
    }
    let wide = to_wide_nul(name);
    if wide.len() - 1 > MAX_NAME_UNITS {
        return Err(invalid(NameProblem::TooLong));
    }
    Ok(wide)
}

/// Builds the `FWPM_FILTER0` for `spec` and hands it to `call`. Every buffer
/// the structure points to lives on this function's stack until `call`
/// returns.
///
/// This is the single place where a filter is shaped, so the invariants hold
/// for every filter the crate can add: the first condition is "application
/// identifier equals `spec.app`"; a second one, "user matches the descriptor
/// of `spec.user`", exists exactly when `spec.user` is given; there is no
/// third. Provider key and flags are those of `spec.mode`
/// ([`WfpMode::provider_key`], [`WfpMode::filter_flags`]), and in the Lab set
/// only an application under a `target` directory is accepted.
fn with_filter<R>(spec: &FilterSpec<'_>, call: impl FnOnce(&FWPM_FILTER0) -> R) -> Result<R, WfpError> {
    let mut name = encode_name(spec.name)?;
    if spec.mode == WfpMode::Lab && !lab_path_allowed(spec.app.nt_path()) {
        return Err(WfpError::LabAppRefused { path: spec.app.nt_path().to_string() });
    }
    let mut description = to_wide_nul(FILTER_DESCRIPTION);
    let mut provider = spec.mode.provider_key().to_windows();
    let mut weight = spec.weight;
    let mut app_bytes = spec.app.as_blob().to_vec();
    let size = u32::try_from(app_bytes.len()).map_err(|_| WfpError::InvalidPath { reason: PathProblem::TooLong })?;
    let mut blob = FWP_BYTE_BLOB { size, data: app_bytes.as_mut_ptr() };
    // The descriptor is at most 108 bytes (`crate::user`), so its size fits.
    let mut user_bytes = spec.user.map(user_descriptor).unwrap_or_default();
    let user_size = u32::try_from(user_bytes.len()).unwrap_or(u32::MAX);
    let mut user_blob = FWP_BYTE_BLOB { size: user_size, data: user_bytes.as_mut_ptr() };
    let mut conditions = [
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: &raw mut blob },
            },
        },
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_USER_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 { sd: &raw mut user_blob },
            },
        },
    ];
    // The user condition is passed only when there is a user: the engine
    // reads `numFilterConditions` entries and no more.
    let count: u32 = if spec.user.is_some() { 2 } else { 1 };
    let filter = FWPM_FILTER0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            description: PWSTR(description.as_mut_ptr()),
        },
        flags: spec.mode.filter_flags(),
        providerKey: &raw mut provider,
        layerKey: spec.layer.key().to_windows(),
        subLayerKey: spec.sublayer.to_windows(),
        weight: FWP_VALUE0 { r#type: FWP_UINT64, Anonymous: FWP_VALUE0_0 { uint64: &raw mut weight } },
        numFilterConditions: count,
        filterCondition: conditions.as_mut_ptr(),
        action: FWPM_ACTION0 { r#type: spec.action.to_windows(), ..Default::default() },
        ..Default::default()
    };
    Ok(call(&filter))
}

/// Interprets the result of `FwpmEngineOpen0`: access denied keeps its own
/// variant, every other failure means "no engine session could be had".
fn open_result(result: u32) -> Result<(), WfpError> {
    match result {
        code::SUCCESS => Ok(()),
        code::ACCESS_DENIED => Err(WfpError::AccessDenied { call: "FwpmEngineOpen0" }),
        other => Err(WfpError::EngineUnavailable { code: other }),
    }
}

/// Interprets the result of an "add" call for an object that may already
/// exist: `Ok(true)` created, `Ok(false)` already there.
fn created_or_exists(call: &'static str, result: u32) -> Result<bool, WfpError> {
    if result == code::ALREADY_EXISTS {
        return Ok(false);
    }
    check(call, result).map(|()| true)
}

/// Appends `item` unless `list` already holds `limit` entries.
fn push_bounded(list: &mut Vec<FilterInfo>, item: FilterInfo, limit: usize) -> Result<(), WfpError> {
    if list.len() >= limit {
        return Err(WfpError::TooManyFilters { limit });
    }
    list.push(item);
    Ok(())
}

/// The filter's provider key, if it has one.
///
/// # Safety
/// `filter.providerKey` must be null or point to a readable GUID.
pub(crate) unsafe fn provider_of(filter: &FWPM_FILTER0) -> Option<Guid> {
    // SAFETY: guaranteed by the caller.
    unsafe { filter.providerKey.as_ref() }.map(Guid::from_windows)
}

/// Whether the filter's provider key is the provider key of `mode`.
///
/// # Safety
/// `filter.providerKey` must be null or point to a readable GUID.
unsafe fn is_own(filter: &FWPM_FILTER0, mode: WfpMode) -> bool {
    // SAFETY: guaranteed by the caller.
    let provider = unsafe { provider_of(filter) };
    provider == Some(mode.provider_key())
}

/// Copies the fields this crate reports out of a filter returned by the
/// engine; `in_own_sublayer` is relative to the sublayer of `mode`.
///
/// # Safety
/// `filter` must be a structure produced by the WFP client library (or one
/// that upholds the same invariants): `displayData.name` null or
/// NUL-terminated, `filterCondition` null or valid for `numFilterConditions`
/// entries, and every pointer inside a value valid for the type its tag
/// announces.
unsafe fn read_filter(filter: &FWPM_FILTER0, mode: WfpMode) -> FilterInfo {
    // SAFETY: the name is null or NUL-terminated (caller's contract).
    let name = unsafe { read_wide(filter.displayData.name.0, MAX_NAME_READ) };
    let layer_key = Guid::from_windows(&filter.layerKey);
    FilterInfo {
        id: FilterId(filter.filterId),
        key: Guid::from_windows(&filter.filterKey),
        name,
        layer: Layer::from_key(layer_key),
        layer_key,
        action: Action::from_windows(FWP_ACTION_TYPE(filter.action.r#type.0)),
        // SAFETY: forwarded caller's contract.
        app_path: unsafe { read_app_condition(filter) },
        // SAFETY: forwarded caller's contract.
        user: unsafe { read_user_condition(filter) },
        conditions: filter.numFilterConditions,
        // SAFETY: forwarded caller's contract.
        weight: unsafe { read_u64_value(&filter.weight) },
        in_own_sublayer: Guid::from_windows(&filter.subLayerKey) == mode.sublayer_key(),
        persistent: filter.flags.0 & FWPM_FILTER_FLAG_PERSISTENT.0 != 0,
        boot_time: filter.flags.0 & FWPM_FILTER_FLAG_BOOTTIME.0 != 0,
    }
}

/// Copies the facts [`crate::inbound`] classifies by out of a filter returned
/// by the engine.
///
/// # Safety
/// As for [`read_filter`]; in addition `providerKey` must be null or point
/// to a readable GUID.
unsafe fn read_facts(filter: &FWPM_FILTER0) -> FilterFacts {
    // SAFETY: the name is null or NUL-terminated (caller's contract).
    let name = unsafe { read_wide(filter.displayData.name.0, MAX_NAME_READ) };
    FilterFacts {
        id: FilterId(filter.filterId),
        key: Guid::from_windows(&filter.filterKey),
        name,
        // SAFETY: null or a readable GUID (caller's contract).
        provider: unsafe { provider_of(filter) },
        layer_key: Guid::from_windows(&filter.layerKey),
        sublayer_key: Guid::from_windows(&filter.subLayerKey),
        action_type: filter.action.r#type.0,
        callout_key: (filter.action.r#type.0 & FWP_ACTION_FLAG_CALLOUT != 0).then(|| {
            // SAFETY: for an action with the callout flag the union holds the
            // callout key; both union members are plain GUIDs, so any bit
            // pattern is a valid GUID.
            Guid::from_windows(unsafe { &filter.action.Anonymous.calloutKey })
        }),
        // SAFETY: forwarded caller's contract.
        local_port_equals: unsafe { read_local_port_condition(filter) },
    }
}

/// The value of the filter's first `FWPM_CONDITION_IP_LOCAL_PORT ==
/// <uint16>` condition. At the ICMP-error layers the local-port field holds
/// the ICMP type.
///
/// # Safety
/// As for [`read_filter`].
unsafe fn read_local_port_condition(filter: &FWPM_FILTER0) -> Option<u16> {
    if filter.filterCondition.is_null() {
        return None;
    }
    let count = usize::try_from(filter.numFilterConditions).ok()?.min(MAX_CONDITIONS_READ);
    for index in 0..count {
        // SAFETY: `index < numFilterConditions`, so the entry is inside the
        // condition array (caller's contract).
        let condition = unsafe { &*filter.filterCondition.add(index) };
        if condition.fieldKey == FWPM_CONDITION_IP_LOCAL_PORT
            && condition.matchType == FWP_MATCH_EQUAL
            && condition.conditionValue.r#type == FWP_UINT16
        {
            // SAFETY: the type tag says the union holds a `u16` by value.
            return Some(unsafe { condition.conditionValue.Anonymous.uint16 });
        }
    }
    None
}

/// The path in the filter's first application-identifier condition with
/// the match "equal" (a filter that matches every *other* application is not
/// a filter of this application).
///
/// # Safety
/// As for [`read_filter`].
unsafe fn read_app_condition(filter: &FWPM_FILTER0) -> Option<String> {
    if filter.filterCondition.is_null() {
        return None;
    }
    let count = usize::try_from(filter.numFilterConditions).ok()?.min(MAX_CONDITIONS_READ);
    for index in 0..count {
        // SAFETY: `index < numFilterConditions`, so the entry is inside the
        // condition array (caller's contract).
        let condition = unsafe { &*filter.filterCondition.add(index) };
        if condition.fieldKey != FWPM_CONDITION_ALE_APP_ID
            || condition.matchType != FWP_MATCH_EQUAL
            || condition.conditionValue.r#type != FWP_BYTE_BLOB_TYPE
        {
            continue;
        }
        // SAFETY: the type tag says the union holds a byte-blob pointer.
        let blob = unsafe { condition.conditionValue.Anonymous.byteBlob.as_ref() }?;
        // SAFETY: a blob returned by the engine points to `size` bytes.
        let bytes = unsafe { copy_blob(blob, MAX_APP_ID_BYTES) }?;
        return decode_nt_path(&bytes);
    }
    None
}

/// The user of the filter's first user condition (`FWPM_CONDITION_ALE_USER_ID`,
/// match "equal", a security descriptor), when the descriptor has the shape
/// [`crate::user::user_of_descriptor`] recognises. Descriptors longer than
/// [`MAX_DESCRIPTOR_BYTES`] are not copied.
///
/// # Safety
/// As for [`read_filter`].
unsafe fn read_user_condition(filter: &FWPM_FILTER0) -> Option<UserSid> {
    if filter.filterCondition.is_null() {
        return None;
    }
    let count = usize::try_from(filter.numFilterConditions).ok()?.min(MAX_CONDITIONS_READ);
    for index in 0..count {
        // SAFETY: `index < numFilterConditions`, so the entry is inside the
        // condition array (caller's contract).
        let condition = unsafe { &*filter.filterCondition.add(index) };
        if condition.fieldKey != FWPM_CONDITION_ALE_USER_ID
            || condition.matchType != FWP_MATCH_EQUAL
            || condition.conditionValue.r#type != FWP_SECURITY_DESCRIPTOR_TYPE
        {
            continue;
        }
        // SAFETY: the type tag says the union holds a pointer to a blob with
        // the self-relative descriptor.
        let blob = unsafe { condition.conditionValue.Anonymous.sd.as_ref() }?;
        // SAFETY: a blob returned by the engine points to `size` bytes.
        let bytes = unsafe { copy_blob(blob, MAX_DESCRIPTOR_BYTES) }?;
        return user_of_descriptor(&bytes);
    }
    None
}

/// The number in a `FWP_UINT64` value; `None` for any other type.
///
/// # Safety
/// If the type tag is `FWP_UINT64` the pointer in the union must be null or
/// point to a readable `u64`.
unsafe fn read_u64_value(value: &FWP_VALUE0) -> Option<u64> {
    if value.r#type != FWP_UINT64 {
        return None;
    }
    // SAFETY: the type tag says the union holds a `*mut u64`; null is handled.
    unsafe { value.Anonymous.uint64.cast::<u64>().as_ref() }.copied()
}

#[cfg(test)]
pub(crate) mod live_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::appid::blob_for_tests;
    use crate::guid::{PROVIDER_KEY, SUBLAYER_KEY};
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FWPM_FILTER_FLAG_NONE,
        FWPM_FILTER_FLAGS, FWPM_SESSION_FLAG_DYNAMIC,
    };

    /// Under a `target` directory, so that the Lab set accepts it too.
    const TEST_APP: &str = r"\device\harddiskvolume3\lab\target\debug\app.exe";

    fn test_app() -> AppId {
        AppId::from_blob(blob_for_tests(TEST_APP)).unwrap()
    }

    fn spec<'a>(app: &'a AppId, name: &'a str) -> FilterSpec<'a> {
        FilterSpec {
            mode: WfpMode::Dev,
            sublayer: SUBLAYER_KEY,
            layer: Layer::ConnectV6,
            action: Action::Block,
            weight: 77,
            name,
            app,
            user: None,
        }
    }

    /// A made-up local account SID.
    fn test_user() -> UserSid {
        UserSid::parse("S-1-5-21-1111111111-2222222222-3333333333-1001").unwrap()
    }

    /// The condition at `index` of a filter built by `with_filter`.
    ///
    /// # Safety
    /// `filter` must come from `with_filter` and `index` be below its
    /// condition count.
    unsafe fn condition_at(filter: &FWPM_FILTER0, index: usize) -> &FWPM_FILTER_CONDITION0 {
        // SAFETY: guaranteed by the caller.
        unsafe { &*filter.filterCondition.add(index) }
    }

    #[test]
    fn a_dev_session_is_dynamic_and_nothing_else() {
        let mut name = to_wide_nul("n");
        let mut description = to_wide_nul("d");
        let session = session_for(WfpMode::Dev, &mut name, &mut description);
        assert_eq!(session.flags, FWPM_SESSION_FLAG_DYNAMIC);
        assert_eq!(session.flags, 1);
        assert_eq!(session.txnWaitTimeoutInMSec, TXN_WAIT_TIMEOUT_MS);
        assert_eq!(session.processId, 0);
        assert!(session.sid.is_null());
        assert!(!session.kernelMode.as_bool());
    }

    #[test]
    fn a_persistent_set_opens_a_plain_session() {
        for mode in [WfpMode::Installed, WfpMode::Lab] {
            let mut name = to_wide_nul("n");
            let mut description = to_wide_nul("d");
            let session = session_for(mode, &mut name, &mut description);
            assert_eq!(session.flags, 0, "{mode}: not dynamic and nothing else");
            assert_eq!(session.txnWaitTimeoutInMSec, TXN_WAIT_TIMEOUT_MS);
            assert!(session.sid.is_null());
            assert!(!session.kernelMode.as_bool());
        }
    }

    #[test]
    fn dev_filters_are_never_persistent_boot_time_or_hard_permits() {
        let app = test_app();
        with_filter(&spec(&app, "dev"), |filter| {
            assert_eq!(filter.flags, FWPM_FILTER_FLAG_NONE);
            assert_eq!(filter.flags.0 & FWPM_FILTER_FLAG_PERSISTENT.0, 0);
            assert_eq!(filter.flags.0 & FWPM_FILTER_FLAG_BOOTTIME.0, 0);
            assert_eq!(filter.flags.0 & FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT.0, 0);
        })
        .unwrap();
    }

    #[test]
    fn a_persistent_set_shapes_persistent_filters_under_its_own_keys() {
        let app = test_app();
        for mode in [WfpMode::Installed, WfpMode::Lab] {
            let spec = FilterSpec { mode, sublayer: mode.sublayer_key(), ..spec(&app, "persistent") };
            let (info, own_by_set) = with_filter(&spec, |filter| {
                assert_eq!(filter.flags, FWPM_FILTER_FLAG_PERSISTENT, "{mode}");
                assert_eq!(filter.flags.0 & FWPM_FILTER_FLAG_BOOTTIME.0, 0);
                assert_eq!(filter.flags.0 & FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT.0, 0);
                // SAFETY: `with_filter` points the field at a live GUID.
                assert_eq!(Guid::from_windows(unsafe { &*filter.providerKey }), mode.provider_key());
                assert_eq!(Guid::from_windows(&filter.subLayerKey), mode.sublayer_key());
                // SAFETY: the structure built by `with_filter` upholds the
                // contract of `read_filter`/`is_own`.
                let own_by_set = WfpMode::ALL.map(|other| unsafe { is_own(filter, other) });
                // SAFETY: as above.
                (unsafe { read_filter(filter, mode) }, own_by_set)
            })
            .unwrap();
            assert!(info.persistent && !info.boot_time && info.in_own_sublayer, "{mode}");
            // Own for its set only: no other set may list or delete it.
            for (other, own) in WfpMode::ALL.into_iter().zip(own_by_set) {
                assert_eq!(own, other == mode, "{mode} filter seen by {other}");
            }
        }
    }

    #[test]
    fn a_filter_in_another_sets_sublayer_is_not_in_the_own_sublayer() {
        let app = test_app();
        let lab = FilterSpec { mode: WfpMode::Lab, sublayer: WfpMode::Lab.sublayer_key(), ..spec(&app, "lab") };
        let seen = with_filter(&lab, |filter| {
            // SAFETY: the structure built by `with_filter` upholds the contract of `read_filter`.
            WfpMode::ALL.map(|mode| unsafe { read_filter(filter, mode) }.in_own_sublayer)
        })
        .unwrap();
        assert_eq!(seen, [false, false, true]);
    }

    #[test]
    fn the_lab_set_refuses_executables_outside_a_target_directory() {
        let elsewhere = AppId::from_blob(blob_for_tests(r"\device\harddiskvolume3\tools\browser.exe")).unwrap();
        let mut called = false;
        let lab = FilterSpec { mode: WfpMode::Lab, sublayer: WfpMode::Lab.sublayer_key(), ..spec(&elsewhere, "x") };
        let result = with_filter(&lab, |_| called = true);
        assert_eq!(result, Err(WfpError::LabAppRefused { path: elsewhere.nt_path().to_string() }));
        assert!(!called, "nothing is shaped for a refused path");
        // The other sets take any path.
        for mode in [WfpMode::Dev, WfpMode::Installed] {
            let spec = FilterSpec { mode, sublayer: mode.sublayer_key(), ..spec(&elsewhere, "x") };
            assert_eq!(with_filter(&spec, |_| ()), Ok(()), "{mode}");
        }
    }

    /// Without a user scope a filter has the application condition and
    /// nothing else.
    #[test]
    fn every_filter_has_exactly_one_condition_on_the_application() {
        let app = test_app();
        for layer in Layer::ALL {
            for action in [Action::Block, Action::Permit] {
                let spec = FilterSpec { layer, action, weight: 5, ..spec(&app, "rule") };
                with_filter(&spec, |filter| {
                    assert_eq!(filter.numFilterConditions, 1);
                    assert!(!filter.filterCondition.is_null());
                    // SAFETY: `with_filter` points the field at one live condition.
                    let condition = unsafe { &*filter.filterCondition };
                    assert_eq!(condition.fieldKey, FWPM_CONDITION_ALE_APP_ID);
                    assert_eq!(condition.matchType, FWP_MATCH_EQUAL);
                    assert_eq!(condition.conditionValue.r#type, FWP_BYTE_BLOB_TYPE);
                    // SAFETY: the tag says the union holds a blob pointer, set by `with_filter`.
                    let blob = unsafe { &*condition.conditionValue.Anonymous.byteBlob };
                    // SAFETY: the blob describes a live copy of the application identifier.
                    let bytes = unsafe { copy_blob(blob, MAX_APP_ID_BYTES) }.unwrap();
                    assert_eq!(bytes, app.as_blob());

                    assert_eq!(filter.flags, FWPM_FILTER_FLAG_NONE);
                    assert_eq!(Guid::from_windows(&filter.layerKey), layer.key());
                    assert_eq!(Guid::from_windows(&filter.subLayerKey), SUBLAYER_KEY);
                    // SAFETY: `with_filter` points the field at a live GUID.
                    assert_eq!(Guid::from_windows(unsafe { &*filter.providerKey }), PROVIDER_KEY);
                    let expected = if action == Action::Block { FWP_ACTION_BLOCK } else { FWP_ACTION_PERMIT };
                    assert_eq!(filter.action.r#type, expected);
                    assert_eq!(filter.weight.r#type, FWP_UINT64);
                    // SAFETY: the tag says the union holds a pointer to a live u64.
                    assert_eq!(unsafe { *filter.weight.Anonymous.uint64 }, 5);
                    // The key is left zero: the engine generates one.
                    assert!(Guid::from_windows(&filter.filterKey).is_zero());
                })
                .unwrap();
            }
        }
    }

    #[test]
    fn a_user_scope_adds_exactly_one_condition_after_the_application() {
        let app = test_app();
        let user = test_user();
        for mode in WfpMode::ALL {
            for layer in Layer::ALL {
                for action in [Action::Block, Action::Permit] {
                    let spec = FilterSpec {
                        mode,
                        sublayer: mode.sublayer_key(),
                        layer,
                        action,
                        user: Some(&user),
                        ..spec(&app, "scoped")
                    };
                    with_filter(&spec, |filter| {
                        assert_eq!(filter.numFilterConditions, 2);
                        // SAFETY: `with_filter` points the field at two live conditions.
                        let (first, second) = unsafe { (condition_at(filter, 0), condition_at(filter, 1)) };
                        assert_eq!(first.fieldKey, FWPM_CONDITION_ALE_APP_ID, "the application comes first");
                        assert_eq!(first.matchType, FWP_MATCH_EQUAL);
                        assert_eq!(first.conditionValue.r#type, FWP_BYTE_BLOB_TYPE);
                        // SAFETY: the tag says the union holds a blob pointer, set by `with_filter`.
                        let blob = unsafe { &*first.conditionValue.Anonymous.byteBlob };
                        // SAFETY: the blob describes a live copy of the application identifier.
                        assert_eq!(unsafe { copy_blob(blob, MAX_APP_ID_BYTES) }.unwrap(), app.as_blob());

                        assert_eq!(second.fieldKey, FWPM_CONDITION_ALE_USER_ID);
                        assert_eq!(second.matchType, FWP_MATCH_EQUAL);
                        assert_eq!(second.conditionValue.r#type, FWP_SECURITY_DESCRIPTOR_TYPE);
                        // SAFETY: the tag says the union holds a blob pointer, set by `with_filter`.
                        let sd = unsafe { &*second.conditionValue.Anonymous.sd };
                        // SAFETY: the blob describes a live copy of the descriptor.
                        let sd = unsafe { copy_blob(sd, MAX_DESCRIPTOR_BYTES) }.unwrap();
                        assert_eq!(sd, user_descriptor(&user));

                        // Same flags and keys as an unscoped filter of the set.
                        assert_eq!(filter.flags, mode.filter_flags(), "{mode}");
                        // SAFETY: `with_filter` points the field at a live GUID.
                        assert_eq!(Guid::from_windows(unsafe { &*filter.providerKey }), mode.provider_key());
                    })
                    .unwrap();
                }
            }
        }
    }

    #[test]
    fn a_scoped_filter_reads_back_with_its_user() {
        let app = test_app();
        let user = test_user();
        let info = with_filter(&FilterSpec { user: Some(&user), ..spec(&app, "scoped") }, |filter| {
            // SAFETY: the structure built by `with_filter` upholds the contract of `read_filter`.
            unsafe { read_filter(filter, WfpMode::Dev) }
        })
        .unwrap();
        assert_eq!(info.app_path.as_deref(), Some(TEST_APP));
        assert_eq!(info.user, Some(user.clone()));
        assert_eq!(info.conditions, 2);
        let json = serde_json::to_value(&info).unwrap();
        assert_eq!(json["user"], user.as_str());

        // Unscoped: no user, and no `user` key in the JSON form.
        let info = with_filter(&spec(&app, "machine-wide"), |filter| {
            // SAFETY: as above.
            unsafe { read_filter(filter, WfpMode::Dev) }
        })
        .unwrap();
        assert_eq!((info.user.as_ref(), info.conditions), (None, 1));
        assert!(serde_json::to_value(&info).unwrap().get("user").is_none());
    }

    #[test]
    fn conditions_of_another_shape_name_no_application_and_no_user() {
        let app = test_app();
        let user = test_user();
        let mut app_bytes = app.as_blob().to_vec();
        let mut app_blob =
            FWP_BYTE_BLOB { size: u32::try_from(app_bytes.len()).unwrap(), data: app_bytes.as_mut_ptr() };
        let mut sd = user_descriptor(&user);
        sd[32] = 3; // another access mask
        let mut sd_blob = FWP_BYTE_BLOB { size: u32::try_from(sd.len()).unwrap(), data: sd.as_mut_ptr() };
        let mut conditions = [
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_MATCH_NOT_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: &raw mut app_blob },
                },
            },
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_USER_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { sd: &raw mut sd_blob },
                },
            },
        ];
        let filter =
            FWPM_FILTER0 { numFilterConditions: 2, filterCondition: conditions.as_mut_ptr(), ..Default::default() };
        // SAFETY: the filter points at two live conditions with live blobs.
        let info = unsafe { read_filter(&filter, WfpMode::Dev) };
        assert_eq!(info.app_path, None, "\"every application but this one\" is not a filter of this application");
        assert_eq!(info.user, None, "a descriptor of another shape names no user");
        assert_eq!(info.conditions, 2);
    }

    #[test]
    fn built_filter_reads_back_through_the_reporting_path() {
        let app = test_app();
        let info = with_filter(&spec(&app, "Block lab app"), |filter| {
            // SAFETY: the structure built by `with_filter` upholds the
            // contract of `read_filter`/`is_own`: NUL-terminated name, one
            // valid condition, tagged values with live pointers.
            unsafe { (read_filter(filter, WfpMode::Dev), is_own(filter, WfpMode::Dev)) }
        })
        .unwrap();
        assert!(info.1);
        let info = info.0;
        assert_eq!(info.name, "Block lab app");
        assert_eq!(info.layer, Some(Layer::ConnectV6));
        assert_eq!(info.layer_key, Layer::ConnectV6.key());
        assert_eq!(info.action, Some(Action::Block));
        assert_eq!(info.app_path.as_deref(), Some(TEST_APP));
        assert_eq!(info.user, None);
        assert_eq!(info.conditions, 1);
        assert_eq!(info.weight, Some(77));
        assert!(info.in_own_sublayer);
        assert!(!info.persistent);
        assert!(!info.boot_time);
        assert_eq!(info.id, FilterId(0));
    }

    #[test]
    fn reading_a_foreign_shaped_filter_is_defensive() {
        // No provider, no conditions, null name, a callout action, an 8-bit weight.
        let mut filter = FWPM_FILTER0 { flags: FWPM_FILTER_FLAGS(3), filterId: 9, ..Default::default() };
        filter.action.r#type = FWP_ACTION_TYPE(0x5003);
        filter.numFilterConditions = 4; // lies: the pointer is null
        filter.weight.r#type = windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_UINT8;
        // SAFETY: all pointers are null, which `read_filter` and `is_own` handle.
        let (info, own) = unsafe { (read_filter(&filter, WfpMode::Dev), is_own(&filter, WfpMode::Dev)) };
        assert!(!own);
        assert_eq!(info.id, FilterId(9));
        assert_eq!(info.name, "");
        assert_eq!(info.layer, None);
        assert_eq!(info.action, None);
        assert_eq!(info.app_path, None);
        assert_eq!(info.weight, None);
        assert!(!info.in_own_sublayer);
        assert!(info.persistent);
        assert!(info.boot_time);
    }

    #[test]
    fn a_filter_of_another_provider_is_not_own() {
        let mut other = Guid(0x1234).to_windows();
        let filter = FWPM_FILTER0 { providerKey: &raw mut other, ..Default::default() };
        for mode in WfpMode::ALL {
            // SAFETY: `providerKey` points to a live GUID.
            assert!(!unsafe { is_own(&filter, mode) });
        }
        let mut dev = PROVIDER_KEY.to_windows();
        let filter = FWPM_FILTER0 { providerKey: &raw mut dev, ..Default::default() };
        // SAFETY: `providerKey` points to a live GUID.
        let own = WfpMode::ALL.map(|mode| unsafe { is_own(&filter, mode) });
        assert_eq!(own, [true, false, false], "a Dev filter is own for a Dev engine only");
        // SAFETY: as above.
        assert_eq!(unsafe { provider_of(&filter) }, Some(PROVIDER_KEY));
        let nameless = FWPM_FILTER0::default();
        // SAFETY: a null provider pointer is allowed.
        assert_eq!(unsafe { provider_of(&nameless) }, None);
    }

    #[test]
    fn own_objects_count_every_object_of_the_set() {
        let app = test_app();
        let sample = with_filter(&spec(&app, "r"), |filter| {
            // SAFETY: see `built_filter_reads_back_through_the_reporting_path`.
            unsafe { read_filter(filter, WfpMode::Dev) }
        })
        .unwrap();
        let mut objects = OwnObjects {
            mode: WfpMode::Lab,
            provider_present: false,
            provider_persistent: false,
            sublayer_present: false,
            sublayer_persistent: false,
            filters: Vec::new(),
            filters_scanned: 900,
        };
        assert_eq!(objects.count(), 0);
        objects.provider_present = true;
        objects.sublayer_present = true;
        objects.filters = vec![sample.clone(), sample];
        assert_eq!(objects.count(), 4);
        assert_eq!(serde_json::to_value(&objects).unwrap()["mode"], "lab");
    }

    #[test]
    fn display_name_validation() {
        let invalid = |reason| Err(WfpError::InvalidName { reason });
        assert_eq!(encode_name(""), invalid(NameProblem::Empty));
        assert_eq!(encode_name("a\0b"), invalid(NameProblem::ContainsNul));
        assert_eq!(encode_name(&"x".repeat(MAX_NAME_UNITS + 1)), invalid(NameProblem::TooLong));
        let longest = encode_name(&"x".repeat(MAX_NAME_UNITS)).unwrap();
        assert_eq!(longest.len(), MAX_NAME_UNITS + 1);
        assert_eq!(longest.last(), Some(&0));
        // Length is counted in UTF-16 units: one astral character is two.
        assert!(encode_name(&"\u{1F512}".repeat(MAX_NAME_UNITS / 2)).is_ok());
        assert_eq!(encode_name(&"\u{1F512}".repeat(MAX_NAME_UNITS / 2 + 1)), invalid(NameProblem::TooLong));
    }

    #[test]
    fn invalid_name_stops_before_the_filter_is_built() {
        let app = test_app();
        let mut called = false;
        let result = with_filter(&spec(&app, ""), |_| called = true);
        assert_eq!(result, Err(WfpError::InvalidName { reason: NameProblem::Empty }));
        assert!(!called);
    }

    #[test]
    fn created_or_exists_mapping() {
        assert_eq!(created_or_exists("X", 0), Ok(true));
        assert_eq!(created_or_exists("X", code::ALREADY_EXISTS), Ok(false));
        assert_eq!(created_or_exists("X", 5), Err(WfpError::AccessDenied { call: "X" }));
        assert_eq!(created_or_exists("X", 0x8032_0016), Err(WfpError::Api { call: "X", code: 0x8032_0016 }));
    }

    #[test]
    fn a_failed_open_is_access_denied_or_engine_unavailable() {
        use r13_model::reason;

        assert_eq!(open_result(0), Ok(()));
        let denied = open_result(5).unwrap_err();
        assert_eq!(denied, WfpError::AccessDenied { call: "FwpmEngineOpen0" });
        assert_eq!(denied.reason(), reason::WFP_ACCESS_DENIED);
        // Service not running, endpoint missing, and anything unexpected.
        for raw in [1753, 1722, 1726, 0x8032_0010, 87, u32::MAX] {
            let error = open_result(raw).unwrap_err();
            assert_eq!(error, WfpError::EngineUnavailable { code: raw });
            assert_eq!(error.reason(), reason::WFP_ENGINE_UNAVAILABLE);
            assert!(!error.is_usage_error());
        }
    }

    #[test]
    fn listing_refuses_to_grow_past_the_limit() {
        let app = test_app();
        let sample = with_filter(&spec(&app, "r"), |filter| {
            // SAFETY: see `built_filter_reads_back_through_the_reporting_path`.
            unsafe { read_filter(filter, WfpMode::Dev) }
        })
        .unwrap();
        let mut list = Vec::new();
        assert_eq!(push_bounded(&mut list, sample.clone(), 2), Ok(()));
        assert_eq!(push_bounded(&mut list, sample.clone(), 2), Ok(()));
        assert_eq!(push_bounded(&mut list, sample.clone(), 2), Err(WfpError::TooManyFilters { limit: 2 }));
        assert_eq!(list.len(), 2);
        assert_eq!(push_bounded(&mut Vec::new(), sample, 0), Err(WfpError::TooManyFilters { limit: 0 }));
    }

    #[test]
    fn filter_id_serialises_as_a_number() {
        assert_eq!(serde_json::to_string(&FilterId(69_123)).unwrap(), "69123");
        assert_eq!(serde_json::from_str::<FilterId>("5").unwrap(), FilterId(5));
    }
}
