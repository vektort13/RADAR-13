//! Tests against the real filtering engine of the machine they run on.
//!
//! They need an elevated administrator, so every one is `#[ignore]`d; run
//! them with `cargo test -p r13-wfp -- --ignored`.
//!
//! What they do to the machine, and what they do not:
//! * every engine session in this file is dynamic (the Dev set), so nothing
//!   outlives the test process; the tests of the persistent Lab set are in
//!   `purge/live_tests.rs` and purge it before and after each test;
//! * every filter is scoped to the test executable itself (its own
//!   application identifier) and the only traffic involved is this process
//!   connecting to its own listener on 127.0.0.1;
//! * no foreign object is modified or deleted, no engine option is set.
//!
//! The tests share one machine-wide resource (the RADAR-13 provider and
//! sublayer keys), so they run one at a time behind a lock ([`serial`]).

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use r13_model::NetDirection;

use super::*;
use crate::events::testing::subscribe_with_tap;
use crate::guid::{SUBLAYER_KEY, SUBLAYER_WEIGHT};
use crate::{BoundedQueue, NetDrop, NetEventSubscription, code_name};

/// WSAEACCES: what `connect` returns when an ALE filter blocks it.
pub(crate) const WSAEACCES: i32 = 10013;
/// Upper bound for waiting on a net event; the wait ends when it arrives.
const EVENT_TIMEOUT: Duration = Duration::from_secs(30);

static ENGINE_LOCK: Mutex<()> = Mutex::new(());

/// Runs the live tests of the whole crate one at a time (they share the
/// machine-wide keys of every object set).
pub(crate) fn serial() -> MutexGuard<'static, ()> {
    ENGINE_LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn own_app() -> AppId {
    AppId::from_file(std::env::current_exe().unwrap()).unwrap()
}

pub(crate) fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

/// One connect attempt from this process. `Err` carries the OS error code.
pub(crate) fn try_connect(address: SocketAddr) -> Result<(), Option<i32>> {
    TcpStream::connect_timeout(&address, Duration::from_secs(3)).map(drop).map_err(|e| e.raw_os_error())
}

/// Adds and commits one permit filter of the engine's own set for `app` in
/// the sublayer `sublayer`, which may be another set's: what a filter of
/// "another provider" in a RADAR-13 sublayer looks like from that set.
pub(crate) fn add_permit_in_sublayer(engine: &Engine, sublayer: Guid, app: &AppId, name: &str) -> FilterId {
    let transaction = engine.begin_transaction().unwrap();
    let spec = FilterSpec {
        mode: engine.mode(),
        sublayer,
        layer: Layer::ConnectV4,
        action: Action::Permit,
        weight: 1,
        name,
        app,
        user: None,
    };
    let id = engine.add_filter(&spec).unwrap();
    transaction.commit().unwrap();
    id
}

fn add(engine: &Engine, layer: Layer, action: Action, weight: u64, name: &str) -> FilterId {
    let app = own_app();
    let transaction = engine.begin_transaction().unwrap();
    let id = transaction.add_app_filter(layer, &app, action, weight, name).unwrap();
    transaction.commit().unwrap();
    id
}

fn remove(engine: &Engine, ids: &[FilterId]) {
    let transaction = engine.begin_transaction().unwrap();
    for id in ids {
        transaction.remove_filter(*id).unwrap();
    }
    transaction.commit().unwrap();
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn fresh_session_adds_nothing() {
    let _serial = serial();
    let engine = Engine::open_dynamic().unwrap();
    let objects = engine.own_objects().unwrap();
    assert!(!objects.provider_present);
    assert!(!objects.sublayer_present);
    assert!(objects.filters.is_empty());
    assert!(objects.filters_scanned > 0, "a Windows installation always has filters");
    assert_eq!(engine.sublayer_weights().unwrap().own, None);
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn layer_runtime_ids_match_the_constants() {
    let _serial = serial();
    let engine = Engine::open_dynamic().unwrap();
    for layer in Layer::ALL {
        assert_eq!(engine.layer_runtime_id(layer).unwrap(), layer.runtime_id(), "{layer:?}");
    }
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn net_event_options_are_readable() {
    let _serial = serial();
    let engine = Engine::open_dynamic().unwrap();
    let options = engine.net_event_options().unwrap();
    println!("net event options: {options:?}");
    let weights = engine.sublayer_weights().unwrap();
    println!("sublayer weights without own sublayer: {weights:?}");
    assert!(weights.windows_firewall.is_some(), "the Windows Firewall sublayer is built in");
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn ensure_is_idempotent_and_objects_die_with_the_session() {
    let _serial = serial();
    {
        let engine = Engine::open_dynamic().unwrap();
        assert_eq!(
            engine.ensure_provider_and_sublayer().unwrap(),
            Ensured { provider_created: true, sublayer_created: true }
        );
        assert_eq!(
            engine.ensure_provider_and_sublayer().unwrap(),
            Ensured { provider_created: false, sublayer_created: false }
        );
        let objects = engine.own_objects().unwrap();
        assert!(objects.provider_present);
        assert!(objects.sublayer_present);
        assert!(objects.filters.is_empty());
        // The engine keeps sublayer weights unique: the effective weight is
        // the requested one or, if that is taken, the next free one above it.
        let weights = engine.sublayer_weights().unwrap();
        println!("sublayer weights: {weights:?} (requested {SUBLAYER_WEIGHT})");
        let own = weights.own.expect("own sublayer exists");
        assert!((SUBLAYER_WEIGHT..SUBLAYER_WEIGHT + 16).contains(&own), "effective weight {own}");
        assert!(own > weights.windows_firewall.unwrap(), "evaluated before the Windows Firewall sublayer");
    }
    let engine = Engine::open_dynamic().unwrap();
    let objects = engine.own_objects().unwrap();
    assert!(!objects.provider_present);
    assert!(!objects.sublayer_present);
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn ensure_inside_a_transaction_is_refused() {
    let _serial = serial();
    let engine = Engine::open_dynamic().unwrap();
    let transaction = engine.begin_transaction().unwrap();
    assert_eq!(engine.ensure_provider_and_sublayer(), Err(WfpError::TransactionInProgress));
    assert!(matches!(engine.begin_transaction(), Err(WfpError::TransactionInProgress)));
    drop(transaction);
    // The outer transaction was aborted; a new one can start.
    engine.begin_transaction().unwrap().commit().unwrap();
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn adding_without_provider_and_sublayer_is_not_prepared() {
    let _serial = serial();
    let engine = Engine::open_dynamic().unwrap();
    let app = own_app();
    let transaction = engine.begin_transaction().unwrap();
    let result = transaction.add_app_filter(Layer::ConnectV4, &app, Action::Permit, 1, "not prepared");
    assert_eq!(result, Err(WfpError::NotPrepared { call: "FwpmFilterAdd0" }));
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn dropped_transaction_changes_nothing() {
    let _serial = serial();
    let engine = Engine::open_dynamic().unwrap();
    engine.ensure_provider_and_sublayer().unwrap();
    let app = own_app();
    let (_listener, address) = listener();
    {
        let transaction = engine.begin_transaction().unwrap();
        let id = transaction.add_app_filter(Layer::ConnectV4, &app, Action::Block, 10, "aborted block").unwrap();
        // Inside the transaction the session sees its own uncommitted filter ...
        assert!(engine.list_own_filters().unwrap().iter().any(|f| f.id == id));
        // ... but the network stack does not enforce it.
        assert_eq!(try_connect(address), Ok(()));
    }
    assert!(engine.list_own_filters().unwrap().is_empty());
    assert_eq!(try_connect(address), Ok(()));
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn committed_filters_are_listed_and_can_be_removed() {
    let _serial = serial();
    let engine = Engine::open_dynamic().unwrap();
    engine.ensure_provider_and_sublayer().unwrap();
    let app = own_app();

    // Permit filters only: harmless even while they exist.
    let transaction = engine.begin_transaction().unwrap();
    let ids: Vec<FilterId> = Layer::ALL
        .iter()
        .enumerate()
        .map(|(i, layer)| {
            transaction.add_app_filter(*layer, &app, Action::Permit, 100 + i as u64, &format!("live test {i}")).unwrap()
        })
        .collect();
    transaction.commit().unwrap();

    let listed = engine.list_own_filters().unwrap();
    assert_eq!(listed.len(), 4);
    for (i, layer) in Layer::ALL.iter().enumerate() {
        let info = listed.iter().find(|f| f.id == ids[i]).expect("added filter is listed");
        assert_eq!(info.name, format!("live test {i}"));
        assert_eq!(info.layer, Some(*layer));
        assert_eq!(info.action, Some(Action::Permit));
        assert_eq!(info.app_path.as_deref(), Some(app.nt_path()));
        assert_eq!(info.conditions, 1);
        assert_eq!(info.weight, Some(100 + i as u64));
        assert!(info.in_own_sublayer);
        assert!(!info.persistent);
        assert!(!info.boot_time);
        assert!(!info.key.is_zero(), "the engine assigns a key");
    }

    remove(&engine, &ids[..1]);
    let listed = engine.list_own_filters().unwrap();
    assert_eq!(listed.len(), 3);
    assert!(listed.iter().all(|f| f.id != ids[0]));

    let transaction = engine.begin_transaction().unwrap();
    assert_eq!(transaction.remove_filter(ids[0]), Err(WfpError::FilterNotFound { id: ids[0].0 }));
    assert_eq!(transaction.remove_filter(FilterId(u64::MAX)), Err(WfpError::FilterNotFound { id: u64::MAX }));
    drop(transaction);

    let app_name_problem = engine.begin_transaction().unwrap();
    assert!(matches!(
        app_name_problem.add_app_filter(Layer::ConnectV4, &app, Action::Permit, 1, ""),
        Err(WfpError::InvalidName { .. })
    ));
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn foreign_filter_is_refused_and_left_alone() {
    let _serial = serial();
    let engine = Engine::open_dynamic().unwrap();
    // Find any filter that is not ours: walk the built-in id space downwards
    // from a filter we add ourselves.
    engine.ensure_provider_and_sublayer().unwrap();
    let own = add(&engine, Layer::ConnectV4, Action::Permit, 1, "anchor");
    let foreign = (1..own.0)
        .rev()
        .take(100_000)
        .map(FilterId)
        .find(|id| matches!(engine.filter_by_id(*id), Ok(Some((_, false)))))
        .expect("a foreign filter exists below our id");
    let before = engine.filter_by_id(foreign).unwrap().unwrap().0;

    // `own_filter` answers for RADAR-13 filters only.
    assert_eq!(engine.own_filter(own).unwrap().map(|info| info.id), Some(own));
    assert_eq!(engine.own_filter(foreign).unwrap(), None);
    assert_eq!(engine.own_filter(FilterId(u64::MAX)).unwrap(), None);

    let transaction = engine.begin_transaction().unwrap();
    assert_eq!(transaction.remove_filter(foreign), Err(WfpError::ForeignFilter { id: foreign.0 }));
    // Belt and braces: the transaction is aborted, not committed.
    drop(transaction);

    let after = engine.filter_by_id(foreign).unwrap().unwrap().0;
    assert_eq!(before, after, "the foreign filter is untouched");
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn closing_the_session_removes_its_filters() {
    let _serial = serial();
    let observer = Engine::open_dynamic().unwrap();
    let id;
    {
        let owner = Engine::open_dynamic().unwrap();
        owner.ensure_provider_and_sublayer().unwrap();
        id = add(&owner, Layer::ConnectV6, Action::Permit, 1, "dies with its session");
        // Another session sees the committed filter.
        let seen = observer.list_own_filters().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].id, id);
        assert!(observer.own_objects().unwrap().provider_present);
    }
    // FwpmEngineClose0 has returned: the objects are gone, synchronously.
    let objects = observer.own_objects().unwrap();
    assert!(objects.filters.is_empty());
    assert!(!objects.provider_present);
    assert!(!objects.sublayer_present);
    assert_eq!(observer.filter_by_id(id).unwrap(), None);
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn a_second_session_cannot_use_or_delete_the_first_sessions_objects() {
    let _serial = serial();
    let first = Engine::open_dynamic().unwrap();
    first.ensure_provider_and_sublayer().unwrap();
    let first_filter = add(&first, Layer::ConnectV4, Action::Permit, 1, "first session");

    let second = Engine::open_dynamic().unwrap();
    // The objects exist (owned by the first session), so nothing is created.
    assert_eq!(
        second.ensure_provider_and_sublayer().unwrap(),
        Ensured { provider_created: false, sublayer_created: false }
    );
    let app = own_app();
    let transaction = second.begin_transaction().unwrap();
    assert_eq!(
        transaction.add_app_filter(Layer::ConnectV4, &app, Action::Permit, 2, "second session"),
        Err(WfpError::OwnedByAnotherSession { call: "FwpmFilterAdd0" })
    );
    assert_eq!(
        transaction.remove_filter(first_filter),
        Err(WfpError::OwnedByAnotherSession { call: "FwpmFilterDeleteById0" })
    );
    drop(transaction);
    // It can see them, though.
    assert_eq!(second.list_own_filters().unwrap().len(), 1);
    assert_eq!(first.list_own_filters().unwrap().len(), 1);
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn block_is_enforced_reported_and_lifted() {
    let _serial = serial();
    let engine = Engine::open_dynamic().unwrap();
    engine.ensure_provider_and_sublayer().unwrap();
    let app = own_app();
    let (_listener, address) = listener();

    let drops: BoundedQueue<NetDrop> = BoundedQueue::new(4096);
    let raw_directions: BoundedQueue<(u64, u32)> = BoundedQueue::new(4096);
    let (sink, tap) = (drops.clone(), raw_directions.clone());
    let subscription = subscribe_with_tap(
        &engine,
        move |drop| {
            sink.push(drop);
        },
        move |record| {
            if let Some(detail) = record.classify_drop {
                tap.push((detail.filter_id, detail.ms_fwp_direction));
            }
        },
    )
    .unwrap();

    assert_eq!(try_connect(address), Ok(()), "baseline");

    let block = add(&engine, Layer::ConnectV4, Action::Block, 10, "live block");
    assert_eq!(try_connect(address), Err(Some(WSAEACCES)));

    // The event is delivered asynchronously; wait for the one naming our filter.
    let deadline = std::time::Instant::now() + EVENT_TIMEOUT;
    let event = loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        match drops.pop_timeout(remaining) {
            Some(drop) if drop.filter_id == block => break drop,
            Some(_) => continue,
            None => panic!("no net event for our filter within {EVENT_TIMEOUT:?}"),
        }
    };
    println!("live drop event: {event:?}");
    assert_eq!(event.layer(), Some(Layer::ConnectV4));
    assert_eq!(event.direction, Some(NetDirection::Outbound));
    assert_eq!(event.protocol, Some(6));
    assert_eq!(event.remote_address, Some(address.ip()));
    assert_eq!(event.remote_port, Some(address.port()));
    assert!(event.app_path.as_deref().is_some_and(|path| app.matches_nt_path(path)));
    assert_eq!(event.reauth_reason, None);
    let raw = raw_directions.drain().into_iter().find(|(filter, _)| *filter == block.0).unwrap();
    println!("raw msFwpDirection for the blocked connect: 0x{:X}; is_loopback: {}", raw.1, event.is_loopback);
    assert_eq!(raw.1, 0x3901, "FWP_DIRECTION_OUT");

    remove(&engine, &[block]);
    assert_eq!(try_connect(address), Ok(()), "retry after the block is removed");

    let stats = subscription.stats();
    println!("subscription stats: {stats:?}");
    assert!(stats.delivered >= 1);
    assert_eq!(stats.sink_panics, 0);
    subscription.unsubscribe().unwrap();
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn unsubscribe_inside_a_transaction_is_handled() {
    let _serial = serial();
    let engine = Engine::open_dynamic().unwrap();
    let subscription = NetEventSubscription::subscribe(&engine, |_| {}).unwrap();
    let transaction = engine.begin_transaction().unwrap();
    // Microsoft documents FWP_E_TXN_IN_PROGRESS for this call; Windows 11
    // 26200.9974 accepts it. Both outcomes are legal for the crate.
    let outcome = subscription.unsubscribe();
    println!("unsubscribe inside a transaction: {outcome:?}");
    assert!(matches!(outcome, Ok(()) | Err(WfpError::TransactionInProgress)), "{outcome:?}");
    drop(transaction);
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn weight_decides_between_block_and_permit_inside_the_sublayer() {
    let _serial = serial();
    let engine = Engine::open_dynamic().unwrap();
    engine.ensure_provider_and_sublayer().unwrap();
    let (_listener, address) = listener();

    let permit = add(&engine, Layer::ConnectV4, Action::Permit, 200, "permit above");
    let block = add(&engine, Layer::ConnectV4, Action::Block, 100, "block below");
    assert_eq!(try_connect(address), Ok(()), "the heavier permit is evaluated first and ends the sublayer");
    remove(&engine, &[permit, block]);

    let permit = add(&engine, Layer::ConnectV4, Action::Permit, 100, "permit below");
    let block = add(&engine, Layer::ConnectV4, Action::Block, 200, "block above");
    assert_eq!(try_connect(address), Err(Some(WSAEACCES)), "the heavier block is evaluated first");
    remove(&engine, &[permit, block]);
    assert_eq!(try_connect(address), Ok(()));
}

// ---- The block set (`Engine::set_blocked_apps`) ----

/// A copy of the test executable under another path: a second application
/// identifier that is still one of RADAR-13's own test executables. The copy
/// is never started; it is deleted when the guard is dropped.
pub(crate) struct ScratchCopy {
    path: std::path::PathBuf,
}

impl ScratchCopy {
    pub(crate) fn new(label: &str) -> ScratchCopy {
        let exe = std::env::current_exe().unwrap();
        // <target dir>/debug/.../<test>.exe -> <target dir>/tmp; the OS
        // temporary directory if the layout is not the expected one.
        let directory = exe
            .ancestors()
            .find(|ancestor| ancestor.file_name().is_some_and(|name| name == "debug" || name == "release"))
            .and_then(std::path::Path::parent)
            .map_or_else(std::env::temp_dir, |target| target.join("tmp"));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(format!("r13-wfp-live-{label}-{}.exe", std::process::id()));
        std::fs::copy(&exe, &path).unwrap();
        ScratchCopy { path }
    }

    pub(crate) fn app(&self) -> AppId {
        AppId::from_file(&self.path).unwrap()
    }
}

impl Drop for ScratchCopy {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn listener_v6() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("[::1]:0").unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

/// Waits for the first drop the predicate accepts.
fn wait_for_drop(drops: &BoundedQueue<NetDrop>, mut wanted: impl FnMut(&NetDrop) -> bool) -> NetDrop {
    let deadline = std::time::Instant::now() + EVENT_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        match drops.pop_timeout(remaining) {
            Some(drop) if wanted(&drop) => return drop,
            Some(_) => continue,
            None => panic!("no matching net event within {EVENT_TIMEOUT:?}"),
        }
    }
}

/// Every own filter is one of the canonical four of some blocked application.
fn assert_engine_matches(engine: &Engine, set: &crate::BlockSet) {
    let listed = engine.list_own_filters().unwrap();
    assert_eq!(listed.len(), set.len() * 4, "{listed:#?}");
    for info in &listed {
        let app = set.app_of_filter(info.id).expect("every own filter belongs to the block set");
        let layer = app.filters.layer_of(info.id).unwrap();
        assert_eq!(info.layer, Some(layer));
        assert_eq!(info.app_path.as_deref(), Some(app.nt_path.as_str()));
        assert_eq!(info.action, Some(Action::Block));
        assert_eq!(info.weight, Some(crate::BLOCK_FILTER_WEIGHT));
        assert_eq!(info.name, crate::block_filter_name(layer));
        assert_eq!(info.conditions, 1);
        assert!(info.in_own_sublayer && !info.persistent && !info.boot_time);
    }
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn block_set_is_idempotent_exact_and_enforced() {
    let _serial = serial();
    let own = own_app();
    let copy = ScratchCopy::new("second");
    let second = copy.app();
    assert_ne!(own, second);
    let (_listener, address) = listener();
    {
        let engine = Engine::open_dynamic().unwrap();
        assert!(!engine.is_owner());
        assert_eq!(try_connect(address), Ok(()), "baseline");

        // An empty set on an untouched engine: nothing to add or remove.
        let change = engine.set_blocked_apps(&[]).unwrap();
        assert!(change.is_noop());
        assert!(change.blocked.is_empty());
        assert!(engine.is_owner(), "the first call creates the provider and the sublayer");

        // First application.
        let change = engine.set_blocked_apps(std::slice::from_ref(&own)).unwrap();
        println!("first call: {change:?}");
        assert_eq!(change.added, vec![own.nt_path().to_string()]);
        assert!(change.removed.is_empty() && change.repaired.is_empty());
        assert_eq!((change.filters_added, change.filters_removed), (4, 0));
        assert_eq!(change.blocked.len(), 1);
        assert_engine_matches(&engine, &change.blocked);
        assert_eq!(try_connect(address), Err(Some(WSAEACCES)));
        let first_ids = change.blocked.apps()[0].filters;

        // The same set again: nothing is touched, the ids stay.
        let again = engine.set_blocked_apps(&[own.clone(), own.clone()]).unwrap();
        assert!(again.is_noop(), "{again:?}");
        assert!(again.added.is_empty() && again.removed.is_empty() && again.repaired.is_empty());
        assert_eq!(again.blocked, change.blocked);
        assert_eq!(again.blocked.apps()[0].filters, first_ids);
        assert_eq!(try_connect(address), Err(Some(WSAEACCES)));

        // Replace it by the second application: "allow" for the first.
        let replaced = engine.set_blocked_apps(std::slice::from_ref(&second)).unwrap();
        println!("replacement: {replaced:?}");
        assert_eq!(replaced.added, vec![second.nt_path().to_string()]);
        assert_eq!(replaced.removed, vec![own.nt_path().to_string()]);
        assert_eq!((replaced.filters_added, replaced.filters_removed), (4, 4));
        assert_engine_matches(&engine, &replaced.blocked);
        assert!(!replaced.blocked.owns(first_ids.connect_v4));
        assert_eq!(try_connect(address), Ok(()), "retry after the application left the set");
        let second_ids = replaced.blocked.app(second.nt_path()).unwrap().filters;

        // Both: the one that stays keeps its filters.
        let both = engine.set_blocked_apps(&[second.clone(), own.clone()]).unwrap();
        assert_eq!(both.added, vec![own.nt_path().to_string()]);
        assert!(both.removed.is_empty() && both.repaired.is_empty());
        assert_eq!((both.filters_added, both.filters_removed), (4, 0));
        assert_eq!(both.blocked.app(second.nt_path()).unwrap().filters, second_ids);
        assert_eq!(both.blocked.len(), 2);
        assert_engine_matches(&engine, &both.blocked);
        assert_eq!(try_connect(address), Err(Some(WSAEACCES)));

        // Too many applications: refused before anything changes.
        let many: Vec<AppId> = (0..=crate::MAX_BLOCKED_APPS)
            .map(|n| AppId::from_blob(crate::appid::blob_for_tests(&format!(r"\device\lab\{n}.exe"))).unwrap())
            .collect();
        let refused = engine.set_blocked_apps(&many).unwrap_err();
        assert_eq!(refused, WfpError::TooManyApps { limit: crate::MAX_BLOCKED_APPS });
        assert!(refused.is_usage_error());
        assert_engine_matches(&engine, &both.blocked);

        // Inside an open transaction the call is refused and changes nothing.
        let transaction = engine.begin_transaction().unwrap();
        assert_eq!(engine.set_blocked_apps(&[]), Err(WfpError::TransactionInProgress));
        drop(transaction);
        assert_engine_matches(&engine, &both.blocked);

        // Empty the set.
        let emptied = engine.set_blocked_apps(&[]).unwrap();
        assert_eq!(emptied.removed.len(), 2);
        assert!(emptied.removed.contains(&own.nt_path().to_string()));
        assert!(emptied.removed.contains(&second.nt_path().to_string()));
        assert_eq!((emptied.filters_added, emptied.filters_removed), (0, 8));
        assert!(emptied.blocked.is_empty());
        assert!(engine.list_own_filters().unwrap().is_empty());
        assert_eq!(try_connect(address), Ok(()));
    }
    // The session is gone and so is everything it created.
    let objects = Engine::open_dynamic().unwrap().own_objects().unwrap();
    assert!(!objects.provider_present && !objects.sublayer_present && objects.filters.is_empty());
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn block_set_takes_over_hand_made_filters() {
    let _serial = serial();
    let engine = Engine::open_dynamic().unwrap();
    engine.ensure_provider_and_sublayer().unwrap();
    assert!(engine.is_owner());
    let own = own_app();
    let (_listener, address) = listener();

    // A heavier permit that would shadow a block, and a block of another weight.
    let permit = add(&engine, Layer::ConnectV4, Action::Permit, 5_000, "hand-made permit");
    let odd_block = add(&engine, Layer::ConnectV6, Action::Block, 10, "hand-made block");
    assert_eq!(try_connect(address), Ok(()));

    let change = engine.set_blocked_apps(std::slice::from_ref(&own)).unwrap();
    println!("take-over: {change:?}");
    assert_eq!(change.repaired, vec![own.nt_path().to_string()]);
    assert!(change.added.is_empty() && change.removed.is_empty());
    assert_eq!((change.filters_added, change.filters_removed), (4, 2));
    assert_eq!(engine.own_filter(permit).unwrap(), None);
    assert_eq!(engine.own_filter(odd_block).unwrap(), None);
    assert_engine_matches(&engine, &change.blocked);
    assert_eq!(try_connect(address), Err(Some(WSAEACCES)), "the permit no longer shadows the block");

    // One filter of the four disappears behind the set's back: the next call repairs it.
    let lost = change.blocked.apps()[0].filters.recv_accept_v6;
    remove(&engine, &[lost]);
    let repaired = engine.set_blocked_apps(std::slice::from_ref(&own)).unwrap();
    assert_eq!(repaired.repaired, vec![own.nt_path().to_string()]);
    assert_eq!((repaired.filters_added, repaired.filters_removed), (1, 0));
    assert_eq!(repaired.blocked.apps()[0].filters.connect_v4, change.blocked.apps()[0].filters.connect_v4);
    assert_ne!(repaired.blocked.apps()[0].filters.recv_accept_v6, lost);
    assert_engine_matches(&engine, &repaired.blocked);

    assert!(!engine.set_blocked_apps(&[]).unwrap().is_noop());
    assert_eq!(try_connect(address), Ok(()));
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn block_set_is_refused_while_another_session_owns_the_objects() {
    use r13_model::reason;

    let _serial = serial();
    let own = own_app();
    let first = Engine::open_dynamic().unwrap();
    let held = first.set_blocked_apps(std::slice::from_ref(&own)).unwrap();
    assert!(first.is_owner());

    let second = Engine::open_dynamic().unwrap();
    for desired in [std::slice::from_ref(&own), &[][..]] {
        let error = second.set_blocked_apps(desired).unwrap_err();
        println!("second session, {} application(s): {error}", desired.len());
        assert!(matches!(error, WfpError::OwnedByAnotherSession { .. }), "{error:?}");
        assert_eq!(error.reason(), reason::WFP_OWNED_BY_ANOTHER_SESSION);
        assert!(!error.is_usage_error());
    }
    assert!(!second.is_owner());
    // The refused calls left no trace: no open transaction, the first session's filters intact.
    second.begin_transaction().unwrap().commit().unwrap();
    assert_engine_matches(&first, &held.blocked);
    assert!(first.set_blocked_apps(std::slice::from_ref(&own)).unwrap().is_noop());

    // Once the first session ends, the second can take over.
    drop(first);
    let taken = second.set_blocked_apps(std::slice::from_ref(&own)).unwrap();
    assert_eq!(taken.added, vec![own.nt_path().to_string()]);
    assert!(second.is_owner());
    assert!(!second.set_blocked_apps(&[]).unwrap().is_noop());
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn block_set_drops_become_model_observations() {
    use r13_model::{Evidence, ObservationKind, ProcessKey};

    use crate::Attribution;

    let _serial = serial();
    let engine = Engine::open_dynamic().unwrap();
    let own = own_app();
    let (_listener4, address4) = listener();
    let (_listener6, address6) = listener_v6();
    let (subscription, drops) = NetEventSubscription::subscribe_queue(&engine, 4096).unwrap();

    let set = engine.set_blocked_apps(std::slice::from_ref(&own)).unwrap().blocked;
    let filters = set.apps()[0].filters;
    assert_eq!(try_connect(address4), Err(Some(WSAEACCES)));
    assert_eq!(try_connect(address6), Err(Some(WSAEACCES)), "IPv6 is blocked by the same call");

    // Stand-ins for the service's process table: the event carries no process.
    let me = ProcessKey::new(std::process::id(), 134_000_000_000_000_000);
    let other = ProcessKey::new(std::process::id().wrapping_add(4), 134_000_000_000_000_001);

    for (address, filter, layer) in
        [(address4, filters.connect_v4, Layer::ConnectV4), (address6, filters.connect_v6, Layer::ConnectV6)]
    {
        let event = wait_for_drop(&drops, |drop| drop.filter_id == filter);
        println!("block-set drop at {layer:?}: {event:?}");
        let app = set.app_of_filter(event.filter_id).expect("the drop is ours");
        assert_eq!(app.nt_path, own.nt_path());
        assert_eq!(app.filters.layer_of(event.filter_id), Some(layer));
        assert!(!event.is_reauthorization(), "a refused new attempt carries no re-authorisation flag");

        let expected = |process: Option<ProcessKey>| ObservationKind::NetworkAttempt {
            process,
            image: Some(own.nt_path().to_string()),
            direction: Some(NetDirection::Outbound),
            protocol: Some(6),
            remote_address: Some(address.ip().to_string()),
            remote_port: Some(address.port()),
            local_port: event.local_port,
            blocked: true,
            existing_connection: false,
        };
        assert!(event.local_port.is_some(), "a refused connect reports its local port");

        // Exactly one instance known: attributed, a deduction.
        let one = event.attribute(&[me]);
        assert_eq!(one, Attribution::Attributed(expected(Some(me))));
        assert_eq!(one.evidence(), Evidence::Derived);
        // Unknown process: still an observation, naming the image.
        let none = event.attribute(&[]);
        assert_eq!(none, Attribution::NoCandidate(expected(None)));
        assert_eq!(none.evidence(), Evidence::Observed);
        // Two instances: not pinned on either.
        let two = event.attribute(&[me, other]);
        assert_eq!(two, Attribution::Ambiguous { candidates: 2, observation: expected(None) });
    }

    assert!(!engine.set_blocked_apps(&[]).unwrap().is_noop());
    assert_eq!(try_connect(address4), Ok(()));
    assert_eq!(try_connect(address6), Ok(()));
    subscription.unsubscribe().unwrap();
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn net_event_collection_is_reported() {
    let _serial = serial();
    let engine = Engine::open_dynamic().unwrap();
    let collected = engine.net_events_collected().unwrap();
    println!("net events collected: {collected}");
    assert_eq!(collected, engine.net_event_options().unwrap().collection_enabled);
    match engine.check_net_events() {
        Ok(()) => assert!(collected),
        Err(error) => {
            assert!(!collected);
            assert_eq!(error, WfpError::NetEventsDisabled);
            assert_eq!(error.reason(), r13_model::reason::WFP_NET_EVENTS_DISABLED);
        }
    }
}

// ---- Net-event keywords and drops of other filters ----

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn keyword_write_is_refused_in_a_dynamic_session() {
    let _serial = serial();
    let engine = Engine::open_dynamic().unwrap();
    let found = engine.net_event_keywords().unwrap();
    // The value just read is written back, so nothing can change even if the
    // engine accepted the call; Microsoft documents that it does not.
    let result = engine.write_keywords_in_this_session(found);
    println!("FwpmEngineSetOption0 in a dynamic session: 0x{result:08X} ({:?})", code_name(result));
    assert_eq!(result, code::DYNAMIC_SESSION_IN_PROGRESS);
    assert_eq!(engine.net_event_keywords().unwrap(), found);
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn keyword_setter_writes_nothing_when_the_bit_already_has_that_state() {
    let _serial = serial();
    let engine = Engine::open_dynamic().unwrap();
    let found = engine.net_event_keywords().unwrap();
    let state = engine.port_scan_drop_events().unwrap();
    assert_eq!(state, found & crate::PORT_SCANNING_DROP_KEYWORD != 0);
    assert_eq!(engine.net_event_options().unwrap().match_any_keywords, found);
    // Asking for the state it already has: step 3 returns before writing.
    let change = engine.set_port_scan_drop_events(state).unwrap();
    println!("keywords 0x{found:08X}, port-scanning bit {state}: {change:?}");
    assert_eq!(change, crate::KeywordChange { before: found, after: found });
    assert!(!change.changed());
    assert_eq!(engine.net_event_keywords().unwrap(), found);
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn builtin_layer_table_matches_the_engine() {
    let _serial = serial();
    let engine = Engine::open_dynamic().unwrap();
    for entry in crate::BUILTIN_LAYERS {
        let live = engine.layer_runtime_id_by_key(entry.key).unwrap();
        assert_eq!(live, entry.runtime_id, "{}", entry.sdk_name);
    }
    let unknown = engine.layer_runtime_id_by_key(Guid(0x1234)).unwrap_err();
    println!("unknown layer key: {unknown}");
    assert!(matches!(unknown, WfpError::Api { .. }));
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn filter_facts_tell_own_port_scanning_and_other_filters_apart() {
    use crate::{DropOrigin, WINDOWS_FIREWALL_PROVIDER};

    let _serial = serial();
    let engine = Engine::open_dynamic().unwrap();
    engine.ensure_provider_and_sublayer().unwrap();
    let own = add(&engine, Layer::ConnectV4, Action::Permit, 1, "facts anchor");
    let facts = engine.filter_facts(own).unwrap().expect("own filter exists");
    assert!(facts.is_own());
    assert_eq!(facts.origin(), DropOrigin::Own);
    assert_eq!(facts.layer_key, Layer::ConnectV4.key());
    assert_eq!(facts.sublayer_key, SUBLAYER_KEY);
    assert_eq!(facts.name, "facts anchor");
    assert_eq!(engine.filter_facts(FilterId(0)).unwrap(), None, "id 0 names no filter");
    assert_eq!(engine.filter_facts(FilterId(u64::MAX)).unwrap(), None);

    // The built-in port-scanning prevention filters: some block instances exist,
    // all of them belong to the Windows Firewall, and every filter of that shape
    // sits at an outbound ICMP-error layer.
    let shaped = engine.filter_facts_where(crate::FilterFacts::is_port_scanning_prevention).unwrap();
    let named = engine.filter_facts_where(|f| f.name == "Port Scanning Prevention Filter").unwrap();
    println!("port-scanning shaped filters: {}; named (block and permit): {}", shaped.len(), named.len());
    let mut shapes = std::collections::BTreeMap::new();
    for f in &named {
        let layer = crate::BUILTIN_LAYERS.iter().find(|l| l.key == f.layer_key).map_or("other layer", |l| l.sdk_name);
        let provider =
            if f.provider == Some(WINDOWS_FIREWALL_PROVIDER) { "windows firewall" } else { "other provider" };
        let shape = (layer, f.action_type, provider, f.local_port_equals, f.callout_key.is_some());
        *shapes.entry((shape, f.is_port_scanning_prevention())).or_insert(0u32) += 1;
    }
    for ((shape, drops), count) in shapes {
        println!("  named (layer, action, provider, icmp type, callout): {shape:?} x{count}; drop shape: {drops}");
    }
    // Every instance that can drop (block or silent-drop callout) has the shape.
    let can_drop = |f: &crate::FilterFacts| f.action_type != Action::Permit.to_windows().0;
    assert_eq!(named.iter().filter(|f| can_drop(f)).count(), shaped.len());
    assert!(!shaped.is_empty());
    assert!(shaped.iter().all(|f| f.provider == Some(WINDOWS_FIREWALL_PROVIDER)));
    assert!(shaped.iter().all(|f| f.origin() == DropOrigin::PortScanPrevention));
    // On the measured build every shaped filter carries that name (in English).
    assert!(shaped.iter().all(|f| named.iter().any(|n| n.id == f.id)));

    // A run-time id is not handed out again at once: the same filter added
    // after its deletion gets a new, higher id.
    remove(&engine, &[own]);
    let again = add(&engine, Layer::ConnectV4, Action::Permit, 1, "facts anchor");
    println!("filter id after re-adding: {} -> {}", own.0, again.0);
    assert!(again > own);
    remove(&engine, &[again]);
}

/// Keys of two sublayers that exist only inside this test, one evaluated
/// before the RADAR-13 sublayer and one after it. They stand in for "another
/// product's sublayer" (such as the Windows Firewall's), which the tests must
/// not touch.
const SCRATCH_ABOVE: Guid = Guid(0x37fcca53_5acc_4c99_a926_ff7b6721bea2);
const SCRATCH_BELOW: Guid = Guid(0xcc6fe3c3_1ee8_46bb_99d8_e8c21a142cb5);

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn a_block_in_any_sublayer_wins_over_a_permit_in_another() {
    let _serial = serial();
    let engine = Engine::open_dynamic().unwrap();
    engine.ensure_provider_and_sublayer().unwrap();
    assert!(engine.add_sublayer(SCRATCH_ABOVE, "RADAR-13 test sublayer (above)", SUBLAYER_WEIGHT + 0x100).unwrap());
    assert!(engine.add_sublayer(SCRATCH_BELOW, "RADAR-13 test sublayer (below)", SUBLAYER_WEIGHT - 0x100).unwrap());
    // The premise of the test: one sublayer is evaluated before ours, one after.
    let own = engine.sublayer_weight(SUBLAYER_KEY).unwrap().unwrap();
    let above = engine.sublayer_weight(SCRATCH_ABOVE).unwrap().unwrap();
    let below = engine.sublayer_weight(SCRATCH_BELOW).unwrap().unwrap();
    println!("effective sublayer weights: above {above}, own {own}, below {below}");
    assert!(above > own && own > below);
    let app = own_app();
    let (_listener, address) = listener();

    let add_in = |sublayer: Guid, action: Action, name: &str| {
        let transaction = engine.begin_transaction().unwrap();
        let spec = FilterSpec {
            mode: WfpMode::Dev,
            sublayer,
            layer: Layer::ConnectV4,
            action,
            weight: 50,
            name,
            app: &app,
            user: None,
        };
        let id = engine.add_filter(&spec).unwrap();
        transaction.commit().unwrap();
        id
    };

    for other in [SCRATCH_ABOVE, SCRATCH_BELOW] {
        // Our permit, their block: blocked, whichever sublayer is evaluated first.
        let ours = add_in(SUBLAYER_KEY, Action::Permit, "own permit");
        let theirs = add_in(other, Action::Block, "other block");
        assert_eq!(try_connect(address), Err(Some(WSAEACCES)), "own permit vs block in {other}");
        remove(&engine, &[ours, theirs]);

        // Our block, their permit: blocked as well.
        let ours = add_in(SUBLAYER_KEY, Action::Block, "own block");
        let theirs = add_in(other, Action::Permit, "other permit");
        assert_eq!(try_connect(address), Err(Some(WSAEACCES)), "own block vs permit in {other}");
        remove(&engine, &[ours, theirs]);

        // Control: permits everywhere do not block.
        let ours = add_in(SUBLAYER_KEY, Action::Permit, "own permit");
        let theirs = add_in(other, Action::Permit, "other permit");
        assert_eq!(try_connect(address), Ok(()), "permits in both sublayers ({other})");
        remove(&engine, &[ours, theirs]);
    }
    assert_eq!(try_connect(address), Ok(()));
}
