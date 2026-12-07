//! Tests of the persistent Lab object set against the real filtering engine.
//!
//! They need an elevated administrator, so every one is `#[ignore]`d; run
//! them with `cargo test -p r13-wfp -- --ignored`.
//!
//! What they do to the machine, and what they do not:
//! * persistent objects are added **only** under the Lab keys
//!   ([`WfpMode::Lab`]), and only filters for this test executable or a copy
//!   of it under the target directory (the Lab set refuses anything else);
//! * every test purges the Lab set when it starts (leftovers of an
//!   interrupted run) and again when it ends, also when it fails
//!   ([`LabGuard`]); the last purge is checked from a fresh session;
//! * Dev objects are dynamic and end with their session; no Installed object
//!   is ever added (each test checks that the Installed count is unchanged);
//! * the only traffic is this process connecting to its own listener on
//!   127.0.0.1; no foreign object is modified or deleted, no engine option
//!   is set.
//!
//! They share the lock of the crate's other live tests
//! ([`crate::engine::live_tests::serial`]).

use super::*;
use crate::appid::{AppId, blob_for_tests};
use crate::blockset::{Drift, DriftBaseline};
use crate::engine::live_tests::{
    ScratchCopy, WSAEACCES, add_permit_in_sublayer, listener, own_app, serial, try_connect,
};
use crate::layer::{Action, Layer};

/// Purges the Lab set when created and when dropped (also on a failing
/// assertion), so that no test leaves a Lab object behind.
struct LabGuard {
    installed_before: usize,
}

impl LabGuard {
    fn new() -> LabGuard {
        let purged = purge(WfpMode::Lab).unwrap();
        if !purged.is_noop() {
            println!("leftover lab objects purged before the test: {purged:?}");
        }
        let installed_before = count(WfpMode::Installed);
        LabGuard { installed_before }
    }
}

impl Drop for LabGuard {
    fn drop(&mut self) {
        match purge(WfpMode::Lab) {
            Ok(purged) if !purged.is_noop() => println!("lab objects purged after the test: {purged:?}"),
            Ok(_) => {}
            Err(error) => eprintln!("LAB PURGE FAILED: {error}"),
        }
        if !std::thread::panicking() {
            assert_eq!(count(WfpMode::Lab), 0, "no lab object is left");
            assert_eq!(count(WfpMode::Installed), self.installed_before, "the Installed set is never touched");
        }
    }
}

/// Objects of `mode` seen from a fresh session of the Lab set.
fn count(mode: WfpMode) -> usize {
    Engine::open(WfpMode::Lab).unwrap().objects_of(mode).unwrap().count()
}

fn path(app: &AppId) -> String {
    app.nt_path().to_string()
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn lab_objects_outlive_their_session_until_purged() {
    let _serial = serial();
    let _lab = LabGuard::new();
    let own = own_app();
    let (_listener, address) = listener();
    assert_eq!(try_connect(address), Ok(()), "baseline");

    let ids = {
        let engine = Engine::open(WfpMode::Lab).unwrap();
        assert_eq!(engine.mode(), WfpMode::Lab);
        let change = engine.set_blocked_apps(std::slice::from_ref(&own)).unwrap();
        println!("lab block: {change:?}");
        assert_eq!(change.added, vec![path(&own)]);
        assert_eq!((change.filters_added, change.filters_removed), (4, 0));
        // First call after open: the (empty) store against the request.
        let expected = Drift {
            baseline: DriftBaseline::RequestedSet,
            missing_apps: vec![path(&own)],
            missing_filters: 4,
            extra_apps: vec![],
            extra_filters: 0,
        };
        assert_eq!(change.drift, Some(expected));
        assert!(engine.is_owner());
        assert_eq!(try_connect(address), Err(Some(WSAEACCES)));
        change.blocked.apps()[0].filters
        // The session is closed here; a Dev session would take its filters with it.
    };

    let observer = Engine::open(WfpMode::Lab).unwrap();
    let objects = observer.own_objects().unwrap();
    assert!(objects.provider_present && objects.provider_persistent);
    assert!(objects.sublayer_present && objects.sublayer_persistent);
    assert_eq!(objects.filters.len(), 4, "{objects:#?}");
    assert_eq!(objects.count(), 6);
    for info in &objects.filters {
        assert!(ids.all().contains(&info.id));
        assert_eq!(info.app_path.as_deref(), Some(own.nt_path()));
        assert_eq!(info.action, Some(Action::Block));
        assert_eq!(info.conditions, 1);
        assert!(info.persistent && !info.boot_time && info.in_own_sublayer);
    }
    assert_eq!(try_connect(address), Err(Some(WSAEACCES)), "the block outlived its session");
    assert_eq!(
        observer.sublayer_weights().unwrap().own.map(|weight| weight >= WfpMode::Lab.sublayer_weight()),
        Some(true)
    );

    // A Dev session neither sees the Lab filters as its own nor may delete them.
    {
        let dev = Engine::open_dynamic().unwrap();
        assert_eq!(dev.own_filter(ids.connect_v4).unwrap(), None);
        assert!(dev.list_own_filters().unwrap().iter().all(|info| !ids.all().contains(&info.id)));
        let transaction = dev.begin_transaction().unwrap();
        assert_eq!(transaction.remove_filter(ids.connect_v4), Err(WfpError::ForeignFilter { id: ids.connect_v4.0 }));
        drop(transaction);
        assert_eq!(dev.purge(), Err(WfpError::NotPersistent { mode: WfpMode::Dev }));
    }

    // A new session of the set adopts the objects: the same request changes nothing.
    let adopter = Engine::open(WfpMode::Lab).unwrap();
    let again = adopter.set_blocked_apps(std::slice::from_ref(&own)).unwrap();
    assert!(again.is_noop(), "{again:?}");
    assert_eq!(again.blocked.apps()[0].filters, ids);
    let drift = again.drift.expect("persistent sets report drift");
    assert_eq!(drift.baseline, DriftBaseline::RequestedSet);
    assert!(drift.is_empty(), "{drift:?}");
    assert!(adopter.is_owner());

    let purged = adopter.purge().unwrap();
    println!("purge: {purged:?}");
    assert_eq!(
        purged,
        Purged {
            mode: WfpMode::Lab,
            filters_deleted: 4,
            filters_vanished: 0,
            sublayer: ObjectFate::Deleted,
            provider: ObjectFate::Deleted,
            foreign_filters_in_sublayer: 0,
            sublayer_names_other_provider: false,
        }
    );
    assert!(purged.nothing_left());
    assert!(!adopter.is_owner());
    assert_eq!(try_connect(address), Ok(()), "connects again after the purge");
    assert_eq!(count(WfpMode::Lab), 0);
    let twice = purge(WfpMode::Lab).unwrap();
    assert!(twice.is_noop() && twice.nothing_left(), "{twice:?}");
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn drift_is_reported_and_repaired() {
    let _serial = serial();
    let _lab = LabGuard::new();
    let own = own_app();
    let copy = ScratchCopy::new("lab-drift");
    let second = copy.app();

    let service = Engine::open(WfpMode::Lab).unwrap();
    let first = service.set_blocked_apps(std::slice::from_ref(&own)).unwrap();
    let ids = first.blocked.apps()[0].filters;

    // Another session of the set deletes one filter and adds one for another program.
    {
        let intruder = Engine::open(WfpMode::Lab).unwrap();
        let transaction = intruder.begin_transaction().unwrap();
        transaction.remove_filter(ids.recv_accept_v6).unwrap();
        transaction.add_app_filter(Layer::ConnectV4, &second, Action::Block, 1, "added behind the back").unwrap();
        transaction.commit().unwrap();
    }

    let next = service.set_blocked_apps(std::slice::from_ref(&own)).unwrap();
    println!("after outside changes: {next:?}");
    let expected = Drift {
        baseline: DriftBaseline::LastCommit,
        missing_apps: vec![path(&own)],
        missing_filters: 1,
        extra_apps: vec![path(&second)],
        extra_filters: 1,
    };
    assert_eq!(next.drift, Some(expected));
    assert_eq!(next.repaired, vec![path(&own)]);
    assert_eq!(next.removed, vec![path(&second)]);
    assert_eq!((next.filters_added, next.filters_removed), (1, 1));
    assert_eq!(next.blocked.apps()[0].filters.connect_v4, ids.connect_v4);

    // Nothing changed since: no drift.
    let quiet = service.set_blocked_apps(std::slice::from_ref(&own)).unwrap();
    assert!(quiet.is_noop());
    let drift = quiet.drift.unwrap();
    assert_eq!(drift.baseline, DriftBaseline::LastCommit);
    assert!(drift.is_empty(), "{drift:?}");

    // A restarted service with another policy: the store against its request.
    let restarted = Engine::open(WfpMode::Lab).unwrap();
    let change = restarted.set_blocked_apps(std::slice::from_ref(&second)).unwrap();
    let expected = Drift {
        baseline: DriftBaseline::RequestedSet,
        missing_apps: vec![path(&second)],
        missing_filters: 4,
        extra_apps: vec![path(&own)],
        extra_filters: 4,
    };
    assert_eq!(change.drift, Some(expected));
    assert_eq!((change.added.clone(), change.removed.clone()), (vec![path(&second)], vec![path(&own)]));

    // The first session's next call sees everything it committed gone.
    let stale = service.set_blocked_apps(&[]).unwrap();
    let drift = stale.drift.unwrap();
    assert_eq!((drift.baseline, drift.missing_filters, drift.extra_filters), (DriftBaseline::LastCommit, 4, 4));
    assert_eq!(stale.filters_removed, 4);
    assert_eq!(restarted.own_objects().unwrap().filters.len(), 0);
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn dev_and_lab_objects_coexist_and_stay_apart() {
    let _serial = serial();
    let _lab = LabGuard::new();
    let own = own_app();
    let copy = ScratchCopy::new("lab-coexist");
    let second = copy.app();
    let (_listener, address) = listener();

    let lab = Engine::open(WfpMode::Lab).unwrap();
    let lab_set = lab.set_blocked_apps(std::slice::from_ref(&second)).unwrap().blocked;
    let dev = Engine::open_dynamic().unwrap();
    let dev_change = dev.set_blocked_apps(std::slice::from_ref(&own)).unwrap();
    assert_eq!(dev_change.drift, None, "the Dev set reports no drift");
    assert!(dev.is_owner());
    assert_eq!(try_connect(address), Err(Some(WSAEACCES)), "this executable is blocked by the Dev set");

    // Each session lists only its own set; both are visible to either.
    let dev_objects = dev.own_objects().unwrap();
    assert_eq!(dev_objects.filters.len(), 4);
    assert!(dev_objects.filters.iter().all(|info| !info.persistent && dev_change.blocked.owns(info.id)));
    assert!(!dev_objects.provider_persistent && !dev_objects.sublayer_persistent);
    let lab_objects = lab.own_objects().unwrap();
    assert_eq!(lab_objects.filters.len(), 4);
    assert!(lab_objects.filters.iter().all(|info| info.persistent && lab_set.owns(info.id)));
    assert_eq!(lab.objects_of(WfpMode::Dev).unwrap().count(), 6);
    assert_eq!(dev.objects_of(WfpMode::Lab).unwrap().count(), 6);

    // Purging the Lab set leaves the Dev set alone.
    let purged = lab.purge().unwrap();
    assert_eq!(
        (purged.filters_deleted, purged.sublayer, purged.provider),
        (4, ObjectFate::Deleted, ObjectFate::Deleted)
    );
    assert_eq!(dev.own_objects().unwrap().filters.len(), 4);
    assert_eq!(try_connect(address), Err(Some(WSAEACCES)), "the Dev block is still in force");

    // The Dev set ends with its session.
    drop(dev);
    assert_eq!(count(WfpMode::Dev), 0);
    assert_eq!(count(WfpMode::Lab), 0);
    assert_eq!(try_connect(address), Ok(()));
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn a_filter_of_another_provider_keeps_the_lab_sublayer() {
    let _serial = serial();
    let _lab = LabGuard::new();
    let own = own_app();

    let lab = Engine::open(WfpMode::Lab).unwrap();
    lab.set_blocked_apps(std::slice::from_ref(&own)).unwrap();
    // A Dev (dynamic) permit in the Lab sublayer stands in for another product's filter.
    let dev = Engine::open_dynamic().unwrap();
    dev.ensure_provider_and_sublayer().unwrap();
    let squatter =
        add_permit_in_sublayer(&dev, WfpMode::Lab.sublayer_key(), &own, "other provider in the lab sublayer");

    let purged = lab.purge().unwrap();
    println!("purge with a foreign filter in the sublayer: {purged:?}");
    assert_eq!(purged.filters_deleted, 4);
    assert_eq!(purged.foreign_filters_in_sublayer, 1);
    assert_eq!((purged.sublayer, purged.provider), (ObjectFate::Kept, ObjectFate::Kept));
    assert!(!purged.nothing_left());
    assert!(dev.own_filter(squatter).unwrap().is_some(), "the other provider's filter is untouched");

    // Once it is gone, the next purge removes the rest.
    drop(dev);
    let rest = purge(WfpMode::Lab).unwrap();
    println!("second purge: {rest:?}");
    assert_eq!((rest.filters_deleted, rest.sublayer, rest.provider), (0, ObjectFate::Deleted, ObjectFate::Deleted));
    assert!(rest.nothing_left());
}

#[test]
#[ignore = "needs an elevated administrator and the live filtering engine"]
fn the_lab_set_refuses_executables_outside_a_target_directory() {
    let _serial = serial();
    let _lab = LabGuard::new();
    let own = own_app();
    assert!(crate::lab_path_allowed(own.nt_path()), "the test executable lies under the target directory");
    let outside = AppId::from_blob(blob_for_tests(r"\device\harddiskvolume9\tools\example.exe")).unwrap();

    let engine = Engine::open(WfpMode::Lab).unwrap();
    let refused = engine.set_blocked_apps(&[own.clone(), outside.clone()]).unwrap_err();
    assert_eq!(refused, WfpError::LabAppRefused { path: path(&outside) });
    assert!(refused.is_usage_error());
    let transaction = engine.begin_transaction().unwrap();
    assert_eq!(
        transaction.add_app_filter(Layer::ConnectV4, &outside, Action::Block, 1, "refused"),
        Err(WfpError::LabAppRefused { path: path(&outside) })
    );
    drop(transaction);
    assert_eq!(count(WfpMode::Lab), 0, "nothing was created");
    assert!(!engine.is_owner());
}
