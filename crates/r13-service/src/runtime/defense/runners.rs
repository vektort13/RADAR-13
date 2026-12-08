//! Independent loops keep slow COM providers away from directory and handle sampling.
use super::*;
use r13_model::{SecurityCheck, SecurityFlag};
use std::path::{Path, PathBuf};

fn wait(ctx: &SensorContext, d: &mut Delivery, interval: Duration) -> bool {
    let due = Instant::now() + interval;
    loop {
        if !d.flush(ctx) || ctx.stopping() {
            return true;
        }
        let now = Instant::now();
        if now >= due {
            return false;
        }
        if ctx.sleep((due - now).min(Duration::from_millis(250))) {
            return true;
        }
    }
}
fn failure(ctx: &SensorContext, d: &mut Delivery, source: SourceId, reason: String) -> RunEnd {
    d.flush(ctx);
    ctx.board.set(source, BoardState::Failed { reason: reason.clone() });
    RunEnd::Failed(reason)
}
fn stopped(ctx: &SensorContext, d: &mut Delivery, source: SourceId) -> RunEnd {
    d.flush(ctx);
    let _ = ctx.tx.try_send(Input::Sensor {
        source,
        signal: SensorSignal::Stopped { reason: r13_model::reason::STOPPED.into() },
    });
    ctx.board.set(source, BoardState::Stopped);
    RunEnd::Stopped
}
/// Protection settings: 30-second COM/WMI/registry snapshots.
pub fn run_os(ctx: &SensorContext) -> RunEnd {
    let _com = match native::Apartment::new() {
        Ok(a) => a,
        Err(e) => return RunEnd::Failed(e),
    };
    let mut d = Delivery::default();
    let mut book = DiffBook::default();
    loop {
        if ctx.stopping() {
            break;
        }
        let mut status = native::os_status();
        let readable = status
            .checks
            .iter()
            .filter(|c| matches!(c.state, SecurityCheckState::Enabled | SecurityCheckState::Disabled))
            .count();
        let partial = status.checks.iter().any(|c| c.state == SecurityCheckState::Unknown);
        let snapshot = protection_snapshot(&status);
        for (key, item) in snapshot.items {
            let mut one = Snapshot::new(format!("os.protection.{key}"), snapshot.origin, snapshot.kind);
            one.insert(key, item);
            d.events(SourceId::OsProtection, book.apply(one));
        }
        if let Some((version, count)) = drivers::source() {
            status.checks.push(SecurityCheck {
                id: "driver_indicators".into(),
                state: SecurityCheckState::Enabled,
                value: Some(format!("Microsoft {version}; {count} SHA256 Authenticode indicators")),
                reason: None,
            });
        }
        if d.controls.len() < 64 {
            d.controls.push_back(Input::SecurityStatus { status });
        }
        if readable == 0 {
            return failure(ctx, &mut d, SourceId::OsProtection, "security.query_failed".into());
        }
        d.status(ctx, SourceId::OsProtection, partial.then(|| "security.partial".into()));
        if wait(ctx, &mut d, Duration::from_secs(30)) {
            break;
        }
    }
    stopped(ctx, &mut d, SourceId::OsProtection)
}

#[derive(Default)]
struct DriverCache {
    seen: BTreeMap<String, (u64, u64, Option<String>)>,
}
impl DriverCache {
    fn inspect(&mut self, path: &Path) -> Result<Option<String>, String> {
        use std::os::windows::fs::MetadataExt;
        if !native::local_file_path(path) {
            return Err("security.nonlocal_path".into());
        }
        let _parents = native::local_guard(path)?;
        let _file = r13_winsec::file::FileIdentityGuard::open(path).map_err(|_| "security.query_failed")?;
        let metadata = std::fs::symlink_metadata(path).map_err(|_| "security.query_failed")?;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err("security.nonlocal_path".into());
        }
        let key = path.to_string_lossy().to_lowercase();
        let fingerprint = (metadata.len(), metadata.last_write_time());
        if let Some((size, write, result)) = self.seen.get(&key)
            && (*size, *write) == fingerprint
        {
            return Ok(result.clone());
        }
        let result = drivers::check(path)?;
        if self.seen.len() >= 2048 {
            self.seen.pop_first();
        }
        self.seen.insert(key, (fingerprint.0, fingerprint.1, result.clone()));
        Ok(result)
    }
}
fn driver_path(raw: &str) -> Option<PathBuf> {
    let raw = raw.trim().trim_matches('"');
    let raw = raw.strip_prefix(r"\??\").unwrap_or(raw);
    let lower = raw.to_lowercase();
    let windows = std::env::var("SystemRoot").ok()?;
    let path = if lower.starts_with(r"\systemroot\") {
        format!("{windows}\\{}", &raw[12..])
    } else if lower.starts_with(r"%systemroot%\") {
        format!("{windows}\\{}", &raw[13..])
    } else if lower.starts_with(r"system32\") {
        format!("{windows}\\{raw}")
    } else {
        raw.into()
    };
    let path = PathBuf::from(path);
    native::local_file_path(&path).then_some(path)
}
/// Quiet-baseline persistence inventory, refreshed every 60 seconds.
pub fn run_persistence(ctx: &SensorContext) -> RunEnd {
    let _com = match native::Apartment::new() {
        Ok(a) => a,
        Err(e) => return RunEnd::Failed(e),
    };
    let mut d = Delivery::default();
    let mut book = DiffBook::default();
    let mut drivers = DriverCache::default();
    let mut alerted = BTreeMap::<String, String>::new();
    loop {
        if ctx.stopping() {
            break;
        }
        let mut all = native::registry_snapshots();
        all.extend(native::startup_snapshots());
        all.extend([native::service_snapshot(), native::task_snapshot(), native::wmi_snapshot()]);
        let mut errors = vec![];
        let mut readable = 0;
        for snapshot in all {
            errors.extend(snapshot.errors.iter().cloned());
            if snapshot.errors.is_empty() {
                readable += 1;
            }
            if snapshot.scope == "scm" {
                for (key, item) in &snapshot.items {
                    if !item.value.starts_with("type=1;") && !item.value.starts_with("type=2;") {
                        continue;
                    }
                    let Some(image) = &item.image else { continue };
                    let Some(path) = driver_path(image) else { continue };
                    match drivers.inspect(&path) {
                        Ok(Some(indicator)) => {
                            if alerted.get(key) != Some(&indicator) {
                                let mut e = SecurityEvent::new(
                                    SecurityEventKind::DriverLoaded,
                                    key,
                                    SecurityOrigin::DriverSnapshot,
                                );
                                e.related_image = Some(path.to_string_lossy().into());
                                e.after = Some(indicator.clone());
                                e.flags = vec![SecurityFlag::KnownVulnerable];
                                d.events(SourceId::Persistence, vec![e]);
                                if alerted.len() < 4096 {
                                    alerted.insert(key.clone(), indicator);
                                }
                            }
                        }
                        Ok(None) => {
                            alerted.remove(key);
                        }
                        Err(e) => errors.push(e),
                    }
                }
            }
            d.events(SourceId::Persistence, book.apply(snapshot));
        }
        if readable == 0 {
            return failure(
                ctx,
                &mut d,
                SourceId::Persistence,
                errors.first().cloned().unwrap_or_else(|| "security.query_failed".into()),
            );
        }
        if book.capacity_hit {
            errors.push("security.capacity".into());
        }
        d.status(ctx, SourceId::Persistence, errors.first().map(|_| "security.partial".into()));
        if wait(ctx, &mut d, Duration::from_secs(60)) {
            break;
        }
    }
    stopped(ctx, &mut d, SourceId::Persistence)
}
fn logs(ctx: &SensorContext, sysmon: bool) -> RunEnd {
    let source = if sysmon { SourceId::SystemMonitor } else { SourceId::WindowsSecurity };
    let names = if sysmon {
        vec!["Microsoft-Windows-Sysmon/Operational"]
    } else {
        vec![
            "Security",
            "System",
            "Microsoft-Windows-Windows Defender/Operational",
            "Microsoft-Windows-TaskScheduler/Operational",
            "Microsoft-Windows-WMI-Activity/Operational",
        ]
    };
    let mut channels: Vec<_> = names.into_iter().map(|n| eventlog::Channel::new(n, sysmon)).collect();
    let mut decoder = eventlog::Decoder::default();
    let mut d = Delivery::default();
    let mut drivers = DriverCache::default();
    loop {
        if ctx.stopping() {
            break;
        }
        let mut errors = vec![];
        let mut readable = 0;
        for channel in &mut channels {
            match channel.poll() {
                Ok(events) => {
                    readable += 1;
                    let lost = channel.take_lost();
                    if lost > 0 {
                        let total = d.lost.entry(source).or_default();
                        *total = total.saturating_add(lost);
                        errors.push("security.partial".into());
                    }
                    let mut decoded = vec![];
                    for raw in events {
                        if let Some(mut event) = decoder.decode(raw, r13_winsec::clock::now().utc_ms) {
                            if event.kind == SecurityEventKind::DriverLoaded
                                && let Some(image) = &event.related_image
                                && let Some(path) = driver_path(image)
                                && let Ok(Some(indicator)) = drivers.inspect(&path)
                            {
                                event.flags.push(SecurityFlag::KnownVulnerable);
                                event.after = Some(indicator);
                            }
                            decoded.push(event);
                        }
                    }
                    d.events(source, decoded);
                    if channel.backlog {
                        errors.push("security.partial".into());
                    }
                }
                Err(e) => errors.push(e),
            }
        }
        if !sysmon && let Err(e) = native::audit_coverage() {
            errors.push(e)
        }
        if readable == 0 {
            return failure(ctx, &mut d, source, log_failure_reason(sysmon, &errors).into());
        }
        d.status(
            ctx,
            source,
            errors.first().map(|e| match e.as_str() {
                "security.audit_unavailable" | "security.query_failed" => e.clone(),
                _ => "security.partial".into(),
            }),
        );
        if wait(ctx, &mut d, Duration::from_secs(2)) {
            break;
        }
    }
    stopped(ctx, &mut d, source)
}
fn log_failure_reason(sysmon: bool, errors: &[String]) -> &'static str {
    if sysmon && errors.len() == 1 && eventlog::missing_channel(&errors[0]) {
        "security.sysmon_unavailable"
    } else {
        "security.log_unavailable"
    }
}
/// Structured Security/System/Defender/task/WMI event logs.
pub fn run_logs(ctx: &SensorContext) -> RunEnd {
    logs(ctx, false)
}
/// Existing optional Sysmon; installs and configures nothing.
pub fn run_sysmon(ctx: &SensorContext) -> RunEnd {
    logs(ctx, true)
}

/// Sampled credential-process handle grants, independently polled.
pub fn run_access(ctx: &SensorContext) -> RunEnd {
    let mut sampler = match process_access::Sampler::new() {
        Ok(s) => s,
        Err(e) => return RunEnd::Failed(e),
    };
    let mut d = Delivery::default();
    loop {
        if ctx.stopping() {
            break;
        }
        match sampler.poll() {
            Ok(events) => {
                let n = d.lost.entry(SourceId::ProcessAccess).or_default();
                *n = n.saturating_add(sampler.take_lost());
                d.events(SourceId::ProcessAccess, events);
                d.status(ctx, SourceId::ProcessAccess, Some("security.sampled".into()));
            }
            Err(e) => return failure(ctx, &mut d, SourceId::ProcessAccess, e),
        }
        ctx.board
            .set(SourceId::ProcessAccess, BoardState::Working { detail: format!("partial: {}", sampler.detail()) });
        if wait(ctx, &mut d, Duration::from_secs(5)) {
            break;
        }
    }
    stopped(ctx, &mut d, SourceId::ProcessAccess)
}
/// Bounded directory mutation notifications; actor remains unknown.
pub fn run_files(ctx: &SensorContext) -> RunEnd {
    let mut watcher = match files::Watcher::new() {
        Ok(w) => w,
        Err(e) => return RunEnd::Failed(e),
    };
    let mut d = Delivery::default();
    loop {
        if ctx.stopping() {
            break;
        }
        match watcher.poll() {
            Ok(events) => {
                d.events(SourceId::FileActivity, events);
                d.status(ctx, SourceId::FileActivity, Some("security.sampled".into()));
            }
            Err(e) => return failure(ctx, &mut d, SourceId::FileActivity, e),
        }
        ctx.board.set(SourceId::FileActivity, BoardState::Working { detail: format!("partial: {}", watcher.detail()) });
        if wait(ctx, &mut d, Duration::from_secs(1)) {
            break;
        }
    }
    stopped(ctx, &mut d, SourceId::FileActivity)
}

#[cfg(test)]
mod log_health_tests {
    use super::*;
    #[test]
    fn sysmon_query_and_access_failures_remain_problems() {
        let absent = vec!["security.eventlog_failed:80073a9f".into()];
        let denied = vec!["security.eventlog_failed:80070005".into()];
        assert_eq!(log_failure_reason(true, &absent), "security.sysmon_unavailable");
        assert_eq!(log_failure_reason(false, &absent), "security.log_unavailable");
        assert_eq!(log_failure_reason(true, &denied), "security.log_unavailable");
        assert_eq!(log_failure_reason(true, &[]), "security.log_unavailable");
        assert_eq!(log_failure_reason(true, &[absent[0].clone(), denied[0].clone()]), "security.log_unavailable");
    }
}
