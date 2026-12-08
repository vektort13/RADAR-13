// RADAR-13 · English dictionary: view 03 "History".
// Owned by the author of the view; keys start with "history.".

export default {
  "history.title": "History",
  "history.details": "Journal status",
  "history.status.verified": "Chain verified",
  "history.status.unknown": "Journal verification unknown",
  "history.gaps.pending": "Monitoring intervals are not confirmed yet.",
  "history.f.more": "More filters",
  "history.loaded.short": { one: "{n} record", other: "{n} records" },
  "history.loaded.cached": "Offline · saved records",
  "history.loaded.show_service": "Service records: {n} · show",

  // ---- the citron field: what happened in the last 24 hours
  "history.what.label": "What happened in the last 24 hours",
  "history.what.kicker": "What happened in 24 hours",
  "history.what.since": "since {time}",
  "history.what.say": {"one":"event needs attention","other":"events need attention"},
  "history.what.none": "No events need attention",
  "history.what.note": "In the past 24 hours",
  "history.what.note.partial": "Journal partially loaded",
  "history.what.other": {
    one: "Not counted: {n} “attention” record about an action with no capability of its own; it is in the list below.",
    other: "Not counted: {n} “attention” records about actions with no capability of their own; they are in the list below.",
  },
  // the 24 hours began before the journal's first record (model v5): that time is not a gap
  "history.what.jstart": "Journal starts at {time}.",
  // the same two facts in a low window, where the explanations step aside
  "history.what.short.partial": "There may be more records.",
  "history.what.short.jstart": "Journal since {time}.",
  "history.what.longest": "longest: {time}",
  "history.what.unknown.say": "What is happening now is unknown",
  "history.what.unknown.last": "Records needing attention in the loaded records since {time}: {n}.",
  "history.what.loading.say": "Asking for the journal records",
  "history.what.loading.note": "The records will be counted when they arrive.",

  // ---- the paper column: gaps in observation of the same 24 hours
  "history.gaps.kicker": "Gaps in 24 hours",
  "history.gaps.say": { one: "{n} gap in observation", other: "{n} gaps in observation" },
  "history.gaps.say.partial": { one: "at least {n} gap in observation", other: "at least {n} gaps in observation" },
  "history.gaps.none": "No gaps in observation",
  "history.gaps.none.partial": "No gaps in the loaded records",
  "history.gaps.none.since": "No gaps in the records since {time}",
  "history.gaps.none.jstart": "No gaps in observation since the journal began ({time})",
  "history.gaps.unknown": "Clear filters to see gaps before {time}.",
  "history.partial.lead": "Observation incomplete:",
  "history.partial.narrowed.lead": "Observation narrowed by a setting:",
  "history.partial.item": "{source} — {duration}",
  "history.partial.open": "{source} — {duration}, ongoing",
  "history.partial.more": { one: "and {n} more source", other: "and {n} more sources" },

  // ---- the paper column: how to read the list
  "history.read.title": "Daily monitoring",
  "history.read.link": "Protection status",
  "history.read.gap.tag": "Hatching",
  "history.read.gap": "Intervals without monitoring",
  "history.read.seq.tag": "Record No.",
  "history.read.seq": "Records linked by a hash chain.",
  "history.read.svc.tag": "Service records",
  "history.read.svc": "Use the switch to show self-tests and summaries.",

  // ---- the field of the journal
  "history.journal.label": "RADAR-13 journal",
  "history.journal.kicker": "Journal",
  "history.journal.say": {"one":"record · chain verified","other":"records · chain verified"},
  "history.journal.note": "Integrity verified by service.",
  "history.journal.state": "The “Journal” source is now: {state}.",
  "history.journal.head": "fingerprint of the last record",
  "history.journal.proves": "Hash chain verified.",
  "history.journal.unknown.say": "The state of the journal is unknown right now",
  "history.journal.none.say": "The service does not report on the journal",
  "history.journal.none.note": "The service's confirmation has no “Journal” source: whether the chain was verified is unknown.",
  "history.journal.aged": "The service has not confirmed its state for {age}, since {time}.",
  "history.journal.aged.none": "The service has not confirmed anything.",
  "history.journal.last": "Last known state of the journal: “{state}”.",
  "history.journal.since": "since {time}",
  "history.journal.broken.word": "Integrity not verified",
  "history.journal.broken.say": "The chain of records did not verify",
  "history.journal.broken.note": "Chain verification failed. Reason:",
  "history.journal.broken.count": "Number of the last record: {n}.",

  // ---- the loud band over the list
  "history.banner.title": "Journal integrity not verified since {time}",
  "history.banner.text": "Chain verification failed. Reason:",

  // ---- list and filters
  "history.list.tag": "Records",
  "history.list.title": "All records",
  "history.list.sub": "newest first",
  "history.f.cap": "Capability",
  "history.f.cap.all": "All capabilities",
  "history.f.cap.off": " — not observed",
  "history.f.app": "Program",
  "history.f.app.all": "All programs",
  "history.f.level": "Level",
  "history.f.level.all": "All",
  "history.f.level.attention": "Attention",
  "history.f.level.suspicious": "Suspicions",
  "history.f.reset": "Clear filter",
  "history.svc.label": "Service records",
  "history.svc.note": "self-tests, checkpoints, drop totals",

  // ---- what is not being observed right now
  "history.now.label": "Not observed right now",
  "history.now.gap": "“{source}”: {state} since {time}.",
  "history.now.unknown": "No service confirmation for {age}, since {time}.",
  "history.now.unknown.noage": "No confirmation from the service.",

  // ---- how much is shown
  "history.loaded": { one: "Showing {n} record, the oldest from {time}.", other: "Showing {n} records, the oldest from {time}." },
  "history.loaded.more": "There are older records.",
  "history.loaded.start": "The journal holds no older records.",
  "history.loaded.unknown": "Whether there are older records is unknown.",
  "history.loaded.store": "No connection to the service: these records arrived earlier, older ones cannot be loaded.",
  "history.loaded.hidden": { one: "{n} service record hidden.", other: "{n} service records hidden." },
  "history.loaded.trimmed": "The newest records were taken off the page to keep it small.",
  "history.newest": "Back to the newest",
  "history.newer": { one: "{n} new record — show", other: "{n} new records — show" },

  // ---- days and rows
  "history.day.today": "Today · {date}",
  "history.day.yesterday": "Yesterday · {date}",
  "history.row.seq": "no. {seq}",

  // ---- gaps
  "history.gap.stopped": "The service was stopped",
  "history.gap.stopped.note": "The service was stopped on purpose and recorded that it stopped. Nothing was observed or recorded in between.",
  "history.gap.unclean": "The service stopped abnormally",
  "history.gap.unclean.note": "Nothing was observed from the last record to the new start. What happened in that time is unknown.",
  "history.gap.source": "The “{source}” source was not observing",
  "history.gap.startup.note": "The service had just started, and the source was still connecting.",
  "history.gap.lost": { one: "{n} event lost.", other: "{n} events lost." },
  "history.gap.lost.unknown": "How many events were lost is unknown.",
  "history.why": "Reason:",
  "history.gap.record": "record no. {seq}",
  "history.gaps.unknown": "Gaps in observation before {time} are not known to this page: the filter keeps observations only. Clear the filter to see them.",

  // ---- states of the list
  "history.loading": "Asking for journal records…",
  "history.failed.title": "The records did not arrive",
  "history.failed.text": "The service did not answer. Try opening the view again.",
  "history.offline.title": "No connection to the service",
  "history.offline.text": "The service keeps the journal. Without a connection no records can be fetched.",
  "history.empty.title": "The journal is empty",
  "history.empty.text": "The service has not recorded anything yet.",
  "history.empty.filtered.title": "Nothing matches the filter",
  "history.empty.filtered.text": "The journal has no observations like that. Change or clear the filter.",

  // ---- foot
  "history.foot.older": { one: "Load {n} more record", other: "Load {n} more records" },
  "history.foot.loading": "Asking for older records…",
  "history.foot.failed": "The older records did not arrive.",
  "history.foot.retry": "Try again",
  "history.foot.start": "The journal holds no older records: this is the oldest one kept.",
  "history.foot.store": "Older records can be fetched only while the service is connected.",
};
