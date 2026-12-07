//! RADAR-13 laboratory runner: the `r13-probe` binary.
//!
//! The probe answers, for one Windows build, which product assumptions about
//! ETW events hold, using the five-step evidence ladder of the documentation
//! page «Лаборатория» (docs/src/lab/index.md):
//!
//! 1. the event's schema is registered (TDH);
//! 2. the event occurs when a known action is performed;
//! 3. the event reaches a real-time session without a driver or a protected
//!    process (here: an elevated administrator's session in the interactive
//!    session; the service's own session is not tested by this crate);
//! 4. the event names the right process instance (PID and creation time);
//! 5. its semantics are as measured: what it means and what it does not.
//!
//! Ground truth is the simulator `r13-sim`: it performs exactly one known,
//! harmless action per scenario and reports what it called, in which process
//! instance, when, and with what result. The probe captures the providers
//! during the simulator's run with the product's own adapters (`r13-etw`) and
//! compares.
//!
//! # Commands
//!
//! | command | does | needs |
//! |---|---|---|
//! | `env` | environment facts ([`mod@env`]) | nothing |
//! | `schema` | step 1 for Win32k 459, 460, 463, 1000..=1003 and Kernel-Process 1, 2, 15 ([`schema`]) | nothing |
//! | `run --scenario NAME` / `--all` | captures and judgements ([`run`]) | elevation |
//! | `matrix` | `env` + `schema` + all scenarios with repetitions + merged rows; writes `lab/results/<build>/matrix.json` and `matrix.md` ([`matrix`]) | elevation |
//!
//! Exit codes: 0 every expected row verified; 1 some row (or schema) not
//! verified; 2 usage error; 3 environment not suitable (not elevated, session
//! 0, provider not registered, simulator missing, ETW access denied).
//!
//! # Modules
//!
//! * [`cli`]: argument parsing.
//! * [`mod@env`], [`schema`]: steps before the live run.
//! * [`scenarios`]: which simulator command line each scenario runs.
//! * [`sim`]: running the simulator with time limits and pipe caps.
//! * [`capture`]: one ETW session around one simulator run, with an end marker.
//! * [`evaluate`]: judging a capture against the simulator's report (pure).
//! * [`rows`]: row catalogue, aggregation over repetitions, row states (pure).
//! * [`merge`]: rows from other experiments' result files (pure).
//! * [`matrix`]: the result document and its Russian Markdown rendering.
//! * [`run`]: orchestration of `run` and `matrix`.
//!
//! # Lab safety
//!
//! The probe itself never opens the clipboard; it reads only the interactive
//! clipboard's sequence number (a change counter) before and after a run. It
//! installs no hook and sends no input; its only Win32k action is the keyboard
//! canary of `r13-etw` (removing a Raw Input registration it does not have),
//! used as the end marker of every capture. Every ETW session it starts is
//! named `RADAR13-lab-<pid>-<n>`, stopped before the capture returns, and
//! checked to be gone at the end. The simulator's own safety rules are in
//! its crate.
//!
//! # What the matrix does NOT prove
//!
//! * It covers one machine, one build, one account type (elevated
//!   administrator), VBS and HVCI as they are here, and the simulator's
//!   specific calls. Other arguments of the same API may behave differently.
//! * Step 3 is weakened as described above.
//! * 1003 (`GetAsyncKeyState`) is written only at the next keyboard event; the
//!   probe never presses keys, so the row normally stays "not exercised" and
//!   refers to the earlier lab script.
//! * The service end to end is not tested here; its result is merged from
//!   `e2e-service.json` when that file exists.
//! * The network rows are not measured by the probe either: they are merged
//!   from the WFP experiments' result files `wfp-deny-retry.json` and
//!   `wfp-inbound-watch.json` (inbound drops of Windows' port-scanning
//!   prevention while the port-scanning drop keyword is set, and the port-scan
//!   detector fed with them). A merged row is as recent as its file; what each
//!   of them does not prove is listed in [`merge`].

pub mod capture;
pub mod cli;
pub mod env;
pub mod evaluate;
pub mod matrix;
pub mod merge;
pub mod rows;
pub mod run;
pub mod scenarios;
pub mod schema;
pub mod sim;
