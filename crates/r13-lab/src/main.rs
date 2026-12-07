//! `r13-probe`: the RADAR-13 laboratory probe. See the `r13_lab` crate
//! documentation for the commands, the algorithms and the exit codes.

use std::io::Write;
use std::process::ExitCode;

use r13_lab::cli::{self, Command, Selection};
use r13_lab::run::{self, EXIT_ENVIRONMENT, EXIT_OK, EXIT_SHORTFALL, EXIT_USAGE, MatrixInputs};
use r13_lab::{env, matrix, scenarios, schema, sim};

fn code(value: i32) -> ExitCode {
    ExitCode::from(u8::try_from(value).unwrap_or(u8::MAX))
}

fn print_json<T: serde::Serialize>(value: &T) {
    match serde_json::to_string_pretty(value) {
        Ok(text) => println!("{text}"),
        Err(e) => eprintln!("r13-probe: could not serialise the result: {e}"),
    }
}

/// Environment check shared by the live commands; `Err` is the exit code.
fn check_env(facts: &env::EnvFacts) -> Result<(), i32> {
    let problems = facts.problems();
    if problems.is_empty() {
        return Ok(());
    }
    for p in problems {
        eprintln!("r13-probe: environment not suitable: {p}");
    }
    Err(EXIT_ENVIRONMENT)
}

fn live(command: &Command) -> i32 {
    let facts = env::collect();
    if let Err(code) = check_env(&facts) {
        return code;
    }
    let (options, selection): (&cli::LiveOptions, Vec<&'static scenarios::Scenario>) = match command {
        Command::Run { selection: Selection::One(name), live, .. } => {
            (live, scenarios::find(name).into_iter().collect())
        }
        Command::Run { live, .. } | Command::Matrix { live, .. } => (live, scenarios::SCENARIOS.iter().collect()),
        _ => return EXIT_USAGE,
    };
    let sim_path = match sim::locate(options.sim.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("r13-probe: {e}");
            return EXIT_ENVIRONMENT;
        }
    };
    let clipboard_before = run::clipboard_counter();
    let schemas = schema::probe_all();
    let mut log = std::io::stderr();
    let _ = writeln!(
        log,
        "r13-probe: build {}, {} scenario(s) x {} repetition(s)",
        facts.build_label(),
        selection.len(),
        options.repeat
    );
    let live_run = run::run_live(&selection, options, &sim_path, &mut log);
    let (live_run, fatal) = match live_run {
        Ok(l) => (l, None),
        Err(f) => (run::LiveRun::default(), Some(f)),
    };
    let clipboard_after = run::clipboard_counter();
    let left = run::sessions_left(&live_run.sessions);
    let _ = writeln!(
        log,
        "r13-probe: interactive clipboard sequence number before {clipboard_before}, after {clipboard_after} ({}); \
         ETW sessions started {}, still present {}",
        if clipboard_before == clipboard_after { "unchanged" } else { "CHANGED" },
        live_run.sessions.len(),
        left.len()
    );
    if let Some(f) = fatal {
        eprintln!("r13-probe: stopped: {f}");
        return EXIT_ENVIRONMENT;
    }
    match command {
        Command::Run { json, .. } => {
            let rows = run::build_rows(&live_run, &schemas, false);
            if *json {
                print_json(&rows);
            } else {
                print!("{}", matrix::render_row_tables(&rows));
            }
            if !left.is_empty() { EXIT_SHORTFALL } else { run::exit_code(&schemas, &rows) }
        }
        Command::Matrix { results_dir, live: options } => {
            let dir = results_dir.join(facts.build_label());
            let mut rows = run::build_rows(&live_run, &schemas, true);
            let (merged_rows, merged) = run::merged_rows(&dir);
            rows.extend(merged_rows);
            let code = run::exit_code(&schemas, &rows);
            let document = run::assemble(MatrixInputs {
                env: &facts,
                schemas: &schemas,
                live: &live_run,
                rows,
                merged,
                repeat: options.repeat,
                clipboard_unchanged: clipboard_before == clipboard_after,
                sessions_left: u32::try_from(left.len()).unwrap_or(u32::MAX),
            });
            match run::write_matrix(&dir, &document) {
                Ok((json, md)) => {
                    let _ = writeln!(log, "r13-probe: wrote {} and {}", json.display(), md.display());
                }
                Err(e) => {
                    eprintln!("r13-probe: could not write the matrix into {}: {e}", dir.display());
                    return EXIT_SHORTFALL;
                }
            }
            print!("{}", matrix::render_schema_table(&document.schemas));
            print!("{}", matrix::render_row_tables(&document.rows));
            if !left.is_empty() { EXIT_SHORTFALL } else { code }
        }
        _ => EXIT_USAGE,
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match cli::parse(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("r13-probe: {e}\n\n{}", cli::help_text());
            return code(EXIT_USAGE);
        }
    };
    code(match &command {
        Command::Help => {
            print!("{}", cli::help_text());
            EXIT_OK
        }
        Command::Env => {
            let facts = env::collect();
            print_json(&facts);
            check_env(&facts).err().unwrap_or(EXIT_OK)
        }
        Command::Schema => {
            let facts = env::collect();
            let results = schema::probe_all();
            print_json(&results);
            if !(facts.providers.win32k && facts.providers.kernel_process) {
                EXIT_ENVIRONMENT
            } else if results.iter().all(|r| r.verified) {
                EXIT_OK
            } else {
                EXIT_SHORTFALL
            }
        }
        Command::Run { .. } | Command::Matrix { .. } => live(&command),
    })
}
