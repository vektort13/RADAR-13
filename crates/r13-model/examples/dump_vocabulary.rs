//! Writes the vocabulary of the model ([`r13_model::vocabulary::vocabulary`])
//! as pretty-printed JSON with a trailing line feed to
//! `lab/results/catalog/vocabulary.json` in the repository:
//!
//! ```text
//! ./tools/dev/cargo.cmd run -p r13-model --example dump_vocabulary
//! ```
//!
//! With one argument it writes to that path instead (`-` for standard
//! output). A unit test of the `vocabulary` module fails when the file in
//! the repository differs from what this example writes.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let json = match serde_json::to_string_pretty(&r13_model::vocabulary::vocabulary()) {
        Ok(json) => format!("{json}\n"),
        Err(error) => {
            eprintln!("dump_vocabulary: cannot encode the vocabulary: {error}");
            return ExitCode::FAILURE;
        }
    };
    let target = std::env::args_os().nth(1).map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..").join(r13_model::vocabulary::VOCABULARY_FILE)
    });
    if target.as_os_str() == "-" {
        let mut stdout = std::io::stdout().lock();
        return match stdout.write_all(json.as_bytes()).and_then(|()| stdout.flush()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("dump_vocabulary: cannot write to standard output: {error}");
                ExitCode::FAILURE
            }
        };
    }
    match std::fs::write(&target, json.as_bytes()) {
        Ok(()) => {
            eprintln!("dump_vocabulary: wrote {}", target.display());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("dump_vocabulary: cannot write {}: {error}", target.display());
            ExitCode::FAILURE
        }
    }
}
