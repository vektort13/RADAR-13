//! Prints the catalogue of risk codes ([`r13_analytics::catalog::catalog`]) as
//! pretty-printed JSON to standard output.
//!
//! ```text
//! ./tools/dev/cargo.cmd run -p r13-analytics --example dump_codes > lab/results/catalog/risk-codes.json
//! ```
//!
//! A unit test of the `catalog` module fails when that file differs from
//! what this example prints.

use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
    let json = match serde_json::to_string_pretty(&r13_analytics::catalog::catalog()) {
        Ok(json) => json,
        Err(error) => {
            eprintln!("dump_codes: cannot encode the catalogue: {error}");
            return ExitCode::FAILURE;
        }
    };
    let mut stdout = std::io::stdout().lock();
    match writeln!(stdout, "{json}").and_then(|()| stdout.flush()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("dump_codes: cannot write to standard output: {error}");
            ExitCode::FAILURE
        }
    }
}
