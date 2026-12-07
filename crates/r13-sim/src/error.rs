//! The error type of scenario execution.

use std::fmt;

use crate::report::Outcome;

/// Why a scenario stopped before its end.
///
/// A failed API call that the scenario exists to *show* (a refused hook, a
/// read of an absent format) is not an error: it is recorded as a step. An
/// error means the scenario could not continue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SimError {
    /// The overall time limit was reached. Everything installed so far was removed.
    TimeLimit,
    /// A Windows call the scenario depends on failed; the step list shows it too.
    Api {
        /// Function name.
        api: &'static str,
        /// Last-error code.
        code: u32,
    },
    /// The private window station could not be established or verified, so
    /// the clipboard content operation was refused. Nothing was written or read.
    Isolation(String),
    /// A child process could not be started.
    Spawn(String),
    /// A child process sent something that is not the protocol, or too much of it.
    ChildProtocol {
        /// Role of the child.
        role: &'static str,
        /// What was wrong.
        detail: String,
    },
    /// A child process ended without doing its part.
    ChildFailed {
        /// Role of the child.
        role: &'static str,
        /// What happened.
        detail: String,
    },
    /// Writing the report (or a protocol line) failed.
    Output(String),
}

impl SimError {
    /// The run outcome this error leads to.
    ///
    /// `Api` and `Isolation` mean "ran, but not as asked" ([`Outcome::Deviated`]);
    /// child and output failures are the simulator's own ([`Outcome::Internal`]).
    pub const fn outcome(&self) -> Outcome {
        match self {
            SimError::TimeLimit => Outcome::TimeLimit,
            SimError::Api { .. } | SimError::Isolation(_) => Outcome::Deviated,
            SimError::Spawn(_)
            | SimError::ChildProtocol { .. }
            | SimError::ChildFailed { .. }
            | SimError::Output(_) => Outcome::Internal,
        }
    }
}

impl fmt::Display for SimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SimError::TimeLimit => write!(f, "time limit exceeded"),
            SimError::Api { api, code } => write!(f, "{api} failed with error {code}"),
            SimError::Isolation(detail) => write!(f, "private window station not established: {detail}"),
            SimError::Spawn(detail) => write!(f, "could not start a child process: {detail}"),
            SimError::ChildProtocol { role, detail } => write!(f, "child '{role}' broke the protocol: {detail}"),
            SimError::ChildFailed { role, detail } => write!(f, "child '{role}' failed: {detail}"),
            SimError::Output(detail) => write!(f, "could not write output: {detail}"),
        }
    }
}

impl std::error::Error for SimError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcomes() {
        assert_eq!(SimError::TimeLimit.outcome(), Outcome::TimeLimit);
        assert_eq!(SimError::Api { api: "CreateWindowExW", code: 5 }.outcome(), Outcome::Deviated);
        assert_eq!(SimError::Isolation("x".into()).outcome(), Outcome::Deviated);
        assert_eq!(SimError::Spawn("x".into()).outcome(), Outcome::Internal);
        assert_eq!(SimError::ChildProtocol { role: "clip-owner", detail: "x".into() }.outcome(), Outcome::Internal);
        assert_eq!(SimError::ChildFailed { role: "clip-owner", detail: "x".into() }.outcome(), Outcome::Internal);
        assert_eq!(SimError::Output("x".into()).outcome(), Outcome::Internal);
    }

    #[test]
    fn display_names_the_cause() {
        assert_eq!(SimError::Api { api: "OpenClipboard", code: 5 }.to_string(), "OpenClipboard failed with error 5");
        assert!(
            SimError::ChildFailed { role: "clip-reader", detail: "exit code 9".into() }
                .to_string()
                .contains("clip-reader")
        );
        let _: &dyn std::error::Error = &SimError::TimeLimit;
    }
}
