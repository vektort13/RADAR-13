//! The line protocol between a scenario (parent) and the child processes it
//! spawns of itself.
//!
//! # Transport
//!
//! The child's standard output and standard input are anonymous pipes.
//! Every message is one line of UTF-8 terminated by `\n`.
//!
//! # Child to parent
//!
//! JSON objects tagged by `"msg"`:
//!
//! * `{"msg":"ready","station":"...","desktop":"..."}` — sent by the
//!   `clip-relay` children once they are attached to the private window
//!   station (the owner: after it has written the text). The names are what
//!   the next child must open.
//! * `{"msg":"report","outcome":N,"steps":[...],"notes":[...]}` — always the
//!   last message. `outcome` is the child's exit code (see
//!   [`crate::report::Outcome`]); `steps` and `notes` are merged into the
//!   parent's report.
//!
//! # Parent to child
//!
//! The words `go` (reader: read now) and `exit` (owner: stop owning and
//! finish). End of input means the same as `exit`: a child never outlives a
//! parent that went away.
//!
//! # Bounds and distrust
//!
//! A parent treats its child's output as external input: a line longer than
//! [`limits::MAX_CHILD_LINE_BYTES`], more than [`limits::MAX_CHILD_MESSAGES`]
//! messages, invalid UTF-8/JSON, an unknown message, more steps or notes
//! than a report may hold, an unknown outcome code, or station/desktop names
//! that do not have the shape of a private station are all protocol errors;
//! the child is killed and the scenario fails with exit code 4. A child
//! accepts at most [`limits::MAX_PARENT_LINE_BYTES`] bytes per command line.

use std::fmt;
use std::io::BufRead;

use serde::{Deserialize, Serialize};

use crate::limits;
use crate::names;
use crate::report::{Outcome, Step};

/// A message from a child process to its parent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "msg", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChildMessage {
    /// The child is attached to the private window station.
    Ready {
        /// Name of the private window station.
        station: String,
        /// Name of the desktop inside it.
        desktop: String,
    },
    /// The child's final word.
    Report {
        /// The child's exit code.
        outcome: u8,
        /// The calls the child made.
        steps: Vec<Step>,
        /// The child's notes.
        notes: Vec<String>,
    },
}

/// A command from a parent to a child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParentCommand {
    /// Reader: perform the read now.
    Go,
    /// Owner: stop and finish. Also what end of input means.
    Exit,
}

impl ParentCommand {
    /// The line sent for this command, without the terminator.
    pub const fn as_line(self) -> &'static str {
        match self {
            ParentCommand::Go => "go",
            ParentCommand::Exit => "exit",
        }
    }

    /// Parses one received line. Anything unknown is `None`.
    pub fn from_line(line: &[u8]) -> Option<Self> {
        match line {
            b"go" => Some(ParentCommand::Go),
            b"exit" => Some(ParentCommand::Exit),
            _ => None,
        }
    }
}

/// Why a line could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineError {
    /// The line is longer than the allowed maximum; reading stops there.
    TooLong,
    /// The underlying read failed.
    Io(std::io::ErrorKind),
}

impl fmt::Display for LineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LineError::TooLong => write!(f, "line longer than the allowed maximum"),
            LineError::Io(kind) => write!(f, "read failed: {kind}"),
        }
    }
}

impl std::error::Error for LineError {}

/// Why a child's line was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtocolError {
    /// See [`LineError`].
    Line(LineError),
    /// Not UTF-8, not JSON, or not a known message.
    Malformed(String),
    /// More steps or notes than a report may hold.
    TooManyItems,
    /// `outcome` is not one of the defined exit codes.
    UnknownOutcome(u8),
    /// A `ready` message names something that is not a private station/desktop.
    ForeignStation,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtocolError::Line(LineError::TooLong) => {
                write!(f, "line longer than {} bytes", limits::MAX_CHILD_LINE_BYTES)
            }
            ProtocolError::Line(LineError::Io(kind)) => write!(f, "read failed: {kind}"),
            ProtocolError::Malformed(detail) => write!(f, "malformed message: {detail}"),
            ProtocolError::TooManyItems => write!(f, "more steps or notes than a report may hold"),
            ProtocolError::UnknownOutcome(code) => write!(f, "unknown outcome code {code}"),
            ProtocolError::ForeignStation => write!(f, "station or desktop name is not a private one"),
        }
    }
}

impl std::error::Error for ProtocolError {}

/// Reads one line of at most `max` bytes (terminator excluded).
///
/// Returns `Ok(None)` at end of input. A final line without terminator is
/// returned as a line. A trailing `\r` is removed. On `TooLong` the excess is
/// left unread: the caller must stop using the stream.
pub fn read_bounded_line<R: BufRead>(reader: &mut R, max: usize) -> Result<Option<Vec<u8>>, LineError> {
    let mut line: Vec<u8> = Vec::new();
    loop {
        let buffer = match reader.fill_buf() {
            Ok(buffer) => buffer,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(LineError::Io(e.kind())),
        };
        if buffer.is_empty() {
            return Ok(if line.is_empty() { None } else { Some(strip_cr(line)) });
        }
        let (chunk, consumed, complete) = match buffer.iter().position(|&b| b == b'\n') {
            Some(newline) => (buffer.get(..newline).unwrap_or_default(), newline + 1, true),
            None => (buffer, buffer.len(), false),
        };
        if line.len() + chunk.len() > max {
            return Err(LineError::TooLong);
        }
        line.extend_from_slice(chunk);
        reader.consume(consumed);
        if complete {
            return Ok(Some(strip_cr(line)));
        }
    }
}

fn strip_cr(mut line: Vec<u8>) -> Vec<u8> {
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    line
}

/// Serialises a message as one protocol line, without the terminator.
pub fn encode(message: &ChildMessage) -> Result<String, ProtocolError> {
    serde_json::to_string(message).map_err(|e| ProtocolError::Malformed(e.to_string()))
}

/// Decodes and validates one line received from a child.
pub fn decode(line: &[u8]) -> Result<ChildMessage, ProtocolError> {
    let message: ChildMessage = serde_json::from_slice(line).map_err(|e| {
        // The serde message may quote the input; keep the echo short.
        let mut detail = e.to_string();
        if detail.len() > 120 {
            let cut = (0..=120).rev().find(|&i| detail.is_char_boundary(i)).unwrap_or(0);
            detail.truncate(cut);
        }
        ProtocolError::Malformed(detail)
    })?;
    match &message {
        ChildMessage::Ready { station, desktop } => {
            if !names::is_private_station_name(station) || !names::is_private_desktop_name(desktop) {
                return Err(ProtocolError::ForeignStation);
            }
        }
        ChildMessage::Report { outcome, steps, notes } => {
            if Outcome::from_exit_code(u32::from(*outcome)).is_none() {
                return Err(ProtocolError::UnknownOutcome(*outcome));
            }
            // A child's own report may carry up to three "INCOMPLETE" notes on top of the cap.
            if steps.len() > limits::MAX_STEPS || notes.len() > limits::MAX_NOTES + 3 {
                return Err(ProtocolError::TooManyItems);
            }
        }
    }
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{BufReader, Cursor, Read};

    fn lines(input: &[u8], max: usize) -> Vec<Result<Option<Vec<u8>>, LineError>> {
        // A tiny buffer forces lines to span several `fill_buf` calls.
        let mut reader = BufReader::with_capacity(4, Cursor::new(input.to_vec()));
        let mut out = Vec::new();
        loop {
            let item = read_bounded_line(&mut reader, max);
            let stop = !matches!(item, Ok(Some(_)));
            out.push(item);
            if stop {
                return out;
            }
        }
    }

    #[test]
    fn splits_lines_across_buffer_boundaries() {
        assert_eq!(
            lines(b"go\nexit\r\n\nlast", 64),
            vec![
                Ok(Some(b"go".to_vec())),
                Ok(Some(b"exit".to_vec())),
                Ok(Some(Vec::new())),
                Ok(Some(b"last".to_vec())),
                Ok(None)
            ]
        );
        assert_eq!(lines(b"", 64), vec![Ok(None)]);
        assert_eq!(lines(b"\n", 64), vec![Ok(Some(Vec::new())), Ok(None)]);
    }

    #[test]
    fn line_length_boundary() {
        assert_eq!(lines(b"12345678\n", 8), vec![Ok(Some(b"12345678".to_vec())), Ok(None)]);
        assert_eq!(lines(b"123456789\n", 8), vec![Err(LineError::TooLong)]);
        // Without a terminator the limit applies just the same, and an endless
        // stream is abandoned after `max` bytes instead of being buffered.
        assert_eq!(lines(b"123456789", 8), vec![Err(LineError::TooLong)]);
        let mut endless = BufReader::new(std::io::repeat(b'x'));
        assert_eq!(read_bounded_line(&mut endless, 1_000), Err(LineError::TooLong));
        assert_eq!(lines(b"\n", 0), vec![Ok(Some(Vec::new())), Ok(None)]);
        assert_eq!(lines(b"x\n", 0), vec![Err(LineError::TooLong)]);
    }

    #[test]
    fn read_errors_are_reported_not_panicked() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
            }
        }
        let mut reader = BufReader::new(Broken);
        assert_eq!(read_bounded_line(&mut reader, 8), Err(LineError::Io(std::io::ErrorKind::BrokenPipe)));
    }

    #[test]
    fn parent_commands() {
        assert_eq!(ParentCommand::from_line(b"go"), Some(ParentCommand::Go));
        assert_eq!(ParentCommand::from_line(b"exit"), Some(ParentCommand::Exit));
        for unknown in [&b""[..], b"GO", b"go ", b"read", b"\xff\xfe"] {
            assert_eq!(ParentCommand::from_line(unknown), None);
        }
        for command in [ParentCommand::Go, ParentCommand::Exit] {
            assert_eq!(ParentCommand::from_line(command.as_line().as_bytes()), Some(command));
            assert!(command.as_line().len() <= limits::MAX_PARENT_LINE_BYTES);
        }
    }

    fn step() -> Step {
        Step {
            pid: 1,
            api: "EmptyClipboard".into(),
            args: json!({}),
            result: None,
            ok: true,
            last_error: None,
            at_utc_ms: 5,
            part: None,
        }
    }

    #[test]
    fn messages_round_trip_on_one_line() {
        let ready = ChildMessage::Ready { station: "R13SIM-1f-2a".into(), desktop: names::DESKTOP_NAME.into() };
        let report = ChildMessage::Report { outcome: 1, steps: vec![step()], notes: vec!["line\nbreak".into()] };
        for message in [ready, report] {
            let line = encode(&message).unwrap();
            assert!(!line.contains('\n'), "{line}");
            assert_eq!(decode(line.as_bytes()), Ok(message));
        }
        assert_eq!(
            encode(&ChildMessage::Ready { station: "R13SIM-1-2".into(), desktop: names::DESKTOP_NAME.into() }).unwrap(),
            r#"{"msg":"ready","station":"R13SIM-1-2","desktop":"R13SimDesk"}"#
        );
    }

    #[test]
    fn ready_must_name_a_private_station() {
        for (station, desktop) in [("WinSta0", names::DESKTOP_NAME), ("R13SIM-1-2", "Default"), ("", "")] {
            let line = json!({"msg": "ready", "station": station, "desktop": desktop}).to_string();
            assert_eq!(decode(line.as_bytes()), Err(ProtocolError::ForeignStation), "{line}");
        }
    }

    #[test]
    fn malformed_lines_are_refused() {
        for bad in [
            &b""[..],
            b"go",
            b"{}",
            b"[]",
            b"\xff\xfe\x00",
            br#"{"msg":"run","cmd":"calc"}"#,
            br#"{"msg":"ready","station":"R13SIM-1-2"}"#,
            br#"{"msg":"ready","station":"R13SIM-1-2","desktop":"R13SimDesk","extra":1}"#,
            br#"{"msg":"report","outcome":0,"steps":"none","notes":[]}"#,
            br#"{"msg":"report","outcome":300,"steps":[],"notes":[]}"#,
            br#"{"msg":"report","outcome":0,"steps":[{"api":"x"}],"notes":[]}"#,
        ] {
            assert!(matches!(decode(bad), Err(ProtocolError::Malformed(_))), "{}", String::from_utf8_lossy(bad));
        }
        // The echoed detail stays short even for a huge bad line.
        let huge = vec![b'['; 100_000];
        match decode(&huge) {
            Err(ProtocolError::Malformed(detail)) => assert!(detail.len() <= 120),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn report_bounds() {
        let ok = |steps: usize, notes: usize, outcome: u8| {
            let message =
                ChildMessage::Report { outcome, steps: vec![step(); steps], notes: vec![String::new(); notes] };
            decode(encode(&message).unwrap().as_bytes()).map(|_| ())
        };
        assert_eq!(ok(limits::MAX_STEPS, limits::MAX_NOTES + 3, 0), Ok(()));
        assert_eq!(ok(limits::MAX_STEPS + 1, 0, 0), Err(ProtocolError::TooManyItems));
        assert_eq!(ok(0, limits::MAX_NOTES + 4, 0), Err(ProtocolError::TooManyItems));
        assert_eq!(ok(0, 0, 4), Ok(()));
        assert_eq!(ok(0, 0, 5), Err(ProtocolError::UnknownOutcome(5)));
        assert_eq!(ok(0, 0, 255), Err(ProtocolError::UnknownOutcome(255)));
    }

    #[test]
    fn a_full_report_fits_in_one_line() {
        // The largest report a child can produce must pass the parent's line cap.
        let fat = Step {
            api: "RegisterClipboardFormatW".into(),
            args: json!({"name": limits::ABSENT_FORMAT_NAME, "format": 49_999, "hwnd": "message_window"}),
            result: Some(json!({"matches_constant": true, "sequence": 4_000_000_000_u32})),
            last_error: Some(4_000_000_000),
            ok: false,
            at_utc_ms: i64::MAX,
            ..step()
        };
        let message = ChildMessage::Report {
            outcome: 1,
            steps: vec![fat; limits::MAX_STEPS],
            notes: vec!["n".repeat(limits::MAX_NOTE_CHARS); limits::MAX_NOTES + 3],
        };
        let line = encode(&message).unwrap();
        assert!(line.len() <= limits::MAX_CHILD_LINE_BYTES, "{} bytes", line.len());
    }

    #[test]
    fn errors_are_displayable() {
        for e in [
            ProtocolError::Line(LineError::TooLong),
            ProtocolError::Line(LineError::Io(std::io::ErrorKind::BrokenPipe)),
            ProtocolError::Malformed("x".into()),
            ProtocolError::TooManyItems,
            ProtocolError::UnknownOutcome(9),
            ProtocolError::ForeignStation,
        ] {
            assert!(!e.to_string().is_empty());
        }
        assert_eq!(LineError::TooLong.to_string(), "line longer than the allowed maximum");
        assert_eq!(LineError::Io(std::io::ErrorKind::BrokenPipe).to_string(), "read failed: broken pipe");
        let _: &dyn std::error::Error = &LineError::TooLong;
        let _: &dyn std::error::Error = &ProtocolError::TooManyItems;
    }
}
