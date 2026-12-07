//! Wire codec of the service <-> UI pipe.
//!
//! # Format
//!
//! The pipe carries a sequence of **frames**. A frame is
//!
//! ```text
//! +----------------------+---------------------------+
//! | body length: u32, LE | body: `length` bytes      |
//! +----------------------+---------------------------+
//!   4 bytes                1..=MAX_FRAME_BYTES bytes
//! ```
//!
//! and the body is the UTF-8 JSON text of exactly one message
//! (`r13_model::ClientMessage` towards the service, `ServerMessage` towards
//! the UI). Constants: the prefix is [`LENGTH_PREFIX_BYTES`] = 4 bytes; the
//! body is at most [`MAX_FRAME_BYTES`] = 1 MiB (1 048 576 bytes) and never
//! empty; a whole frame is at most [`MAX_ENCODED_FRAME_BYTES`].
//!
//! Every message is a JSON **object**; the codec refuses any other top-level
//! value in both directions. Towards the service,
//! [`decode_client_message`] also refuses arrays at any depth, so a client
//! message has one encoding only (see *Decoding a client message*).
//!
//! # Encoding — [`encode`]
//!
//! 1. Serialise the message as compact JSON into a buffer that refuses to
//!    grow past `MAX_FRAME_BYTES`; hitting the limit is
//!    [`FrameError::MessageTooLarge`] (the serialisation stops there, nothing
//!    larger is ever allocated).
//! 2. The JSON must be an object (first byte `{`), otherwise
//!    [`FrameError::NotSerializable`].
//! 3. Write the body length in front, as a little-endian `u32`.
//!
//! # Decoding a stream — [`FrameDecoder`]
//!
//! The decoder is fed arbitrary chunks of the byte stream with
//! [`FrameDecoder::push`] and hands out complete bodies with
//! [`FrameDecoder::next_frame`]. `push` walks the chunk through a two-state
//! machine:
//!
//! 1. **Prefix state**: collect bytes until 4 are known. Then the declared
//!    length `n` is checked at once: `n == 0` → [`FrameError::EmptyFrame`],
//!    `n > MAX_FRAME_BYTES` → [`FrameError::FrameTooLarge`]. On either the
//!    decoder *fails*: the rest of the chunk and everything pushed later is
//!    discarded, so no byte of an invalid frame's body is ever buffered.
//!    Otherwise go to the body state with `n` bytes outstanding. Nothing is
//!    allocated for the body before its bytes arrive.
//! 2. **Body state**: append bytes until `n` are collected, then queue the
//!    body as a complete frame and return to the prefix state.
//!
//! `next_frame` returns the queued bodies in stream order; when the queue is
//! empty it returns `Ok(None)` (more input needed) or, once the decoder has
//! failed, the error — on every call from then on. Bodies completed before
//! the offending prefix are still delivered first, so the sequence of results
//! depends only on the byte stream, never on how it was cut into chunks.
//!
//! **Memory bound.** `push` refuses to accept more input while
//! [`FrameDecoder::buffered`] is already `>= MAX_ENCODED_FRAME_BYTES`
//! ([`FrameError::Backlog`], also a permanent failure). Therefore the decoder
//! never holds more than one maximum frame plus the chunk being pushed:
//! `buffered() < MAX_ENCODED_FRAME_BYTES + chunk.len()`. A caller that calls
//! `next_frame` until it returns `Ok(None)` after every `push` never sees
//! `Backlog`, because what remains after draining is one incomplete frame.
//!
//! After any failure the connection must be dropped: the stream position is
//! lost and the decoder will not resynchronise.
//!
//! # Decoding a body — [`decode`]
//!
//! 1. An empty body ([`FrameError::EmptyFrame`]) or one above
//!    `MAX_FRAME_BYTES` ([`FrameError::FrameTooLarge`]) is refused.
//! 2. The body must be valid UTF-8 → otherwise [`FrameError::InvalidUtf8`].
//! 3. Its first character after optional JSON whitespace (space, tab, CR,
//!    LF) must be `{` → otherwise [`FrameError::InvalidMessage`]. Without
//!    this rule `serde` would also accept a message written as a positional
//!    array (`["get_apps", 1]`).
//! 4. It must be exactly one JSON value (JSON whitespace around it is
//!    allowed, anything else after it is an error) →
//!    [`FrameError::InvalidJson`]. A value nested deeper than 127 levels
//!    (`serde_json`'s recursion limit) is such an error, not a stack
//!    overflow.
//! 5. The value must have the shape of the requested type: an unknown
//!    `"type"`, a missing, mistyped or repeated field →
//!    [`FrameError::InvalidMessage`]. For `ClientMessage` an **unknown
//!    field** is refused the same way: the model declares
//!    `deny_unknown_fields` on `ClientMessage`, `DecisionCommand`,
//!    `EventFilter`, `SubjectMatch` and `Term`, so
//!    `{"type":"get_apps","request":1,"extra":true}` is `InvalidMessage` (IPC
//!    code `BadFrame`), not a `GetApps`, and so is an extra field inside the
//!    subject or the term of a `Decide`. The codec adds no rule of its own
//!    here; it passes on what the type declares.
//!
//! # Decoding a client message — [`decode_client_message`]
//!
//! `serde` reads every struct from a JSON array too, field by field in
//! declaration order. Step 3 above stops that at the top level only; a
//! nested `"command":[41,"nonce",…]` would still be read as a
//! `DecisionCommand`. No field of any `ClientMessage`, at any depth, is a
//! sequence, so for the service's direction the rule can be absolute:
//!
//! 1. [`decode`]`::<ClientMessage>` with all of its checks.
//! 2. The body must contain no `[` outside string literals →
//!    [`FrameError::InvalidMessage`] (`BadFrame`). The scan is lexical and
//!    runs on text step 1 has already accepted as one JSON value.
//!
//! A unit test serialises every client message with every optional field
//! set and checks it contains no array, so a sequence field added to the
//! model later fails that test instead of being refused on the wire.
//!
//! # Blocking helpers
//!
//! [`read_frame`], [`read_message`] and [`write_message`] do the same over
//! `std::io::Read` / `Write`. A clean end of stream *between* frames is
//! `Ok(None)`; an end of stream *inside* a frame is [`FrameError::Truncated`].
//!
//! # Limits
//!
//! * The codec authenticates nothing and encrypts nothing; it only bounds
//!   and parses. Who is on the other end is the pipe's business.
//! * **Unknown fields are refused only where the model says so.** Towards
//!   the service, every type a `ClientMessage` can contain refuses them: the
//!   top level of every `ClientMessage`, a `DecisionCommand`, an
//!   `EventFilter`, and (since model v3) the `SubjectMatch` and `Term`
//!   inside a `DecisionCommand`. Towards the UI, `ServerMessage` ignores
//!   unknown fields, so a newer service can add fields without breaking an
//!   older UI.
//! * [`FrameError::InvalidJson`] / [`FrameError::InvalidMessage`] carry the
//!   parser's message, which can quote up to 160 characters of the peer's
//!   input. Frames carry metadata only, but treat the text as untrusted.
//! * The byte count is bounded as stated; the allocator may round the
//!   reserved capacity up, and each queued body is a separate allocation.
//! * The blocking helpers assume a byte stream. On a Windows named pipe
//!   opened in *message* read mode a read shorter than the pending message
//!   fails (`ERROR_MORE_DATA`) and surfaces as [`FrameError::Io`]; use byte
//!   read mode, or the [`FrameDecoder`] with whole-message reads.
//! * Nothing here was run against a real named pipe: the tests use in-memory
//!   readers and writers.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read, Write};

pub use r13_model::MAX_FRAME_BYTES;
use r13_model::{ClientMessage, IpcErrorCode};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::bounded_text;

/// Size of the length prefix of a frame.
pub const LENGTH_PREFIX_BYTES: usize = 4;

/// Largest size of a whole frame: prefix plus the largest body.
pub const MAX_ENCODED_FRAME_BYTES: usize = LENGTH_PREFIX_BYTES + MAX_FRAME_BYTES;

const _: () = assert!(MAX_FRAME_BYTES >= 1 && MAX_FRAME_BYTES <= u32::MAX as usize);

/// Which part of a frame was being received.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FramePart {
    /// The 4-byte length prefix.
    Prefix,
    /// The JSON body.
    Body,
}

/// Why a frame could not be produced or accepted.
#[derive(Debug)]
pub enum FrameError {
    /// The peer declared a body length of 0, or an empty body was given to
    /// [`decode`].
    EmptyFrame,
    /// The peer declared a body longer than the limit (or such a body was
    /// given to [`decode`]).
    FrameTooLarge {
        /// The declared body length.
        declared: usize,
        /// The limit ([`MAX_FRAME_BYTES`]).
        limit: usize,
    },
    /// Our own message does not fit into one frame ([`encode`]).
    MessageTooLarge {
        /// The limit ([`MAX_FRAME_BYTES`]).
        limit: usize,
    },
    /// Our own message could not be serialised as JSON ([`encode`]).
    NotSerializable {
        /// Serialiser message, cut to 160 characters.
        reason: String,
    },
    /// The stream ended inside a frame.
    Truncated {
        /// The part that was being received.
        part: FramePart,
        /// Bytes of that part received.
        got: usize,
        /// Bytes of that part expected.
        expected: usize,
    },
    /// The body is not valid UTF-8.
    InvalidUtf8 {
        /// Length of the valid prefix of the body.
        valid_up_to: usize,
    },
    /// The body is not exactly one JSON value (syntax error, premature end,
    /// trailing data, nesting too deep).
    InvalidJson {
        /// 1-based line of the problem.
        line: usize,
        /// 1-based column of the problem.
        column: usize,
        /// Parser message, cut to 160 characters; it can quote the input.
        reason: String,
    },
    /// The body is JSON but not a message of the expected type (unknown
    /// `"type"`, missing, repeated or mistyped field).
    InvalidMessage {
        /// Parser message, cut to 160 characters; it can quote the input.
        reason: String,
    },
    /// [`FrameDecoder::push`] was called while at least one whole maximum
    /// frame was already buffered: the caller did not drain
    /// [`FrameDecoder::next_frame`]. The pushed bytes were discarded.
    Backlog {
        /// Bytes that were buffered when the push was refused.
        buffered: usize,
    },
    /// The underlying reader or writer failed.
    Io(io::Error),
}

impl FrameError {
    /// The IPC error code for a peer: `BadFrame` when the peer's bytes are
    /// to blame (framing, UTF-8, JSON, message shape, truncation),
    /// `Internal` when this side is (a message of ours that does not fit or
    /// serialise, an undrained decoder, an I/O failure).
    pub const fn ipc_code(&self) -> IpcErrorCode {
        match self {
            FrameError::EmptyFrame
            | FrameError::FrameTooLarge { .. }
            | FrameError::Truncated { .. }
            | FrameError::InvalidUtf8 { .. }
            | FrameError::InvalidJson { .. }
            | FrameError::InvalidMessage { .. } => IpcErrorCode::BadFrame,
            FrameError::MessageTooLarge { .. }
            | FrameError::NotSerializable { .. }
            | FrameError::Backlog { .. }
            | FrameError::Io(_) => IpcErrorCode::Internal,
        }
    }
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::EmptyFrame => f.write_str("frame with an empty body"),
            FrameError::FrameTooLarge { declared, limit } => {
                write!(f, "frame declares a body of {declared} bytes, the limit is {limit}")
            }
            FrameError::MessageTooLarge { limit } => {
                write!(f, "message does not fit into a frame of {limit} bytes")
            }
            FrameError::NotSerializable { reason } => {
                write!(f, "message cannot be serialised: {reason}")
            }
            FrameError::Truncated { part, got, expected } => {
                let part = match part {
                    FramePart::Prefix => "length prefix",
                    FramePart::Body => "body",
                };
                write!(f, "stream ended inside a frame: {got} of {expected} bytes of the {part}")
            }
            FrameError::InvalidUtf8 { valid_up_to } => {
                write!(f, "frame body is not valid UTF-8 after byte {valid_up_to}")
            }
            FrameError::InvalidJson { line, column, reason } => {
                write!(f, "frame body is not valid JSON (line {line}, column {column}): {reason}")
            }
            FrameError::InvalidMessage { reason } => {
                write!(f, "frame body is not a known message: {reason}")
            }
            FrameError::Backlog { buffered } => {
                write!(f, "decoder was not drained: {buffered} bytes were already buffered")
            }
            FrameError::Io(error) => write!(f, "pipe I/O failed: {error}"),
        }
    }
}

impl std::error::Error for FrameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            FrameError::Io(error) => Some(error),
            _ => None,
        }
    }
}

/// A byte sink for the JSON serialiser that holds the length prefix and at
/// most [`MAX_FRAME_BYTES`] of body, and remembers when more was attempted.
struct BoundedBody {
    /// The prefix placeholder followed by the body written so far.
    bytes: Vec<u8>,
    overflowed: bool,
}

impl Write for BoundedBody {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let body_len = self.bytes.len().saturating_sub(LENGTH_PREFIX_BYTES);
        if buf.len() > MAX_FRAME_BYTES.saturating_sub(body_len) {
            self.overflowed = true;
            return Err(io::Error::other("frame body limit reached"));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Encodes one message as a complete frame: the 4-byte little-endian body
/// length followed by the JSON body.
///
/// Errors: [`FrameError::MessageTooLarge`] when the JSON would exceed
/// [`MAX_FRAME_BYTES`] (the caller must split the reply, for example send
/// fewer journal records); [`FrameError::NotSerializable`] when `serde`
/// refuses the value or the value is not a JSON object. Memory use is
/// bounded by one maximum frame.
pub fn encode<T: Serialize + ?Sized>(message: &T) -> Result<Vec<u8>, FrameError> {
    let mut sink = BoundedBody { bytes: vec![0; LENGTH_PREFIX_BYTES], overflowed: false };
    if let Err(error) = serde_json::to_writer(&mut sink, message) {
        return Err(if sink.overflowed {
            FrameError::MessageTooLarge { limit: MAX_FRAME_BYTES }
        } else {
            FrameError::NotSerializable { reason: bounded_text(&error.to_string()) }
        });
    }
    let mut frame = sink.bytes;
    if frame.get(LENGTH_PREFIX_BYTES) != Some(&b'{') {
        return Err(FrameError::NotSerializable { reason: NOT_AN_OBJECT.to_string() });
    }
    // The sink guarantees a body of at most `MAX_FRAME_BYTES <= u32::MAX`
    // bytes; this is still checked rather than assumed.
    let body_len = frame.len().saturating_sub(LENGTH_PREFIX_BYTES);
    let (Ok(declared), Some(prefix)) = (u32::try_from(body_len), frame.first_chunk_mut::<LENGTH_PREFIX_BYTES>()) else {
        return Err(FrameError::MessageTooLarge { limit: MAX_FRAME_BYTES });
    };
    *prefix = declared.to_le_bytes();
    Ok(frame)
}

/// Diagnostic text for a top-level JSON value that is not an object.
const NOT_AN_OBJECT: &str = "a message must be a JSON object";

/// Decodes the body of one frame into a message.
///
/// See *Decoding a body* in the [module documentation](self) for the checks
/// and which error each produces. Nothing of a refused body is returned.
pub fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, FrameError> {
    if body.is_empty() {
        return Err(FrameError::EmptyFrame);
    }
    if body.len() > MAX_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge { declared: body.len(), limit: MAX_FRAME_BYTES });
    }
    let text =
        std::str::from_utf8(body).map_err(|error| FrameError::InvalidUtf8 { valid_up_to: error.valid_up_to() })?;
    if !text.trim_start_matches([' ', '\t', '\r', '\n']).starts_with('{') {
        return Err(FrameError::InvalidMessage { reason: NOT_AN_OBJECT.to_string() });
    }
    serde_json::from_str(text).map_err(|error| {
        let reason = bounded_text(&error.to_string());
        match error.classify() {
            serde_json::error::Category::Data => FrameError::InvalidMessage { reason },
            serde_json::error::Category::Syntax
            | serde_json::error::Category::Eof
            | serde_json::error::Category::Io => {
                FrameError::InvalidJson { line: error.line(), column: error.column(), reason }
            }
        }
    })
}

/// Diagnostic text for a client message that contains an array.
const NO_ARRAYS: &str = "a client message contains no arrays";

/// Decodes the body of one frame from a client: [`decode`] into a
/// `ClientMessage`, then refuses any array in the body. See *Decoding a
/// client message* in the [module documentation](self).
pub fn decode_client_message(body: &[u8]) -> Result<ClientMessage, FrameError> {
    let message = decode::<ClientMessage>(body)?;
    if has_array_outside_strings(body) {
        return Err(FrameError::InvalidMessage { reason: NO_ARRAYS.to_string() });
    }
    Ok(message)
}

/// Whether JSON text has a `[` outside string literals. Meant for text
/// already accepted as JSON: inside a string, `\` escapes the next byte and
/// `"` ends the string; bytes of multi-byte UTF-8 characters are all
/// `>= 0x80` and never match.
fn has_array_outside_strings(text: &[u8]) -> bool {
    let mut in_string = false;
    let mut escaped = false;
    for &byte in text {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
        } else if byte == b'"' {
            in_string = true;
        } else if byte == b'[' {
            return true;
        }
    }
    false
}

/// Checks a declared body length as soon as it is known.
fn check_declared(prefix: [u8; LENGTH_PREFIX_BYTES]) -> Result<usize, Failure> {
    let declared = usize::try_from(u32::from_le_bytes(prefix)).unwrap_or(usize::MAX);
    if declared == 0 {
        Err(Failure::Empty)
    } else if declared > MAX_FRAME_BYTES {
        Err(Failure::TooLarge { declared })
    } else {
        Ok(declared)
    }
}

/// A permanent decoder failure, kept so every later call can report it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    Empty,
    TooLarge { declared: usize },
    Backlog { buffered: usize },
}

impl Failure {
    const fn to_error(self) -> FrameError {
        match self {
            Failure::Empty => FrameError::EmptyFrame,
            Failure::TooLarge { declared } => FrameError::FrameTooLarge { declared, limit: MAX_FRAME_BYTES },
            Failure::Backlog { buffered } => FrameError::Backlog { buffered },
        }
    }
}

/// The body currently being received.
struct PartialBody {
    bytes: Vec<u8>,
    declared: usize,
}

/// Incremental decoder of a frame stream. The algorithm and its memory bound
/// are specified in the [module documentation](self).
///
/// Use: after every [`FrameDecoder::push`], call
/// [`FrameDecoder::next_frame`] until it returns `Ok(None)`; on `Err` drop
/// the connection; when the stream ends, [`FrameDecoder::finish`] tells
/// whether it ended between frames.
///
/// The `Debug` output shows counters only, never buffered bytes.
#[derive(Default)]
pub struct FrameDecoder {
    /// Complete bodies not yet handed out, in stream order.
    ready: VecDeque<Vec<u8>>,
    /// Stream bytes represented by `ready`: prefix plus body of each.
    ready_bytes: usize,
    /// Bytes of the length prefix received so far.
    prefix: [u8; LENGTH_PREFIX_BYTES],
    prefix_len: usize,
    /// The body being received; `None` while a prefix is being received.
    body: Option<PartialBody>,
    failure: Option<Failure>,
}

impl fmt::Debug for FrameDecoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameDecoder")
            .field("ready_frames", &self.ready.len())
            .field("buffered", &self.buffered())
            .field("failure", &self.failure)
            .finish()
    }
}

impl FrameDecoder {
    /// A decoder at the start of a stream.
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds the next bytes of the stream. Never fails directly: a framing
    /// error is recorded and reported by [`FrameDecoder::next_frame`] after
    /// the bodies that were complete before it.
    ///
    /// Once the decoder has failed, pushed bytes are discarded. A push while
    /// [`FrameDecoder::buffered`] is `>= `[`MAX_ENCODED_FRAME_BYTES`] is
    /// itself a failure ([`FrameError::Backlog`]) and buffers nothing.
    pub fn push(&mut self, mut chunk: &[u8]) {
        if self.failure.is_some() {
            return;
        }
        let buffered = self.buffered();
        if buffered >= MAX_ENCODED_FRAME_BYTES {
            self.fail(Failure::Backlog { buffered });
            return;
        }
        while !chunk.is_empty() {
            chunk = match self.body.take() {
                None => match self.push_prefix(chunk) {
                    Ok(rest) => rest,
                    Err(failure) => {
                        self.fail(failure);
                        return;
                    }
                },
                Some(partial) => self.push_body(partial, chunk),
            };
        }
    }

    /// Hands out the next complete body in stream order.
    ///
    /// `Ok(Some(body))` — one frame body, `1..=MAX_FRAME_BYTES` bytes, not
    /// yet parsed (see [`decode`]). `Ok(None)` — no complete frame is
    /// buffered; push more. `Err(_)` — the decoder has failed and returns
    /// the same error on every later call.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        if let Some(body) = self.ready.pop_front() {
            self.ready_bytes = self.ready_bytes.saturating_sub(LENGTH_PREFIX_BYTES + body.len());
            return Ok(Some(body));
        }
        match self.failure {
            Some(failure) => Err(failure.to_error()),
            None => Ok(None),
        }
    }

    /// To be called when the stream has ended: `Ok(())` if it ended between
    /// frames, [`FrameError::Truncated`] if it ended inside a prefix or a
    /// body, or the recorded failure if the decoder has failed.
    ///
    /// Complete bodies that were not fetched yet do not make this an error.
    pub fn finish(&self) -> Result<(), FrameError> {
        if let Some(failure) = self.failure {
            return Err(failure.to_error());
        }
        if let Some(partial) = &self.body {
            return Err(FrameError::Truncated {
                part: FramePart::Body,
                got: partial.bytes.len(),
                expected: partial.declared,
            });
        }
        if self.prefix_len > 0 {
            return Err(FrameError::Truncated {
                part: FramePart::Prefix,
                got: self.prefix_len,
                expected: LENGTH_PREFIX_BYTES,
            });
        }
        Ok(())
    }

    /// Stream bytes currently held: complete frames not yet fetched (prefix
    /// and body each) plus the received part of the frame in progress.
    /// Always below [`MAX_ENCODED_FRAME_BYTES`] plus the size of the last
    /// pushed chunk.
    pub fn buffered(&self) -> usize {
        let in_progress = match &self.body {
            Some(partial) => LENGTH_PREFIX_BYTES + partial.bytes.len(),
            None => self.prefix_len,
        };
        self.ready_bytes + in_progress
    }

    /// Whether the decoder has failed. Bodies completed before the failure
    /// may still be waiting in [`FrameDecoder::next_frame`].
    pub fn is_failed(&self) -> bool {
        self.failure.is_some()
    }

    fn fail(&mut self, failure: Failure) {
        self.failure = Some(failure);
        self.body = None;
        self.prefix_len = 0;
    }

    /// Prefix state: consumes prefix bytes from `chunk`. When the prefix is
    /// complete it is validated and the decoder moves to the body state.
    fn push_prefix<'a>(&mut self, chunk: &'a [u8]) -> Result<&'a [u8], Failure> {
        let wanted = LENGTH_PREFIX_BYTES.saturating_sub(self.prefix_len);
        let (head, rest) = chunk.split_at(wanted.min(chunk.len()));
        if let Some(slot) = self.prefix.get_mut(self.prefix_len..self.prefix_len + head.len()) {
            slot.copy_from_slice(head);
        }
        self.prefix_len += head.len();
        if self.prefix_len == LENGTH_PREFIX_BYTES {
            let declared = check_declared(self.prefix)?;
            self.prefix_len = 0;
            self.body = Some(PartialBody { bytes: Vec::new(), declared });
        }
        Ok(rest)
    }

    /// Body state: consumes body bytes from `chunk`; queues the body when it
    /// is complete, otherwise keeps it as the frame in progress.
    fn push_body<'a>(&mut self, mut partial: PartialBody, chunk: &'a [u8]) -> &'a [u8] {
        let missing = partial.declared.saturating_sub(partial.bytes.len());
        let (head, rest) = chunk.split_at(missing.min(chunk.len()));
        reserve_within(&mut partial.bytes, head.len(), partial.declared);
        partial.bytes.extend_from_slice(head);
        if partial.bytes.len() >= partial.declared {
            self.ready_bytes += LENGTH_PREFIX_BYTES + partial.bytes.len();
            self.ready.push_back(partial.bytes);
        } else {
            self.body = Some(partial);
        }
        rest
    }
}

/// Makes room for `incoming` more bytes, growing geometrically (so that a
/// body arriving byte by byte is not copied quadratically) but never asking
/// for more than the declared body length.
fn reserve_within(bytes: &mut Vec<u8>, incoming: usize, declared: usize) {
    let needed = bytes.len() + incoming;
    if bytes.capacity() >= needed {
        return;
    }
    let target = needed.max(bytes.capacity().saturating_mul(2).min(declared));
    bytes.reserve_exact(target - bytes.len());
}

/// Reads one frame body from a blocking reader.
///
/// `Ok(None)` — the stream ended cleanly before the first byte of a frame.
/// `Ok(Some(body))` — one body of `1..=MAX_FRAME_BYTES` bytes, not parsed.
/// Errors: [`FrameError::Truncated`] when the stream ends inside a frame,
/// [`FrameError::EmptyFrame`] / [`FrameError::FrameTooLarge`] for a bad
/// declared length (detected before any body byte is read or allocated),
/// [`FrameError::Io`] for a reader failure. `ErrorKind::Interrupted` is
/// retried. After an error the stream position is undefined.
pub fn read_frame<R: Read + ?Sized>(reader: &mut R) -> Result<Option<Vec<u8>>, FrameError> {
    let mut prefix = [0_u8; LENGTH_PREFIX_BYTES];
    let mut got = 0_usize;
    while let Some(slot) = prefix.get_mut(got..).filter(|slot| !slot.is_empty()) {
        match reader.read(slot) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => {
                return Err(FrameError::Truncated { part: FramePart::Prefix, got, expected: LENGTH_PREFIX_BYTES });
            }
            Ok(count) => got = got.saturating_add(count).min(LENGTH_PREFIX_BYTES),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(FrameError::Io(error)),
        }
    }
    let declared = check_declared(prefix).map_err(Failure::to_error)?;
    let mut body = Vec::new();
    // `take` caps what is read; `read_to_end` grows the buffer as data
    // arrives, so a declared length alone does not make us allocate.
    let limit = u64::try_from(declared).unwrap_or(u64::MAX);
    let received = Read::take(&mut *reader, limit).read_to_end(&mut body).map_err(FrameError::Io)?;
    if received < declared {
        return Err(FrameError::Truncated { part: FramePart::Body, got: received, expected: declared });
    }
    Ok(Some(body))
}

/// Reads and decodes one message from a blocking reader:
/// [`read_frame`] followed by [`decode`]. `Ok(None)` is a clean end of
/// stream between frames.
pub fn read_message<R: Read + ?Sized, T: DeserializeOwned>(reader: &mut R) -> Result<Option<T>, FrameError> {
    match read_frame(reader)? {
        Some(body) => decode(&body).map(Some),
        None => Ok(None),
    }
}

/// Encodes one message ([`encode`]) and writes the whole frame with a single
/// `write_all`, then flushes the writer.
///
/// On [`FrameError::MessageTooLarge`] / [`FrameError::NotSerializable`]
/// nothing was written. On [`FrameError::Io`] an unknown part of the frame
/// may have been written and the connection must be dropped.
pub fn write_message<W: Write + ?Sized, T: Serialize + ?Sized>(writer: &mut W, message: &T) -> Result<(), FrameError> {
    let frame = encode(message)?;
    writer.write_all(&frame).map_err(FrameError::Io)?;
    writer.flush().map_err(FrameError::Io)
}

#[cfg(test)]
mod tests;
