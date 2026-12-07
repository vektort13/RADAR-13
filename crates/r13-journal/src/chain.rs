//! The hash chain of the audit journal.
//!
//! # Record hash
//!
//! The `hash` of a [`JournalRecord`] is the lower-case hexadecimal SHA-256 of
//! the following bytes, in this order:
//!
//! 1. the ASCII bytes of [`HASH_DOMAIN`]: `RADAR13-JOURNAL-v1` followed by one
//!    line feed (`0x0A`);
//! 2. the record's `prev` field: exactly 64 lower-case hexadecimal characters;
//! 3. one line feed (`0x0A`);
//! 4. the compact JSON produced by `serde_json::to_vec` for a struct with
//!    exactly these fields in exactly this order: `schema`, `seq`, `boot`,
//!    `generation`, `at`, `policy_version`, `body` — that is, the record
//!    without its `prev` and `hash` fields. `serde_json` writes struct fields
//!    in declaration order and the model contains no maps and no floating
//!    point numbers, so the encoding of a given record is unique.
//!
//! `prev` is the `hash` of the preceding record, or
//! [`GENESIS_HASH`] (64 zeros) for the first record
//! of a journal. `seq` is the preceding `seq` plus one, or 1, and never
//! exceeds [`MAX_SEQ`].
//!
//! In that JSON a timestamp's `mono_ns` and a process key's `created` are
//! decimal **strings** (`"mono_ns":"123456789"`), every other number is a
//! JSON integer: the rule of `r13_model::wire`. The golden tests of this
//! module pin the exact bytes and their SHA-256, which was computed outside
//! this crate.
//!
//! # Verification order
//!
//! [`verify_link`] / [`verify_after`] report the *first* failing check of:
//!
//! 1. [`ChainBreak::BadSchema`] — `schema` is not
//!    [`JOURNAL_SCHEMA`] (the hash rule of another
//!    schema is unknown, so nothing else is checked);
//! 2. [`ChainBreak::MalformedHash`] — `hash` or `prev` is not 64 lower-case
//!    hexadecimal characters;
//! 3. [`ChainBreak::HashMismatch`] — the hash recomputed from the record's own
//!    fields differs from the stored `hash`: the record was altered;
//! 4. [`ChainBreak::SeqGap`] — the record is internally consistent but its
//!    `seq` is not the expected one: records were removed, inserted or
//!    reordered;
//! 5. [`ChainBreak::PrevMismatch`] — the record is internally consistent and
//!    has the expected `seq`, but does not name the expected predecessor.
//!
//! Checks 1–3 concern the record alone ([`verify_self`]); checks 4–5 concern
//! its position ([`check_link`]).
//!
//! # What the chain proves, and what it does not
//!
//! The hash is **not keyed**: there is no secret in it. Therefore:
//!
//! * A change to any field of any stored record, a removal from the middle,
//!   an insertion or a reordering is detected and located **as long as the
//!   hashes after the change were not recomputed**. This covers disk
//!   corruption, truncated copies, manual edits and careless tampering.
//! * Somebody who can write the journal can change a record and recompute the
//!   hash of that record and of every later one. The chain then verifies
//!   again from the first record to the last. Such a rewrite is detected only
//!   by comparing with a known `(seq, hash)` pair — an *anchor* — that was
//!   taken at or after the rewritten position and that the rewriter could not
//!   change (see `store::Anchor`).
//! * Removing the newest records leaves a shorter chain that is still valid;
//!   that too is detected only against an anchor.
//!
//! Time anomalies ([`link_anomalies`]) are not breaks: clocks do go backwards
//! (NTP corrections, manual changes), so they are reported for a human to
//! judge and never invalidate a record.

use std::fmt;

use r13_model::wire::MAX_SAFE_JSON_INT;
use r13_model::{BootId, GENESIS_HASH, JOURNAL_SCHEMA, JournalRecord, RecordBody, Timestamp, reason};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Domain separation prefix of the record hash: `RADAR13-JOURNAL-v1` and a
/// line feed. A hash computed for any other purpose cannot collide with a
/// journal record hash by construction of its input.
pub const HASH_DOMAIN: &str = "RADAR13-JOURNAL-v1\n";

/// Length of a hash in its text form (hexadecimal SHA-256).
pub const HASH_HEX_LEN: usize = 64;

/// Largest sequence number a record can be sealed with: 2^53 - 1
/// ([`MAX_SAFE_JSON_INT`]), the largest integer the JavaScript front-end
/// reads exactly. `seq` is a JSON number in the stored record, in
/// `Heartbeat::journal_seq`, in a prompt and in a rule's `origin_seq`, so a
/// larger one would reach the UI rounded. At one thousand records per second
/// the bound is reached after about 285 000 years; it exists so that damaged
/// or planted data cannot push the writer beyond it. Sealing the record after
/// `MAX_SEQ` fails with [`SealError::SeqExhausted`]; nothing wraps around.
pub const MAX_SEQ: u64 = MAX_SAFE_JSON_INT;

/// The fields covered by the record hash, in hashing order. Field order here
/// IS the wire format of the hash input: do not reorder.
#[derive(Serialize)]
struct HashedFields<'a> {
    schema: u16,
    seq: u64,
    boot: &'a BootId,
    generation: u64,
    at: Timestamp,
    policy_version: u64,
    body: &'a RecordBody,
}

impl<'a> HashedFields<'a> {
    fn of(rec: &'a JournalRecord) -> Self {
        Self {
            schema: rec.schema,
            seq: rec.seq,
            boot: &rec.boot,
            generation: rec.generation,
            at: rec.at,
            policy_version: rec.policy_version,
            body: &rec.body,
        }
    }
}

/// Everything a caller supplies for a new record; [`seal`] adds `schema`,
/// `seq`, `prev` and `hash`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordParts {
    /// Boot during which the record is written.
    pub boot: BootId,
    /// Service start generation.
    pub generation: u64,
    /// Time of appending (not the time of the observed fact, which lives
    /// inside the body).
    pub at: Timestamp,
    /// Policy version in force.
    pub policy_version: u64,
    /// Payload.
    pub body: RecordBody,
}

/// A position in the chain: "the record with this `seq` has this `hash`".
///
/// The next record must have `seq + 1` and `prev == hash`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainPoint {
    /// Sequence number of the record at this position (0 before the first record).
    pub seq: u64,
    /// Hash of that record (lower-case hex), or the genesis hash for position 0.
    pub hash: String,
}

impl ChainPoint {
    /// The position before the first record of a journal: `seq` 0 and
    /// [`GENESIS_HASH`].
    pub fn genesis() -> Self {
        Self { seq: 0, hash: GENESIS_HASH.to_string() }
    }

    /// The position of `rec`, taking its stored `seq` and `hash` at face value.
    pub fn of(rec: &JournalRecord) -> Self {
        Self { seq: rec.seq, hash: rec.hash.clone() }
    }
}

/// Why a record could not be sealed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealError {
    /// The record would get a sequence number above [`MAX_SEQ`] (or 0).
    SeqExhausted,
    /// The supplied previous hash is not 64 lower-case hexadecimal characters.
    MalformedPrev,
    /// The record could not be encoded as JSON. Not reachable with the
    /// current model types; kept so that the library never has to panic.
    Encode(String),
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SealError::SeqExhausted => f.write_str("journal sequence numbers are exhausted"),
            SealError::MalformedPrev => f.write_str("previous hash is not 64 lower-case hex characters"),
            SealError::Encode(reason) => write!(f, "record cannot be encoded: {reason}"),
        }
    }
}

impl std::error::Error for SealError {}

/// A failed chain check. See the [module documentation](self) for the order
/// in which the checks are made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChainBreak {
    /// The record's `schema` is not the one this build understands.
    BadSchema {
        /// The schema number found in the record.
        found: u16,
    },
    /// `hash` or `prev` is not 64 lower-case hexadecimal characters.
    MalformedHash,
    /// The stored `hash` is not the hash of the record's fields: the record
    /// was altered after it was sealed.
    HashMismatch,
    /// The record is internally consistent but is not at the expected
    /// position. `expected` saturates at [`MAX_SEQ`] when the predecessor
    /// already carries that or a larger sequence number (then every record
    /// is a gap: nothing can follow the last sequence number).
    SeqGap {
        /// The sequence number the position requires.
        expected: u64,
        /// The sequence number the record carries.
        found: u64,
    },
    /// The record is internally consistent and has the expected `seq`, but
    /// its `prev` is not the hash of the expected predecessor.
    PrevMismatch,
}

impl ChainBreak {
    /// Stable machine-readable code from [`r13_model::reason`]:
    /// `journal.bad_schema`, `journal.malformed_hash`,
    /// `journal.hash_mismatch`, `journal.seq_gap` or `journal.prev_mismatch`.
    pub const fn code(&self) -> &'static str {
        match self {
            ChainBreak::BadSchema { .. } => reason::JOURNAL_BAD_SCHEMA,
            ChainBreak::MalformedHash => reason::JOURNAL_MALFORMED_HASH,
            ChainBreak::HashMismatch => reason::JOURNAL_HASH_MISMATCH,
            ChainBreak::SeqGap { .. } => reason::JOURNAL_SEQ_GAP,
            ChainBreak::PrevMismatch => reason::JOURNAL_PREV_MISMATCH,
        }
    }
}

impl fmt::Display for ChainBreak {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChainBreak::BadSchema { found } => {
                write!(f, "record schema {found} is not the supported schema {JOURNAL_SCHEMA}")
            }
            ChainBreak::MalformedHash => f.write_str("hash or prev is not 64 lower-case hex characters"),
            ChainBreak::HashMismatch => f.write_str("stored hash does not match the record content"),
            ChainBreak::SeqGap { expected, found } => {
                write!(f, "sequence gap: expected {expected}, found {found}")
            }
            ChainBreak::PrevMismatch => f.write_str("prev does not name the preceding record"),
        }
    }
}

impl std::error::Error for ChainBreak {}

/// Something odd about the times of two consecutive records. Never a break.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChainAnomaly {
    /// The wall clock of the later record is earlier than that of the record
    /// before it (clock set back, NTP step, or an edited record).
    WallClockBackwards {
        /// Sequence number of the later record.
        seq: u64,
        /// Wall clock of the earlier record, Unix milliseconds.
        prev_utc_ms: i64,
        /// Wall clock of the later record, Unix milliseconds.
        utc_ms: i64,
    },
    /// Both records come from the same boot and the same service generation,
    /// yet the monotonic clock of the later one is smaller. A monotonic clock
    /// cannot do that, so the record order or the timestamps are suspect.
    MonotonicBackwards {
        /// Sequence number of the later record.
        seq: u64,
        /// Monotonic clock of the earlier record, nanoseconds.
        prev_mono_ns: u64,
        /// Monotonic clock of the later record, nanoseconds.
        mono_ns: u64,
    },
}

impl ChainAnomaly {
    /// Stable machine-readable code from [`r13_model::reason`]:
    /// `journal.wall_clock_backwards` or `journal.monotonic_backwards`.
    pub const fn code(&self) -> &'static str {
        match self {
            ChainAnomaly::WallClockBackwards { .. } => reason::JOURNAL_WALL_CLOCK_BACKWARDS,
            ChainAnomaly::MonotonicBackwards { .. } => reason::JOURNAL_MONOTONIC_BACKWARDS,
        }
    }
}

/// Whether `s` is a hash in canonical text form: exactly 64 characters, each
/// `0-9` or `a-f`. Upper-case hex is not canonical and is rejected.
pub fn is_hash(s: &str) -> bool {
    s.len() == HASH_HEX_LEN && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        for nibble in [byte >> 4, byte & 0x0f] {
            // A nibble is 0..=15, so `from_digit` always succeeds; '0' is unreachable.
            out.push(char::from_digit(u32::from(nibble), 16).unwrap_or('0'));
        }
    }
    out
}

fn preimage_of(prev: &str, fields: &HashedFields<'_>) -> Result<Vec<u8>, SealError> {
    let json = serde_json::to_vec(fields).map_err(|e| SealError::Encode(e.to_string()))?;
    let mut out = Vec::with_capacity(HASH_DOMAIN.len() + prev.len() + 1 + json.len());
    out.extend_from_slice(HASH_DOMAIN.as_bytes());
    out.extend_from_slice(prev.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&json);
    Ok(out)
}

fn hash_of(prev: &str, fields: &HashedFields<'_>) -> Result<String, SealError> {
    let preimage = preimage_of(prev, fields)?;
    Ok(to_hex(&Sha256::digest(&preimage)))
}

/// The exact bytes whose SHA-256 is the record's hash (see the
/// [module documentation](self)). The stored `hash` field is not part of them.
///
/// The function does not validate `prev`; it uses the field as stored.
pub fn hash_preimage(rec: &JournalRecord) -> Result<Vec<u8>, SealError> {
    preimage_of(&rec.prev, &HashedFields::of(rec))
}

/// Recomputes the hash of `rec` from its fields, ignoring the stored `hash`.
pub fn compute_hash(rec: &JournalRecord) -> Result<String, SealError> {
    hash_of(&rec.prev, &HashedFields::of(rec))
}

/// Builds the record that follows `prev` (or the first record of a journal
/// when `prev` is `None`): `seq` is `prev.seq + 1` or 1, `prev` is
/// `prev.hash` or the genesis hash, `schema` is the current schema and `hash`
/// is computed as described in the [module documentation](self).
///
/// `prev` is taken at face value: sealing does not verify it. Fails with
/// [`SealError::SeqExhausted`] when `prev.seq` is [`MAX_SEQ`] or larger and
/// with [`SealError::MalformedPrev`] when `prev.hash` is not a canonical hash.
pub fn seal(prev: Option<&JournalRecord>, parts: RecordParts) -> Result<JournalRecord, SealError> {
    match prev {
        None => seal_at(1, GENESIS_HASH, parts),
        Some(p) => seal_at(next_seq(p.seq).ok_or(SealError::SeqExhausted)?, &p.hash, parts),
    }
}

/// The sequence number that follows `seq`, or `None` when `seq` is
/// [`MAX_SEQ`] or larger: nothing follows the last sequence number.
pub const fn next_seq(seq: u64) -> Option<u64> {
    if seq >= MAX_SEQ { None } else { Some(seq + 1) }
}

/// Builds a record with an explicit sequence number and predecessor hash.
///
/// This is what the store uses when it continues a journal whose beginning
/// was pruned, or re-anchors after a break. `seq` must be within
/// `1..=`[`MAX_SEQ`] (otherwise [`SealError::SeqExhausted`]) and `prev_hash`
/// must be a canonical hash ([`is_hash`], otherwise
/// [`SealError::MalformedPrev`]).
///
/// The other numbers of the record are taken as given: `generation` must be
/// within `1..=MAX_SAFE_JSON_INT` and `policy_version` at most
/// `MAX_SAFE_JSON_INT` for the JavaScript reader to see them exactly. The
/// store checks the generation when a writer is opened; this function does
/// not.
pub fn seal_at(seq: u64, prev_hash: &str, parts: RecordParts) -> Result<JournalRecord, SealError> {
    if seq == 0 || seq > MAX_SEQ {
        return Err(SealError::SeqExhausted);
    }
    if !is_hash(prev_hash) {
        return Err(SealError::MalformedPrev);
    }
    let RecordParts { boot, generation, at, policy_version, body } = parts;
    let hash = hash_of(
        prev_hash,
        &HashedFields { schema: JOURNAL_SCHEMA, seq, boot: &boot, generation, at, policy_version, body: &body },
    )?;
    Ok(JournalRecord {
        schema: JOURNAL_SCHEMA,
        seq,
        boot,
        generation,
        at,
        policy_version,
        body,
        prev: prev_hash.to_string(),
        hash,
    })
}

/// Checks a record on its own: schema, hash format, and that the stored
/// `hash` is the hash of the stored fields (checks 1–3 of the
/// [module documentation](self)). Says nothing about the record's position.
pub fn verify_self(rec: &JournalRecord) -> Result<(), ChainBreak> {
    if rec.schema != JOURNAL_SCHEMA {
        return Err(ChainBreak::BadSchema { found: rec.schema });
    }
    if !is_hash(&rec.hash) || !is_hash(&rec.prev) {
        return Err(ChainBreak::MalformedHash);
    }
    match compute_hash(rec) {
        Ok(hash) if hash == rec.hash => Ok(()),
        // An encoding failure is not reachable with the model types; if it
        // ever happened the record could not be confirmed, which is a mismatch.
        _ => Err(ChainBreak::HashMismatch),
    }
}

/// Checks only the position of a record: that its `seq` is `after.seq + 1`
/// and its `prev` is `after.hash` (checks 4–5). Does not look at the record's
/// own hash; use [`verify_after`] unless [`verify_self`] has already passed.
pub fn check_link(after: &ChainPoint, rec: &JournalRecord) -> Result<(), ChainBreak> {
    check_position(after.seq, &after.hash, rec)
}

/// Checks 4-5 against a predecessor given as its `seq` and `hash`.
fn check_position(after_seq: u64, after_hash: &str, rec: &JournalRecord) -> Result<(), ChainBreak> {
    match next_seq(after_seq) {
        Some(expected) if expected == rec.seq => {}
        Some(expected) => return Err(ChainBreak::SeqGap { expected, found: rec.seq }),
        None => return Err(ChainBreak::SeqGap { expected: MAX_SEQ, found: rec.seq }),
    }
    if rec.prev != after_hash {
        return Err(ChainBreak::PrevMismatch);
    }
    Ok(())
}

/// Verifies that `rec` is a valid record directly following the chain
/// position `after`: [`verify_self`] and then [`check_link`].
pub fn verify_after(after: &ChainPoint, rec: &JournalRecord) -> Result<(), ChainBreak> {
    verify_self(rec)?;
    check_link(after, rec)
}

/// Verifies that `rec` directly follows `prev`, or — when `prev` is `None` —
/// that it is a valid first record of a journal (`seq` 1, `prev` equal to the
/// genesis hash).
///
/// `prev` itself is taken at face value: verify records in order, starting
/// from one you trust. The first failing check is returned; see the
/// [module documentation](self) for the order and for what a successful
/// verification does and does not prove.
pub fn verify_link(prev: Option<&JournalRecord>, rec: &JournalRecord) -> Result<(), ChainBreak> {
    match prev {
        None => verify_after(&ChainPoint::genesis(), rec),
        Some(p) => {
            verify_self(rec)?;
            check_position(p.seq, &p.hash, rec)
        }
    }
}

/// Reports time anomalies between two consecutive records (`prev` stored
/// directly before `rec`). At most two entries, usually none:
///
/// * [`ChainAnomaly::WallClockBackwards`] when `rec.at.utc_ms < prev.at.utc_ms`;
/// * [`ChainAnomaly::MonotonicBackwards`] when both records have the same
///   `boot` and `generation` and `rec.at.mono_ns < prev.at.mono_ns`.
///
/// Equal times are not anomalies. The monotonic clock is compared only within
/// one boot and generation because it has no meaning across them.
pub fn link_anomalies(prev: &JournalRecord, rec: &JournalRecord) -> Vec<ChainAnomaly> {
    let mut out = Vec::new();
    if rec.at.utc_ms < prev.at.utc_ms {
        out.push(ChainAnomaly::WallClockBackwards { seq: rec.seq, prev_utc_ms: prev.at.utc_ms, utc_ms: rec.at.utc_ms });
    }
    if rec.boot == prev.boot && rec.generation == prev.generation && rec.at.mono_ns < prev.at.mono_ns {
        out.push(ChainAnomaly::MonotonicBackwards {
            seq: rec.seq,
            prev_mono_ns: prev.at.mono_ns,
            mono_ns: rec.at.mono_ns,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use r13_model::{Evidence, Observation, ObservationKind, ProcessKey, SourceId};

    /// The fixed first record used by the golden tests.
    fn fixed_parts() -> RecordParts {
        RecordParts {
            boot: BootId("boot-0001".to_string()),
            generation: 7,
            at: Timestamp::new(1_796_515_200_000, 123_456_789),
            policy_version: 3,
            body: RecordBody::Observation {
                observation: Observation {
                    at: Timestamp::new(1_796_515_199_990, 42),
                    source: SourceId::Win32kClipboard,
                    evidence: Evidence::Observed,
                    kind: ObservationKind::ClipboardRead {
                        caller: ProcessKey::new(29116, 134_000_000_000_000_000),
                        owner: None,
                        sequence: 7174,
                        calls: 1,
                    },
                },
                app: None,
                session: None,
                verdict: None,
                risk: None,
            },
        }
    }

    fn stop_parts(n: u64) -> RecordParts {
        RecordParts {
            boot: BootId("boot-0001".to_string()),
            generation: 7,
            at: Timestamp::new(1_796_515_200_000 + n as i64, 123_456_789 + n),
            policy_version: 3,
            body: RecordBody::ServiceStop { reason: format!("r{n}") },
        }
    }

    const GOLDEN_PREIMAGE_1: &str = concat!(
        "RADAR13-JOURNAL-v1\n",
        "0000000000000000000000000000000000000000000000000000000000000000\n",
        r#"{"schema":2,"seq":1,"boot":"boot-0001","generation":7,"#,
        r#""at":{"utc_ms":1796515200000,"mono_ns":"123456789"},"policy_version":3,"#,
        r#""body":{"type":"observation","observation":{"at":{"utc_ms":1796515199990,"mono_ns":"42"},"#,
        r#""source":"win32k_clipboard","evidence":"observed","#,
        r#""kind":{"type":"clipboard_read","caller":{"pid":29116,"created":"134000000000000000"},"#,
        r#""owner":null,"sequence":7174,"calls":1}},"app":null,"session":null,"verdict":null,"risk":null}}"#,
    );

    /// SHA-256 of `GOLDEN_PREIMAGE_1`, obtained without this crate and
    /// without `serde`: the three parts of the preimage (the domain line, 64
    /// zeros, the JSON text above typed by hand from the rules in the module
    /// documentation) were written by hand to a file of 529 bytes (line
    /// feeds only, no final line feed), and the file was hashed with
    /// coreutils `sha256sum` and, as a second opinion, with Windows
    /// `certutil -hashfile ... SHA256`. Both gave this value. Schema 2 (model
    /// v3) form: `mono_ns` and `created` are decimal strings,
    /// `clipboard_read` carries `calls`, and the observation body carries
    /// `session` between `app` and `verdict`.
    const GOLDEN_HASH_1: &str = "1d2900d2f4a58c1e5af894e339cbbe8d61c23a8d056d76ff96795088e292f65f";

    /// SHA-256 of the second golden preimage (see `golden_second_record`;
    /// 254 bytes, its middle line is `GOLDEN_HASH_1`), obtained the same way
    /// with the same two tools.
    const GOLDEN_HASH_2: &str = "e33056389b3ead181e081543872051cfb5879a60e23bedf8ef46096c460e9c6b";

    #[test]
    fn golden_first_record() {
        let rec = seal(None, fixed_parts()).unwrap();
        assert_eq!(rec.schema, 2);
        assert_eq!(rec.seq, 1);
        assert_eq!(rec.prev, GENESIS_HASH);
        assert_eq!(String::from_utf8(hash_preimage(&rec).unwrap()).unwrap(), GOLDEN_PREIMAGE_1);
        assert_eq!(rec.hash, GOLDEN_HASH_1);
        assert_eq!(compute_hash(&rec).unwrap(), GOLDEN_HASH_1);
        assert_eq!(verify_link(None, &rec), Ok(()));
    }

    #[test]
    fn golden_second_record() {
        let first = seal(None, fixed_parts()).unwrap();
        let second = seal(Some(&first), stop_parts(5)).unwrap();
        let expected_preimage = format!(
            "RADAR13-JOURNAL-v1\n{GOLDEN_HASH_1}\n{}",
            concat!(
                r#"{"schema":2,"seq":2,"boot":"boot-0001","generation":7,"#,
                r#""at":{"utc_ms":1796515200005,"mono_ns":"123456794"},"policy_version":3,"#,
                r#""body":{"type":"service_stop","reason":"r5"}}"#,
            )
        );
        assert_eq!(second.seq, 2);
        assert_eq!(second.prev, GOLDEN_HASH_1);
        assert_eq!(String::from_utf8(hash_preimage(&second).unwrap()).unwrap(), expected_preimage);
        assert_eq!(second.hash, GOLDEN_HASH_2);
        assert_eq!(verify_link(Some(&first), &second), Ok(()));
    }

    #[test]
    fn every_field_changes_the_hash() {
        let base = seal(None, fixed_parts()).unwrap();
        let mut variants: Vec<(&str, JournalRecord)> = Vec::new();
        let mut push = |name: &'static str, edit: &dyn Fn(&mut JournalRecord)| {
            let mut rec = base.clone();
            edit(&mut rec);
            variants.push((name, rec));
        };
        push("schema", &|r| r.schema = JOURNAL_SCHEMA + 1);
        push("seq", &|r| r.seq = 2);
        push("boot", &|r| r.boot = BootId("boot-0002".to_string()));
        push("generation", &|r| r.generation = 8);
        push("at.utc_ms", &|r| r.at.utc_ms += 1);
        push("at.mono_ns", &|r| r.at.mono_ns += 1);
        push("policy_version", &|r| r.policy_version = 4);
        push("body", &|r| {
            if let RecordBody::Observation { observation, .. } = &mut r.body {
                observation.evidence = Evidence::Derived;
            }
        });
        push("body.kind", &|r| {
            if let RecordBody::Observation { observation, .. } = &mut r.body {
                observation.kind = ObservationKind::ClipboardRead {
                    caller: ProcessKey::new(29116, 134_000_000_000_000_000),
                    owner: None,
                    sequence: 7175,
                    calls: 1,
                };
            }
        });
        push("prev", &|r| r.prev = "1".repeat(64));

        let mut seen = vec![base.hash.clone()];
        for (name, rec) in &variants {
            let hash = compute_hash(rec).unwrap();
            assert!(is_hash(&hash), "{name}");
            assert!(!seen.contains(&hash), "changing {name} did not change the hash");
            seen.push(hash);
        }
        assert_eq!(seen.len(), variants.len() + 1);
    }

    #[test]
    fn stored_hash_field_is_not_part_of_the_hash() {
        let mut rec = seal(None, fixed_parts()).unwrap();
        let original = rec.hash.clone();
        rec.hash = "f".repeat(64);
        assert_eq!(compute_hash(&rec).unwrap(), original);
    }

    #[test]
    fn chain_of_three_verifies() {
        let a = seal(None, stop_parts(1)).unwrap();
        let b = seal(Some(&a), stop_parts(2)).unwrap();
        let c = seal(Some(&b), stop_parts(3)).unwrap();
        assert_eq!((a.seq, b.seq, c.seq), (1, 2, 3));
        assert_eq!(b.prev, a.hash);
        assert_eq!(c.prev, b.hash);
        assert_eq!(verify_link(None, &a), Ok(()));
        assert_eq!(verify_link(Some(&a), &b), Ok(()));
        assert_eq!(verify_link(Some(&b), &c), Ok(()));
        assert_eq!(verify_after(&ChainPoint::of(&b), &c), Ok(()));
    }

    #[test]
    fn bad_schema_is_reported_first() {
        let a = seal(None, stop_parts(1)).unwrap();
        let mut b = seal(Some(&a), stop_parts(2)).unwrap();
        b.schema = JOURNAL_SCHEMA + 1;
        b.hash = "zz".to_string();
        assert_eq!(verify_link(Some(&a), &b), Err(ChainBreak::BadSchema { found: JOURNAL_SCHEMA + 1 }));
        // A record of the previous schema (model v2) is not read either.
        b.schema = 1;
        assert_eq!(verify_link(Some(&a), &b), Err(ChainBreak::BadSchema { found: 1 }));
    }

    #[test]
    fn malformed_hashes_are_rejected() {
        let a = seal(None, stop_parts(1)).unwrap();
        let good = seal(Some(&a), stop_parts(2)).unwrap();
        let bad_values = [
            String::new(),
            "abc".to_string(),
            good.hash.to_uppercase(),
            format!("{}g", &good.hash[..63]),
            format!("{}0", good.hash),
            "é".repeat(32),
        ];
        for bad in bad_values {
            let mut rec = good.clone();
            rec.hash = bad.clone();
            assert_eq!(verify_link(Some(&a), &rec), Err(ChainBreak::MalformedHash), "hash {bad:?}");
            let mut rec = good.clone();
            rec.prev = bad.clone();
            assert_eq!(verify_link(Some(&a), &rec), Err(ChainBreak::MalformedHash), "prev {bad:?}");
        }
    }

    #[test]
    fn altered_content_is_a_hash_mismatch() {
        let a = seal(None, stop_parts(1)).unwrap();
        let mut b = seal(Some(&a), stop_parts(2)).unwrap();
        b.body = RecordBody::ServiceStop { reason: "edited".to_string() };
        assert_eq!(verify_link(Some(&a), &b), Err(ChainBreak::HashMismatch));

        // An altered sequence number is an alteration, not a gap.
        let mut c = seal(Some(&a), stop_parts(2)).unwrap();
        c.seq = 9;
        assert_eq!(verify_link(Some(&a), &c), Err(ChainBreak::HashMismatch));

        // A valid-looking but wrong hash value.
        let mut d = seal(Some(&a), stop_parts(2)).unwrap();
        d.hash = "0".repeat(64);
        assert_eq!(verify_link(Some(&a), &d), Err(ChainBreak::HashMismatch));
    }

    #[test]
    fn missing_record_is_a_seq_gap() {
        let a = seal(None, stop_parts(1)).unwrap();
        let b = seal(Some(&a), stop_parts(2)).unwrap();
        let c = seal(Some(&b), stop_parts(3)).unwrap();
        assert_eq!(verify_link(Some(&a), &c), Err(ChainBreak::SeqGap { expected: 2, found: 3 }));
        // A repeated record is a gap as well.
        assert_eq!(verify_link(Some(&b), &b), Err(ChainBreak::SeqGap { expected: 3, found: 2 }));
        // The first record of a journal must have seq 1.
        assert_eq!(verify_link(None, &b), Err(ChainBreak::SeqGap { expected: 1, found: 2 }));
    }

    #[test]
    fn foreign_predecessor_is_a_prev_mismatch() {
        let a = seal(None, stop_parts(1)).unwrap();
        let other = seal(None, stop_parts(100)).unwrap();
        // Internally consistent, right seq, but chained to another record.
        let b = seal(Some(&other), stop_parts(2)).unwrap();
        assert_eq!(verify_self(&b), Ok(()));
        assert_eq!(verify_link(Some(&a), &b), Err(ChainBreak::PrevMismatch));
        // A first record that does not start from the genesis hash.
        let not_first = seal_at(1, &a.hash, stop_parts(3)).unwrap();
        assert_eq!(verify_link(None, &not_first), Err(ChainBreak::PrevMismatch));
    }

    #[test]
    fn sequence_exhaustion_is_an_error_not_a_wrap() {
        assert_eq!(MAX_SEQ, 9_007_199_254_740_991, "2^53 - 1: the last integer JavaScript reads exactly");
        let last = seal_at(MAX_SEQ, GENESIS_HASH, stop_parts(1)).unwrap();
        assert_eq!(last.seq, MAX_SEQ);
        assert_eq!(seal(Some(&last), stop_parts(2)), Err(SealError::SeqExhausted));
        // Nothing can follow the largest sequence number, not even itself.
        assert_eq!(verify_link(Some(&last), &last), Err(ChainBreak::SeqGap { expected: MAX_SEQ, found: MAX_SEQ }));
        assert_eq!(
            check_link(&ChainPoint::of(&last), &last),
            Err(ChainBreak::SeqGap { expected: MAX_SEQ, found: MAX_SEQ })
        );

        // A sequence number outside 1..=MAX_SEQ is never sealed.
        for seq in [0, MAX_SEQ + 1, u64::MAX] {
            assert_eq!(seal_at(seq, GENESIS_HASH, stop_parts(1)), Err(SealError::SeqExhausted), "seq {seq}");
        }
        assert_eq!(next_seq(0), Some(1));
        assert_eq!(next_seq(MAX_SEQ - 1), Some(MAX_SEQ));
        assert_eq!(next_seq(MAX_SEQ), None);
        assert_eq!(next_seq(u64::MAX), None);

        // A stored record that claims a larger number (planted or damaged)
        // has no successor either, and the check does not overflow.
        let mut beyond = last.clone();
        beyond.seq = u64::MAX;
        assert_eq!(
            check_link(&ChainPoint::of(&beyond), &last),
            Err(ChainBreak::SeqGap { expected: MAX_SEQ, found: MAX_SEQ })
        );
    }

    #[test]
    fn large_values_are_stored_as_strings_and_small_ones_as_numbers() {
        let mut parts = stop_parts(1);
        parts.at = Timestamp::new(1_796_515_200_000, u64::MAX);
        parts.generation = MAX_SAFE_JSON_INT;
        let rec = seal_at(MAX_SEQ, GENESIS_HASH, parts).unwrap();
        let text = String::from_utf8(hash_preimage(&rec).unwrap()).unwrap();
        assert!(text.contains(r#""mono_ns":"18446744073709551615""#), "{text}");
        assert!(text.contains(r#""seq":9007199254740991,"#), "{text}");
        assert!(text.contains(r#""generation":9007199254740991,"#), "{text}");
        // The stored line round-trips exactly.
        let line = serde_json::to_string(&rec).unwrap();
        let back: JournalRecord = serde_json::from_str(&line).unwrap();
        assert_eq!(back, rec);
        assert_eq!(verify_self(&back), Ok(()));
        // The numeric form of a string field is not a record.
        let numeric = line.replace(r#""mono_ns":"18446744073709551615""#, r#""mono_ns":18446744073709551615"#);
        assert_ne!(numeric, line);
        assert!(serde_json::from_str::<JournalRecord>(&numeric).is_err());
    }

    #[test]
    fn seal_refuses_a_malformed_predecessor_hash() {
        assert_eq!(seal_at(5, "nothex", stop_parts(1)), Err(SealError::MalformedPrev));
        let mut a = seal(None, stop_parts(1)).unwrap();
        a.hash = a.hash.to_uppercase();
        assert_eq!(seal(Some(&a), stop_parts(2)), Err(SealError::MalformedPrev));
    }

    #[test]
    fn is_hash_accepts_only_canonical_text() {
        assert!(is_hash(GENESIS_HASH));
        assert!(is_hash(&"0123456789abcdef".repeat(4)));
        assert!(!is_hash(&"0123456789ABCDEF".repeat(4)));
        assert!(!is_hash(&"0".repeat(63)));
        assert!(!is_hash(&"0".repeat(65)));
        assert!(!is_hash(&format!("{} ", "0".repeat(63))));
    }

    #[test]
    fn hex_encoding_is_lower_case_and_padded() {
        assert_eq!(to_hex(&[0x00, 0x0f, 0xa0, 0xff]), "000fa0ff");
        assert_eq!(to_hex(&[]), "");
    }

    #[test]
    fn time_anomalies_are_reported_but_do_not_break() {
        let a = seal(None, stop_parts(10)).unwrap();

        // Wall clock back, monotonic forward.
        let mut parts = stop_parts(11);
        parts.at = Timestamp::new(a.at.utc_ms - 1, a.at.mono_ns + 1);
        let b = seal(Some(&a), parts).unwrap();
        assert_eq!(verify_link(Some(&a), &b), Ok(()));
        assert_eq!(
            link_anomalies(&a, &b),
            vec![ChainAnomaly::WallClockBackwards { seq: 2, prev_utc_ms: a.at.utc_ms, utc_ms: a.at.utc_ms - 1 }]
        );

        // Monotonic back within the same boot and generation.
        let mut parts = stop_parts(11);
        parts.at = Timestamp::new(a.at.utc_ms + 1, a.at.mono_ns - 1);
        let c = seal(Some(&a), parts).unwrap();
        assert_eq!(
            link_anomalies(&a, &c),
            vec![ChainAnomaly::MonotonicBackwards { seq: 2, prev_mono_ns: a.at.mono_ns, mono_ns: a.at.mono_ns - 1 }]
        );

        // Both at once.
        let mut parts = stop_parts(11);
        parts.at = Timestamp::new(a.at.utc_ms - 5, a.at.mono_ns - 5);
        let d = seal(Some(&a), parts).unwrap();
        assert_eq!(link_anomalies(&a, &d).len(), 2);

        // Equal times are fine.
        let mut parts = stop_parts(11);
        parts.at = a.at;
        let e = seal(Some(&a), parts).unwrap();
        assert!(link_anomalies(&a, &e).is_empty());
    }

    #[test]
    fn monotonic_clock_is_not_compared_across_boots_or_generations() {
        let a = seal(None, stop_parts(10)).unwrap();

        let mut parts = stop_parts(11);
        parts.at = Timestamp::new(a.at.utc_ms + 1, 0);
        parts.boot = BootId("boot-0002".to_string());
        let other_boot = seal(Some(&a), parts).unwrap();
        assert!(link_anomalies(&a, &other_boot).is_empty());

        let mut parts = stop_parts(11);
        parts.at = Timestamp::new(a.at.utc_ms + 1, 0);
        parts.generation = 8;
        let other_generation = seal(Some(&a), parts).unwrap();
        assert!(link_anomalies(&a, &other_generation).is_empty());
    }

    #[test]
    fn codes_are_stable() {
        assert_eq!(
            ChainAnomaly::WallClockBackwards { seq: 2, prev_utc_ms: 2, utc_ms: 1 }.code(),
            "journal.wall_clock_backwards"
        );
        assert_eq!(
            ChainAnomaly::MonotonicBackwards { seq: 2, prev_mono_ns: 2, mono_ns: 1 }.code(),
            "journal.monotonic_backwards"
        );
        assert_eq!(ChainBreak::BadSchema { found: 9 }.code(), "journal.bad_schema");
        assert_eq!(ChainBreak::MalformedHash.code(), "journal.malformed_hash");
        assert_eq!(ChainBreak::HashMismatch.code(), "journal.hash_mismatch");
        assert_eq!(ChainBreak::SeqGap { expected: 1, found: 2 }.code(), "journal.seq_gap");
        assert_eq!(ChainBreak::PrevMismatch.code(), "journal.prev_mismatch");
        assert_eq!(ChainBreak::SeqGap { expected: 1, found: 2 }.to_string(), "sequence gap: expected 1, found 2");
        assert!(SealError::SeqExhausted.to_string().contains("exhausted"));
    }
}
