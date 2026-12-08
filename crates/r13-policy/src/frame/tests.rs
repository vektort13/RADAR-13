//! Unit tests of [`super`]: frame encoding, the stream decoder and message decoding.

use std::collections::HashSet;

use r13_model::{
    AppKey, Capability, ClientMessage, Decision, DecisionCommand, EventFilter, IpcError, RiskLevel, RuleId,
    ServerMessage, SubjectMatch, Term,
};
use serde::Deserialize;

use super::*;

fn hello() -> ClientMessage {
    ClientMessage::Hello { protocol: r13_model::PROTOCOL_VERSION, challenge: "c-1".to_string() }
}

fn messages() -> Vec<ClientMessage> {
    vec![
        hello(),
        ClientMessage::GetApps { request: 1 },
        ClientMessage::GetEvents { request: 2, before_seq: Some(900), limit: 50, filter: EventFilter::default() },
        ClientMessage::RevokeRule { request: u64::MAX, rule: RuleId(7), policy_version: 3 },
        ClientMessage::GetStatus {
            request: 4, challenge: "проверка \"кавычек\" \\ и \u{1f512}".to_string()
        },
    ]
}

/// Builds a frame around an arbitrary body, valid or not.
fn raw_frame(body: &[u8]) -> Vec<u8> {
    let mut frame = (body.len() as u32).to_le_bytes().to_vec();
    frame.extend_from_slice(body);
    frame
}

/// Drains every complete frame; the decoder must not have failed.
fn drain(decoder: &mut FrameDecoder, into: &mut Vec<Vec<u8>>) {
    while let Some(body) = decoder.next_frame().expect("no framing error expected") {
        into.push(body);
    }
}

/// Feeds `stream` cut at the given positions, draining after each push.
fn decode_in_pieces(stream: &[u8], cuts: &[usize]) -> Vec<Vec<u8>> {
    let mut decoder = FrameDecoder::new();
    let mut bodies = Vec::new();
    let mut start = 0;
    for &cut in cuts.iter().chain(std::iter::once(&stream.len())) {
        decoder.push(&stream[start..cut]);
        start = cut;
        assert!(decoder.buffered() < MAX_ENCODED_FRAME_BYTES + stream.len());
        drain(&mut decoder, &mut bodies);
    }
    decoder.finish().expect("stream ends between frames");
    assert_eq!(decoder.buffered(), 0);
    bodies
}

// --------------------------------------------------------------- encode

/// A message whose JSON body has exactly the requested length.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Blob {
    data: String,
}

fn blob(body_len: usize) -> Blob {
    let overhead = r#"{"data":""}"#.len();
    Blob { data: "a".repeat(body_len - overhead) }
}

#[test]
fn encode_prefixes_the_json_body_with_its_little_endian_length() {
    let frame = encode(&ClientMessage::GetApps { request: 5 }).unwrap();
    let body = br#"{"type":"get_apps","request":5}"#;
    assert_eq!(&frame[..4], &[body.len() as u8, 0, 0, 0]);
    assert_eq!(&frame[4..], body);

    // A body longer than 255 bytes shows the byte order.
    let long = encode(&blob(0x0001_0203)).unwrap();
    assert_eq!(&long[..4], &[0x03, 0x02, 0x01, 0x00]);
    assert_eq!(long.len(), 4 + 0x0001_0203);
}

#[test]
fn encode_accepts_a_body_of_exactly_the_limit_and_refuses_one_byte_more() {
    let largest = encode(&blob(MAX_FRAME_BYTES)).unwrap();
    assert_eq!(largest.len(), MAX_ENCODED_FRAME_BYTES);
    assert_eq!(&largest[..4], &(MAX_FRAME_BYTES as u32).to_le_bytes());
    // What encode produces at the limit, decode accepts.
    assert_eq!(decode::<Blob>(&largest[4..]).unwrap(), blob(MAX_FRAME_BYTES));

    let too_large = encode(&blob(MAX_FRAME_BYTES + 1));
    assert!(matches!(too_large, Err(FrameError::MessageTooLarge { limit: MAX_FRAME_BYTES })));
    let far_too_large = encode(&ClientMessage::Hello { protocol: 1, challenge: "x".repeat(8 * MAX_FRAME_BYTES) });
    assert!(matches!(far_too_large, Err(FrameError::MessageTooLarge { .. })));
}

#[test]
fn encode_reports_values_json_cannot_express() {
    let mut map = std::collections::BTreeMap::new();
    map.insert(vec![1_u8], 1_u8); // JSON object keys must be strings
    let Err(FrameError::NotSerializable { reason }) = encode(&map) else { panic!("serialisation must fail") };
    assert!(!reason.is_empty());
}

#[test]
fn encode_refuses_values_that_are_not_json_objects() {
    assert!(matches!(encode("text"), Err(FrameError::NotSerializable { .. })));
    assert!(matches!(encode(&7_u32), Err(FrameError::NotSerializable { .. })));
    assert!(matches!(encode(&[1_u8, 2]), Err(FrameError::NotSerializable { .. })));
    assert!(matches!(encode(&Option::<Blob>::None), Err(FrameError::NotSerializable { .. })));
    assert!(encode(&std::collections::BTreeMap::<String, u8>::new()).is_ok());
}

// -------------------------------------------------------------- decoder

#[test]
fn round_trip_of_every_message_through_the_decoder() {
    let sent = messages();
    let stream: Vec<u8> = sent.iter().flat_map(|message| encode(message).unwrap()).collect();
    let bodies = decode_in_pieces(&stream, &[]);
    let received: Vec<ClientMessage> = bodies.iter().map(|body| decode(body).unwrap()).collect();
    assert_eq!(received, sent);
}

#[test]
fn server_messages_round_trip_too() {
    let message = ServerMessage::Error {
        request: Some(9),
        error: IpcError { code: IpcErrorCode::StalePolicy, message: "policy changed".to_string() },
    };
    let frame = encode(&message).unwrap();
    let back: ServerMessage = decode(&frame[4..]).unwrap();
    assert_eq!(back, message);
}

#[test]
fn a_stream_of_several_frames_split_at_every_byte_boundary() {
    let sent = messages();
    let mut stream: Vec<u8> = sent.iter().flat_map(|message| encode(message).unwrap()).collect();
    // Plus frames at the small end: a one-byte and a two-byte body.
    stream.extend(raw_frame(b"7"));
    stream.extend(raw_frame(b"[]"));
    let mut expected: Vec<Vec<u8>> = sent.iter().map(|message| serde_json::to_vec(message).unwrap()).collect();
    expected.push(b"7".to_vec());
    expected.push(b"[]".to_vec());

    // Every single cut, including the degenerate ones at both ends.
    for cut in 0..=stream.len() {
        assert_eq!(decode_in_pieces(&stream, &[cut]), expected, "cut at {cut}");
    }
    // Every pair of cuts.
    for first in 0..=stream.len() {
        for second in first..=stream.len() {
            assert_eq!(decode_in_pieces(&stream, &[first, second]), expected, "cuts at {first}, {second}");
        }
    }
    // One byte at a time.
    let every_byte: Vec<usize> = (1..stream.len()).collect();
    assert_eq!(decode_in_pieces(&stream, &every_byte), expected);
}

#[test]
fn a_frame_is_available_exactly_when_its_last_byte_arrives() {
    let frame = encode(&hello()).unwrap();
    let mut decoder = FrameDecoder::new();
    for (index, byte) in frame.iter().enumerate() {
        assert!(decoder.next_frame().unwrap().is_none(), "frame appeared early at byte {index}");
        assert_eq!(decoder.buffered(), index);
        assert_eq!(decoder.finish().is_ok(), index == 0);
        decoder.push(std::slice::from_ref(byte));
    }
    assert_eq!(decoder.buffered(), frame.len());
    assert_eq!(decoder.next_frame().unwrap().as_deref(), Some(&frame[4..]));
    assert_eq!(decoder.buffered(), 0);
    assert!(decoder.next_frame().unwrap().is_none());
    assert!(decoder.finish().is_ok());
}

#[test]
fn empty_pushes_change_nothing() {
    let mut decoder = FrameDecoder::new();
    decoder.push(&[]);
    assert!(decoder.next_frame().unwrap().is_none());
    assert!(decoder.finish().is_ok());
    assert!(!decoder.is_failed());
}

#[test]
fn debug_output_shows_counters_not_bytes() {
    let mut decoder = FrameDecoder::new();
    let frame = raw_frame(br#"{"marker":"SENSITIVE-LOOKING-TEXT"}"#);
    decoder.push(&frame);
    decoder.push(&frame[..10]);
    let text = format!("{decoder:?}");
    assert!(!text.contains("SENSITIVE") && !text.contains("marker"), "{text}");
    assert!(text.contains("ready_frames: 1"), "{text}");
    assert!(text.contains(&format!("buffered: {}", frame.len() + 10)), "{text}");
    assert!(text.contains("failure: None"), "{text}");
}

#[test]
fn zero_length_is_rejected_as_soon_as_the_prefix_is_complete() {
    let mut decoder = FrameDecoder::new();
    decoder.push(&[0, 0, 0]);
    assert!(!decoder.is_failed());
    assert!(decoder.next_frame().unwrap().is_none());
    decoder.push(&[0]);
    assert!(decoder.is_failed());
    assert!(matches!(decoder.next_frame(), Err(FrameError::EmptyFrame)));
    assert!(matches!(decoder.finish(), Err(FrameError::EmptyFrame)));
}

#[test]
fn oversize_is_rejected_at_the_prefix_and_no_body_byte_is_buffered() {
    let declared = MAX_FRAME_BYTES + 1;
    let prefix = (declared as u32).to_le_bytes();

    // Prefix and a lot of "body" in one chunk: nothing after the prefix is kept.
    let mut chunk = prefix.to_vec();
    chunk.extend(std::iter::repeat_n(b'x', 64 * 1024));
    let mut decoder = FrameDecoder::new();
    decoder.push(&chunk);
    assert!(decoder.is_failed());
    assert_eq!(decoder.buffered(), 0);
    assert!(matches!(
        decoder.next_frame(),
        Err(FrameError::FrameTooLarge { declared: d, limit: MAX_FRAME_BYTES }) if d == declared
    ));

    // Prefix split over two pushes: rejected on the byte that completes it.
    let mut decoder = FrameDecoder::new();
    decoder.push(&prefix[..3]);
    assert!(!decoder.is_failed());
    decoder.push(&prefix[3..]);
    assert!(decoder.is_failed());

    // The extreme declared length.
    let mut decoder = FrameDecoder::new();
    decoder.push(&[0xff; 4]);
    assert!(
        matches!(decoder.next_frame(), Err(FrameError::FrameTooLarge { declared: d, .. }) if d == u32::MAX as usize)
    );
}

#[test]
fn the_largest_frame_is_accepted() {
    let body = vec![b'1'; MAX_FRAME_BYTES];
    let frame = raw_frame(&body);
    let mut decoder = FrameDecoder::new();
    // Fed in uneven chunks so the body is assembled from many pieces.
    for chunk in frame.chunks(60_000) {
        decoder.push(chunk);
        assert!(decoder.buffered() <= MAX_ENCODED_FRAME_BYTES);
    }
    assert_eq!(decoder.next_frame().unwrap(), Some(body));
    assert!(decoder.finish().is_ok());
}

#[test]
fn the_decoder_stays_failed_and_discards_later_input() {
    let good = encode(&hello()).unwrap();
    let mut decoder = FrameDecoder::new();
    decoder.push(&[0, 0, 0, 0]);
    for _ in 0..3 {
        assert!(matches!(decoder.next_frame(), Err(FrameError::EmptyFrame)));
        decoder.push(&good);
        assert_eq!(decoder.buffered(), 0);
        assert!(decoder.is_failed());
    }
}

#[test]
fn frames_before_a_bad_prefix_are_delivered_first_whatever_the_chunking() {
    let first = encode(&hello()).unwrap();
    let second = encode(&ClientMessage::GetRules { request: 2, after: None, limit: 100 }).unwrap();
    let mut stream = [first.clone(), second.clone()].concat();
    stream.extend_from_slice(&[0, 0, 0, 0]); // invalid third frame
    stream.extend_from_slice(&first); // never reached

    for cut in 0..=stream.len() {
        let mut decoder = FrameDecoder::new();
        let mut results = Vec::new();
        for piece in [&stream[..cut], &stream[cut..]] {
            decoder.push(piece);
            loop {
                match decoder.next_frame() {
                    Ok(Some(body)) => results.push(Ok(body)),
                    Ok(None) => break,
                    Err(error) => {
                        results.push(Err(error.to_string()));
                        break;
                    }
                }
            }
        }
        results.dedup(); // the error repeats after the second push
        assert_eq!(
            results,
            vec![Ok(first[4..].to_vec()), Ok(second[4..].to_vec()), Err(FrameError::EmptyFrame.to_string())],
            "cut at {cut}"
        );
    }
}

#[test]
fn truncated_streams_are_reported_by_finish() {
    let frame = encode(&hello()).unwrap();
    let body_len = frame.len() - 4;
    for end in 1..frame.len() {
        let mut decoder = FrameDecoder::new();
        decoder.push(&frame[..end]);
        assert!(decoder.next_frame().unwrap().is_none());
        let expected = if end < 4 { (FramePart::Prefix, end, 4) } else { (FramePart::Body, end - 4, body_len) };
        match decoder.finish() {
            Err(FrameError::Truncated { part, got, expected: wanted }) => {
                assert_eq!((part, got, wanted), expected, "stream cut at {end}");
            }
            other => panic!("truncation expected at {end}, got {other:?}"),
        }
    }
    // A complete frame followed by a partial one: the first is delivered, the end is truncated.
    let mut decoder = FrameDecoder::new();
    decoder.push(&[frame.clone(), frame[..6].to_vec()].concat());
    assert!(decoder.next_frame().unwrap().is_some());
    assert!(matches!(decoder.finish(), Err(FrameError::Truncated { part: FramePart::Body, got: 2, .. })));
}

#[test]
fn an_undrained_decoder_refuses_input_instead_of_growing() {
    let chunk_len = 64 * 1024;
    let small = encode(&ClientMessage::GetApps { request: 1 }).unwrap();
    // The stream is the small frame repeated; chunks cut it anywhere.
    let mut stream = small.iter().copied().cycle();
    let mut decoder = FrameDecoder::new();
    let mut accepted = 0_usize;
    let mut held_before_refusal = 0;
    while !decoder.is_failed() {
        held_before_refusal = decoder.buffered();
        assert_eq!(held_before_refusal, accepted * chunk_len);
        let chunk: Vec<u8> = stream.by_ref().take(chunk_len).collect();
        decoder.push(&chunk);
        if !decoder.is_failed() {
            accepted += 1;
        }
        // The bound of the specification: one maximum frame plus one chunk.
        assert!(decoder.buffered() < MAX_ENCODED_FRAME_BYTES + chunk_len);
        assert!(accepted <= MAX_ENCODED_FRAME_BYTES / chunk_len + 1, "the decoder kept growing");
    }
    // Pushes are accepted until one whole maximum frame is held; the next one is refused.
    assert_eq!(accepted, MAX_ENCODED_FRAME_BYTES.div_ceil(chunk_len));
    assert!(held_before_refusal >= MAX_ENCODED_FRAME_BYTES);

    // What was complete before the refusal is still delivered, then the error, forever.
    let mut delivered = 0;
    let error = loop {
        match decoder.next_frame() {
            Ok(Some(body)) => {
                assert_eq!(body, &small[4..]);
                delivered += 1;
            }
            Ok(None) => panic!("a failed decoder must report its failure"),
            Err(error) => break error,
        }
    };
    assert_eq!(delivered, accepted * chunk_len / small.len());
    assert!(matches!(error, FrameError::Backlog { buffered } if buffered == held_before_refusal));
    assert!(matches!(decoder.next_frame(), Err(FrameError::Backlog { .. })));
    assert_eq!(decoder.buffered(), 0);
    assert_eq!(error.ipc_code(), IpcErrorCode::Internal);
}

#[test]
fn a_draining_caller_never_hits_the_backlog_limit() {
    // Maximum frames back to back, pushed in chunks that straddle frame
    // boundaries, with a drain after every push.
    let frame = raw_frame(&vec![b'9'; MAX_FRAME_BYTES]);
    let stream: Vec<u8> = frame.iter().copied().cycle().take(frame.len() * 3).collect();
    let chunk_len = 300_007;
    let mut decoder = FrameDecoder::new();
    let mut count = 0;
    for chunk in stream.chunks(chunk_len) {
        decoder.push(chunk);
        assert!(decoder.buffered() < MAX_ENCODED_FRAME_BYTES + chunk_len);
        while let Some(body) = decoder.next_frame().unwrap() {
            assert_eq!(body.len(), MAX_FRAME_BYTES);
            count += 1;
        }
        assert!(decoder.buffered() < MAX_ENCODED_FRAME_BYTES);
    }
    assert_eq!(count, 3);
    assert!(decoder.finish().is_ok());
}

#[test]
fn a_body_is_allocated_as_its_bytes_arrive_and_never_beyond_its_declared_length() {
    let declared = 100_000;
    let frame = raw_frame(&vec![b'1'; declared]);
    let mut decoder = FrameDecoder::new();
    decoder.push(&frame[..4]);
    let capacity = |decoder: &FrameDecoder| decoder.body.as_ref().map(|partial| partial.bytes.capacity());
    // A declared length alone reserves nothing.
    assert_eq!(capacity(&decoder), Some(0));

    // Fed byte by byte: the capacity grows geometrically (few
    // reallocations) and stops at the declared length.
    let mut reallocations = 0;
    let mut last = 0;
    for byte in &frame[4..frame.len() - 1] {
        decoder.push(std::slice::from_ref(byte));
        let now = capacity(&decoder).expect("body in progress");
        assert!(now <= declared, "capacity {now} exceeds the declared length");
        if now != last {
            reallocations += 1;
            last = now;
        }
    }
    assert!(reallocations <= 20, "{reallocations} reallocations");
    decoder.push(&frame[frame.len() - 1..]);
    assert_eq!(decoder.next_frame().unwrap().map(|body| body.len()), Some(declared));
}

// --------------------------------------------------------------- decode

#[test]
fn decode_rejects_invalid_utf8() {
    let mut body = serde_json::to_vec(&hello()).unwrap();
    let position = body.len() - 3;
    body[position] = 0xff;
    assert!(
        matches!(decode::<ClientMessage>(&body), Err(FrameError::InvalidUtf8 { valid_up_to }) if valid_up_to == position)
    );
    // An overlong encoding and a lone surrogate are invalid UTF-8 too.
    assert!(matches!(decode::<String>(b"\"\xc0\xaf\""), Err(FrameError::InvalidUtf8 { valid_up_to: 1 })));
    assert!(matches!(decode::<String>(b"\"\xed\xa0\x80\""), Err(FrameError::InvalidUtf8 { .. })));
}

#[test]
fn decode_rejects_invalid_json() {
    let cases = [
        r#"{"#,
        r#"{"type":"get_apps","request":1"#,   // cut short
        r#"{"type":"get_apps","request":1,}"#, // trailing comma
        r#"{'type':'get_apps','request':1}"#,  // wrong quotes
        r#"{"type":"get_apps" "request":1}"#,  // missing comma
        r#"{"type":"get_apps","request":01}"#, // not a JSON number
        r#"{"type":"get_apps","request":1e}"#,
        r#"{"type":"get_apps","request":NaN}"#,
        r#"{"type":"get_apps","request":1,"x":"\ud800"}"#, // lone surrogate escape
        r#"{"type":"get_apps",/* comment */"request":1}"#,
        "{\"type\":\"get_apps\",\"request\":1,\"x\":\"a\tb\"}", // raw control character in a string
    ];
    for body in cases {
        let result = decode::<ClientMessage>(body.as_bytes());
        assert!(matches!(result, Err(FrameError::InvalidJson { .. })), "{body} -> {result:?}");
        assert_eq!(result.unwrap_err().ipc_code(), IpcErrorCode::BadFrame);
    }
    assert!(matches!(decode::<ClientMessage>(b""), Err(FrameError::EmptyFrame)));
}

#[test]
fn decode_rejects_trailing_garbage_but_allows_json_whitespace() {
    let good = br#"{"type":"get_apps","request":1}"#;
    assert!(decode::<ClientMessage>(good).is_ok());
    for tail in ["x", "}", "{}", " {\"type\":\"get_apps\",\"request\":1}", "\0", ",", "]", "\u{a0}"] {
        let body = [good.as_slice(), tail.as_bytes()].concat();
        let result = decode::<ClientMessage>(&body);
        assert!(matches!(result, Err(FrameError::InvalidJson { .. })), "tail {tail:?} -> {result:?}");
    }
    let padded = [b" \t\r\n".as_slice(), good, b" \n"].concat();
    assert_eq!(decode::<ClientMessage>(&padded).unwrap(), ClientMessage::GetApps { request: 1 });
}

#[test]
fn decode_rejects_unknown_and_malformed_messages() {
    let cases = [
        r#"{"type":"run_command","cmd":"calc"}"#, // unknown type
        r#"{"type":"GetApps","request":1}"#,      // wrong case
        r#"{"request":1}"#,                       // no type
        r#"{}"#,
        r#"{"type":7,"request":1}"#, // type is not a string
        r#"{"type":3,"request":1}"#, // nor a variant index
        r#"{"type":null,"request":1}"#,
        r#"{"type":"get_apps"}"#,               // missing field
        r#"{"type":"get_apps","request":"1"}"#, // mistyped field
        r#"{"type":"get_apps","request":-1}"#,  // out of range
        r#"{"type":"get_apps","request":1.5}"#,
        r#"{"type":"get_apps","request":18446744073709551616}"#,
        r#"{"type":"revoke_rule","request":1,"rule":{"id":7},"policy_version":1}"#,
        r#"{"type":"hello","protocol":4294967296,"challenge":"c"}"#,
    ];
    for body in cases {
        let result = decode::<ClientMessage>(body.as_bytes());
        assert!(matches!(result, Err(FrameError::InvalidMessage { .. })), "{body} -> {result:?}");
        assert_eq!(result.unwrap_err().ipc_code(), IpcErrorCode::BadFrame);
    }
    // A client message is not a server message and vice versa.
    let client = serde_json::to_vec(&hello()).unwrap();
    assert!(matches!(decode::<ServerMessage>(&client), Err(FrameError::InvalidMessage { .. })));
}

#[test]
fn decode_accepts_json_objects_only() {
    // serde alone would read the positional form `["get_apps", 1]` as a
    // message; the codec refuses every top-level value but an object.
    let cases: [&[u8]; 12] = [
        br#"["get_apps",1]"#,
        br#" ["get_apps",1]"#,
        br#"[{"type":"get_apps","request":1}]"#,
        br#""get_apps""#,
        b"null",
        b"true",
        b"7",
        b"}",
        b"   ",
        b"\0",
        b"not json",
        b"\xef\xbb\xbf{\"type\":\"get_apps\",\"request\":1}", // byte order mark
    ];
    for body in cases {
        let result = decode::<ClientMessage>(body);
        assert!(
            matches!(result, Err(FrameError::InvalidMessage { .. })),
            "{:?} -> {result:?}",
            String::from_utf8_lossy(body)
        );
    }
    // The rule is about the top level only, and it holds for any target type.
    assert!(matches!(decode::<Vec<u8>>(b"[1,2]"), Err(FrameError::InvalidMessage { .. })));
    assert!(matches!(decode::<String>(b"\"text\""), Err(FrameError::InvalidMessage { .. })));
    assert_eq!(decode::<Blob>(br#"{"data":"[1,2]"}"#).unwrap(), Blob { data: "[1,2]".to_string() });
}

#[test]
fn decode_rejects_repeated_fields() {
    // Two values for one field must not be resolved silently in favour of either.
    let repeated_field = br#"{"type":"get_apps","request":1,"request":2}"#;
    assert!(matches!(decode::<ClientMessage>(repeated_field), Err(FrameError::InvalidMessage { .. })));
    let repeated_type = br#"{"type":"get_apps","type":"get_rules","request":1}"#;
    assert!(matches!(decode::<ClientMessage>(repeated_type), Err(FrameError::InvalidMessage { .. })));
}

#[test]
fn decode_refuses_a_body_above_the_limit() {
    let body = vec![b' '; MAX_FRAME_BYTES + 1];
    assert!(
        matches!(decode::<ClientMessage>(&body), Err(FrameError::FrameTooLarge { declared, .. }) if declared == body.len())
    );
}

/// A type that can be nested to any depth.
#[derive(Debug, Deserialize)]
struct Nest {
    #[allow(dead_code)]
    inner: Option<Box<Nest>>,
}

/// `depth` objects inside each other: `{"inner":{"inner":...null...}}`.
fn nested_objects(depth: usize) -> String {
    format!("{}null{}", r#"{"inner":"#.repeat(depth), "}".repeat(depth))
}

fn nested_arrays(depth: usize) -> String {
    format!("{}{}", "[".repeat(depth), "]".repeat(depth))
}

#[test]
fn deep_nesting_is_an_error_not_a_stack_overflow() {
    // serde_json accepts 127 levels and refuses the 128th.
    assert!(decode::<Nest>(nested_objects(1).as_bytes()).is_ok());
    assert!(decode::<Nest>(nested_objects(127).as_bytes()).is_ok());
    assert!(matches!(decode::<Nest>(nested_objects(128).as_bytes()), Err(FrameError::InvalidJson { .. })));
    // The deepest nesting a frame can hold.
    let deepest = MAX_FRAME_BYTES / r#"{"inner":}"#.len();
    let body = nested_objects(deepest);
    assert!(body.len() <= MAX_FRAME_BYTES && body.len() > MAX_FRAME_BYTES - 16);
    assert!(matches!(decode::<Nest>(body.as_bytes()), Err(FrameError::InvalidJson { .. })));
    // Opening brackets only, to the last byte of the largest frame.
    let unclosed = format!("{{\"inner\":{}", "[".repeat(MAX_FRAME_BYTES - 9));
    assert_eq!(unclosed.len(), MAX_FRAME_BYTES);
    assert!(matches!(decode::<Nest>(unclosed.as_bytes()), Err(FrameError::InvalidJson { .. })));

    // The same inside real messages: in a known field, in an unknown
    // field, before the message type is known, as arrays and as objects.
    let depth = 100_000;
    let arrays = nested_arrays(depth);
    let objects = nested_objects(depth);
    let bodies = [
        format!(r#"{{"type":"hello","protocol":1,"challenge":{arrays}}}"#),
        format!(r#"{{"type":"get_apps","request":1,"unknown":{arrays}}}"#),
        format!(r#"{{"unknown":{arrays},"type":"get_apps","request":1}}"#),
        format!(r#"{{"type":"get_apps","request":1,"unknown":{objects}}}"#),
        format!(r#"{{"type":"get_events","request":1,"before_seq":null,"limit":1,"filter":{objects}}}"#),
    ];
    for body in bodies {
        assert!(body.len() <= MAX_FRAME_BYTES);
        let result = decode::<ClientMessage>(body.as_bytes());
        assert!(matches!(result, Err(FrameError::InvalidJson { .. })), "{result:?}");
    }
    let server_bodies = [
        format!(r#"{{"type":"heartbeat","heartbeat":{arrays}}}"#),
        format!(r#"{{"type":"error","request":null,"error":{objects}}}"#),
        format!(r#"{{"unknown":{objects},"type":"heartbeat"}}"#),
    ];
    for body in server_bodies {
        assert!(body.len() <= MAX_FRAME_BYTES);
        let result = decode::<ServerMessage>(body.as_bytes());
        assert!(matches!(result, Err(FrameError::InvalidJson { .. })), "{result:?}");
    }
}

#[test]
fn an_unknown_field_is_refused_from_a_client_and_skipped_from_the_service() {
    // Below the recursion limit, an unknown field in a client message is
    // refused whatever it holds: the model denies unknown fields there.
    let body = format!(r#"{{"type":"get_apps","request":1,"unknown":{}}}"#, nested_arrays(100));
    let result = decode::<ClientMessage>(body.as_bytes());
    assert!(matches!(result, Err(FrameError::InvalidMessage { .. })), "{result:?}");
    // A server message keeps ignoring unknown fields: a newer service may
    // add some without breaking an older UI.
    let body = format!(
        r#"{{"type":"error","request":null,"error":{{"code":"internal","message":"m"}},"unknown":{}}}"#,
        nested_arrays(100)
    );
    assert_eq!(
        decode::<ServerMessage>(body.as_bytes()).unwrap(),
        ServerMessage::Error {
            request: None,
            error: IpcError { code: IpcErrorCode::Internal, message: "m".to_string() }
        }
    );
}

/// A valid `Decide` message as a JSON value, for altering.
fn decide_value() -> serde_json::Value {
    serde_json::to_value(ClientMessage::Decide {
        request: 7,
        command: DecisionCommand {
            seq: 41,
            nonce: "bm9uY2Utbm9uY2Utbm9uY2U".to_string(),
            policy_version: 3,
            subject: SubjectMatch {
                app: AppKey::from_path(r"C:\Tools\x.exe"),
                sha256: Some("a".repeat(64)),
                signer: Some("Contoso".to_string()),
                service: Some("Dnscache".to_string()),
            },
            capability: Capability::Net,
            decision: Decision::Deny,
            term: Term::Until { utc_ms: 1_796_515_200_000 },
        },
    })
    .unwrap()
}

fn get_events_value() -> serde_json::Value {
    serde_json::to_value(ClientMessage::GetEvents {
        request: 2,
        before_seq: Some(900),
        limit: 50,
        filter: EventFilter {
            capability: Some(Capability::ClipRead),
            app: Some(AppKey::from_path(r"C:\Tools\x.exe")),
            min_level: Some(RiskLevel::Attention),
            ..Default::default()
        },
    })
    .unwrap()
}

/// Adds `"extra": value` to the object at `path` (a list of keys).
fn with_extra(mut value: serde_json::Value, path: &[&str], extra: serde_json::Value) -> Vec<u8> {
    let mut target = &mut value;
    for key in path {
        target = target.get_mut(*key).expect("path exists");
    }
    target.as_object_mut().expect("an object").insert("extra".to_string(), extra);
    serde_json::to_vec(&value).unwrap()
}

#[test]
fn a_client_message_with_an_extra_field_is_refused_with_bad_frame() {
    let mut bodies: Vec<Vec<u8>> = vec![
        br#"{"type":"get_apps","request":1,"extra":true}"#.to_vec(),
        br#"{"type":"get_apps","request":1,"extra":null}"#.to_vec(),
        br#"{"extra":{},"type":"get_apps","request":1}"#.to_vec(),
        br#"{"type":"get_apps","Request":1,"request":1}"#.to_vec(), // another spelling
        br#"{"type":"hello","protocol":1,"challenge":"c","elevated":true}"#.to_vec(),
        br#"{"type":"revoke_rule","request":1,"rule":7,"policy_version":1,"force":true}"#.to_vec(),
    ];
    // In the message, in the command of a `Decide`, in its subject and in its
    // term (every term shape), in the filter of a `GetEvents`.
    bodies.push(with_extra(decide_value(), &[], serde_json::json!(1)));
    bodies.push(with_extra(decide_value(), &["command"], serde_json::json!("x")));
    bodies.push(with_extra(decide_value(), &["command", "subject"], serde_json::json!("x")));
    bodies.push(with_extra(decide_value(), &["command", "subject"], serde_json::json!(null)));
    for term in
        [Term::Forever, Term::UntilReboot { boot: r13_model::BootId("b".to_string()) }, Term::Until { utc_ms: 1 }]
    {
        let mut value = decide_value();
        value["command"]["term"] = serde_json::to_value(&term).unwrap();
        bodies.push(with_extra(value, &["command", "term"], serde_json::json!(true)));
    }
    bodies.push(with_extra(get_events_value(), &[], serde_json::json!(false)));
    bodies.push(with_extra(get_events_value(), &["filter"], serde_json::json!(0)));
    for body in &bodies {
        for result in [decode::<ClientMessage>(body), decode_client_message(body)] {
            let error = result.expect_err(&String::from_utf8_lossy(body));
            assert!(matches!(error, FrameError::InvalidMessage { .. }), "{error:?}");
            assert_eq!(error.ipc_code(), IpcErrorCode::BadFrame);
        }
    }
    // Without the extra field the same messages are accepted, so the field
    // is what was refused.
    for value in [decide_value(), get_events_value()] {
        let body = serde_json::to_vec(&value).unwrap();
        assert!(decode_client_message(&body).is_ok());
    }
    for term in
        [Term::Forever, Term::UntilReboot { boot: r13_model::BootId("b".to_string()) }, Term::Until { utc_ms: 1 }]
    {
        let mut value = decide_value();
        value["command"]["term"] = serde_json::to_value(&term).unwrap();
        assert!(decode_client_message(&serde_json::to_vec(&value).unwrap()).is_ok(), "{term:?}");
    }
}

#[test]
fn the_positional_array_form_is_refused_with_bad_frame_at_any_depth() {
    let top_level: [&[u8]; 4] =
        [br#"["get_apps",1]"#, br#"["hello",1,"c"]"#, br#"[{"type":"get_apps","request":1}]"#, b" \n[\"get_rules\",1]"];
    for body in top_level {
        for result in [decode::<ClientMessage>(body), decode_client_message(body)] {
            let error = result.expect_err("a positional message");
            assert!(matches!(error, FrameError::InvalidMessage { .. }), "{error:?}");
            assert_eq!(error.ipc_code(), IpcErrorCode::BadFrame);
        }
    }

    // Nested: serde alone reads a struct from an array. `decode` lets it
    // through; `decode_client_message` refuses it.
    let mut positional_command = decide_value();
    let command = positional_command["command"].clone();
    positional_command["command"] = serde_json::json!([
        command["seq"],
        command["nonce"],
        command["policy_version"],
        command["subject"],
        command["capability"],
        command["decision"],
        command["term"]
    ]);
    let mut positional_subject = decide_value();
    let subject = positional_subject["command"]["subject"].clone();
    positional_subject["command"]["subject"] =
        serde_json::json!([subject["app"], subject["sha256"], subject["signer"], subject["service"]]);
    let mut positional_filter = get_events_value();
    let filter = positional_filter["filter"].clone();
    positional_filter["filter"] = serde_json::json!([filter["capability"], filter["app"], filter["min_level"]]);
    for (value, honest) in [
        (positional_command, decide_value()),
        (positional_subject, decide_value()),
        (positional_filter, get_events_value()),
    ] {
        let body = serde_json::to_vec(&value).unwrap();
        let generic = decode::<ClientMessage>(&body).expect("serde reads the positional form");
        assert_eq!(serde_json::to_value(&generic).unwrap(), honest);
        let error = decode_client_message(&body).expect_err("one encoding only");
        assert!(matches!(&error, FrameError::InvalidMessage { reason } if reason == NO_ARRAYS), "{error:?}");
        assert_eq!(error.ipc_code(), IpcErrorCode::BadFrame);
    }
}

#[test]
fn a_non_object_body_is_refused_with_bad_frame() {
    let bodies: [&[u8]; 9] = [
        b"null",
        b"true",
        b"42",
        b"-0.5",
        br#""get_apps""#,
        b"[]",
        b"   ",
        b"\xef\xbb\xbf{\"type\":\"get_apps\",\"request\":1}",
        b"get_apps",
    ];
    for body in bodies {
        let error = decode_client_message(body).expect_err("not an object");
        assert!(matches!(error, FrameError::InvalidMessage { .. }), "{:?} -> {error:?}", String::from_utf8_lossy(body));
        assert_eq!(error.ipc_code(), IpcErrorCode::BadFrame);
    }
}

#[test]
fn brackets_inside_strings_are_not_arrays() {
    let body = br#"{"type":"hello","protocol":1,"challenge":"[x] \"[\" \\[ \u005b"}"#;
    assert_eq!(
        decode_client_message(body).unwrap(),
        ClientMessage::Hello { protocol: 1, challenge: "[x] \"[\" \\[ [".to_string() }
    );
    assert!(!has_array_outside_strings(br#""\\" "#));
    assert!(has_array_outside_strings(br#""\\" ["#));
    assert!(!has_array_outside_strings(br#""\"[" "#));
    assert!(has_array_outside_strings("\"\u{44f}\"[".as_bytes()));
}

#[test]
fn no_client_message_has_a_sequence_field() {
    // Every variant, with every optional field set: if the model ever adds
    // a list to a client message, `decode_client_message` would refuse it,
    // and this test says so first.
    let all = [
        hello(),
        ClientMessage::GetStatus { request: 1, challenge: "c".to_string() },
        serde_json::from_value(get_events_value()).unwrap(),
        ClientMessage::GetActivity { request: 1, from_utc_ms: 0, to_utc_ms: 60_000, bucket_ms: 60_000, category: None },
        ClientMessage::GetApps { request: 1 },
        ClientMessage::GetRules { request: 1, after: Some(RuleId(1)), limit: 1 },
        ClientMessage::GetSessions { request: 1 },
        serde_json::from_value(decide_value()).unwrap(),
        ClientMessage::RevokeRule { request: 1, rule: RuleId(1), policy_version: 1 },
    ];
    let mut names = HashSet::new();
    for message in &all {
        let body = serde_json::to_vec(message).unwrap();
        assert!(!has_array_outside_strings(&body), "{message:?}");
        assert_eq!(decode_client_message(&body).unwrap(), *message);
        names.insert(serde_json::to_value(message).unwrap()["type"].clone().to_string());
        // Exhaustive: a new message type does not compile until listed above.
        match message {
            ClientMessage::Hello { .. }
            | ClientMessage::GetStatus { .. }
            | ClientMessage::GetEvents { .. }
            | ClientMessage::GetActivity { .. }
            | ClientMessage::GetApps { .. }
            | ClientMessage::GetRules { .. }
            | ClientMessage::GetSessions { .. }
            | ClientMessage::Decide { .. }
            | ClientMessage::RevokeRule { .. } => {}
        }
    }
    assert_eq!(names.len(), all.len(), "every variant once");
    // Every term shape, too.
    for term in
        [Term::Forever, Term::UntilReboot { boot: r13_model::BootId("b".to_string()) }, Term::Until { utc_ms: 1 }]
    {
        let mut value = decide_value();
        value["command"]["term"] = serde_json::to_value(&term).unwrap();
        let body = serde_json::to_vec(&value).unwrap();
        assert!(!has_array_outside_strings(&body));
        assert!(decode_client_message(&body).is_ok());
    }
}

#[test]
fn parser_messages_in_errors_are_bounded() {
    let body = format!(r#"{{"type":"{}"}}"#, "x".repeat(MAX_FRAME_BYTES / 2));
    let Err(FrameError::InvalidMessage { reason }) = decode::<ClientMessage>(body.as_bytes()) else {
        panic!("an unknown type must be refused");
    };
    assert!(reason.chars().count() <= crate::MAX_REASON_CHARS + 3);
    assert!(!reason.chars().any(char::is_control));
}

// ------------------------------------------------------ blocking helpers

/// A reader that returns at most `step` bytes per call and an
/// `Interrupted` error before every successful read.
struct Trickle<'a> {
    data: &'a [u8],
    step: usize,
    interrupt_next: bool,
}

impl Read for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if std::mem::replace(&mut self.interrupt_next, false) {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        self.interrupt_next = true;
        let count = self.step.min(buf.len()).min(self.data.len());
        let (head, rest) = self.data.split_at(count);
        buf[..count].copy_from_slice(head);
        self.data = rest;
        Ok(count)
    }
}

#[test]
fn write_then_read_messages_over_a_stream() {
    let sent = messages();
    let mut pipe = Vec::new();
    for message in &sent {
        write_message(&mut pipe, message).unwrap();
    }
    let mut reader = pipe.as_slice();
    let mut received = Vec::new();
    while let Some(message) = read_message::<_, ClientMessage>(&mut reader).unwrap() {
        received.push(message);
    }
    assert_eq!(received, sent);
    // The end of the stream stays a clean end.
    assert!(read_message::<_, ClientMessage>(&mut reader).unwrap().is_none());
}

#[test]
fn read_message_copes_with_short_and_interrupted_reads() {
    let sent = messages();
    let pipe: Vec<u8> = sent.iter().flat_map(|message| encode(message).unwrap()).collect();
    for step in [1, 2, 3, 5, 4096] {
        let mut reader = Trickle { data: &pipe, step, interrupt_next: true };
        let mut received = Vec::new();
        while let Some(message) = read_message::<_, ClientMessage>(&mut reader).unwrap() {
            received.push(message);
        }
        assert_eq!(received, sent, "step {step}");
    }
}

#[test]
fn read_frame_distinguishes_clean_end_from_truncation() {
    let frame = encode(&hello()).unwrap();
    let body_len = frame.len() - 4;
    assert!(read_frame(&mut io::empty()).unwrap().is_none());
    for end in 1..frame.len() {
        let expected = if end < 4 { (FramePart::Prefix, end, 4) } else { (FramePart::Body, end - 4, body_len) };
        match read_frame(&mut &frame[..end]) {
            Err(FrameError::Truncated { part, got, expected: wanted }) => {
                assert_eq!((part, got, wanted), expected, "stream cut at {end}");
            }
            other => panic!("truncation expected at {end}, got {other:?}"),
        }
    }
    assert_eq!(read_frame(&mut frame.as_slice()).unwrap().as_deref(), Some(&frame[4..]));
}

/// A reader that panics if anything is read after the first `allowed` bytes.
struct Guarded<'a> {
    data: &'a [u8],
    allowed: usize,
}

impl Read for Guarded<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        assert!(self.allowed > 0, "the body of a refused frame was read");
        let count = buf.len().min(self.allowed).min(self.data.len());
        buf[..count].copy_from_slice(&self.data[..count]);
        self.data = &self.data[count..];
        self.allowed -= count;
        Ok(count)
    }
}

#[test]
fn read_frame_rejects_bad_lengths_before_reading_the_body() {
    let mut oversize = ((MAX_FRAME_BYTES + 1) as u32).to_le_bytes().to_vec();
    oversize.extend_from_slice(&[b'x'; 64]);
    let mut reader = Guarded { data: &oversize, allowed: 4 };
    assert!(matches!(read_frame(&mut reader), Err(FrameError::FrameTooLarge { .. })));

    let zero = [0_u8, 0, 0, 0, b'x'];
    let mut reader = Guarded { data: &zero, allowed: 4 };
    assert!(matches!(read_frame(&mut reader), Err(FrameError::EmptyFrame)));

    // The largest frame is read.
    let largest = raw_frame(&vec![b'1'; MAX_FRAME_BYTES]);
    assert_eq!(read_frame(&mut largest.as_slice()).unwrap().map(|body| body.len()), Some(MAX_FRAME_BYTES));
}

#[test]
fn read_message_reports_undecodable_bodies() {
    let frame = raw_frame(br#"{"type":"run_command","cmd":"calc"}"#);
    assert!(matches!(read_message::<_, ClientMessage>(&mut frame.as_slice()), Err(FrameError::InvalidMessage { .. })));
}

struct FailingPipe;

impl Read for FailingPipe {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from(io::ErrorKind::BrokenPipe))
    }
}

impl Write for FailingPipe {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::from(io::ErrorKind::BrokenPipe))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn io_failures_are_passed_on_with_their_source() {
    let read = read_frame(&mut FailingPipe).unwrap_err();
    assert!(matches!(&read, FrameError::Io(error) if error.kind() == io::ErrorKind::BrokenPipe));
    assert!(std::error::Error::source(&read).is_some());
    assert_eq!(read.ipc_code(), IpcErrorCode::Internal);

    let write = write_message(&mut FailingPipe, &hello()).unwrap_err();
    assert!(matches!(write, FrameError::Io(_)));
}

#[test]
fn write_message_writes_nothing_when_the_message_does_not_fit() {
    let mut pipe = Vec::new();
    let result = write_message(&mut pipe, &"a".repeat(MAX_FRAME_BYTES));
    assert!(matches!(result, Err(FrameError::MessageTooLarge { .. })));
    assert!(pipe.is_empty());
}

#[test]
fn every_error_has_a_message_and_a_code() {
    let errors = [
        (FrameError::EmptyFrame, IpcErrorCode::BadFrame),
        (FrameError::FrameTooLarge { declared: 2, limit: 1 }, IpcErrorCode::BadFrame),
        (FrameError::Truncated { part: FramePart::Prefix, got: 1, expected: 4 }, IpcErrorCode::BadFrame),
        (FrameError::InvalidUtf8 { valid_up_to: 0 }, IpcErrorCode::BadFrame),
        (FrameError::InvalidJson { line: 1, column: 1, reason: "x".to_string() }, IpcErrorCode::BadFrame),
        (FrameError::InvalidMessage { reason: "x".to_string() }, IpcErrorCode::BadFrame),
        (FrameError::MessageTooLarge { limit: 1 }, IpcErrorCode::Internal),
        (FrameError::NotSerializable { reason: "x".to_string() }, IpcErrorCode::Internal),
        (FrameError::Backlog { buffered: 1 }, IpcErrorCode::Internal),
        (FrameError::Io(io::Error::from(io::ErrorKind::BrokenPipe)), IpcErrorCode::Internal),
    ];
    for (error, code) in errors {
        assert_eq!(error.ipc_code(), code, "{error}");
        assert!(!error.to_string().is_empty());
    }
}
