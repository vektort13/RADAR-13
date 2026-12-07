//! End-to-end tests of the pipe: a real server and a real client in this process.
//!
//! Every test uses its own random pipe name. Results that cross threads are
//! collected with a bounded wait, so a regression fails the test instead of
//! hanging it.

use std::io::{ErrorKind, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_NO_TOKEN, HANDLE, INVALID_HANDLE_VALUE, LUID,
};
use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows::Win32::Security::{
    AdjustTokenPrivileges, CreateRestrictedToken, GetTokenInformation, ImpersonateLoggedOnUser, LUA_TOKEN,
    LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, PSID, RevertToSelf, SE_PRIVILEGE_ENABLED, SID_AND_ATTRIBUTES,
    SetTokenInformation, TOKEN_ALL_ACCESS, TOKEN_GROUPS, TOKEN_LINKED_TOKEN, TOKEN_MANDATORY_LABEL, TOKEN_PRIVILEGES,
    TOKEN_PRIVILEGES_ATTRIBUTES, TOKEN_QUERY, TokenGroups, TokenIntegrityLevel, TokenLinkedToken,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_ANONYMOUS,
    SECURITY_SQOS_PRESENT,
};
use windows::Win32::System::Pipes::{
    CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::SystemServices::{SE_GROUP_INTEGRITY, SE_GROUP_USE_FOR_DENY_ONLY};
use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken};
use windows::core::PCWSTR;

use super::client::{PipeClient, ServerExpectation, ServerRejected};
use super::server::{PipeConnection, PipeServer};
use super::testing::{same_user_policy, unique_name};
use super::{MAX_SEND_BYTES, PIPE_BUFFER_BYTES, PipePolicy};
use crate::error::WinError;
use crate::handle::{LocalMem, OwnedHandle};
use crate::security::{GENERIC_READ, GENERIC_WRITE, SID_BUILTIN_ADMINISTRATORS, SID_LOCAL_SYSTEM};
use crate::token::TokenInfo;
use crate::util::to_wide;

/// Upper bound for anything a test waits for. Generous: it is only reached when something is broken.
const PATIENCE: Duration = Duration::from_secs(20);

/// Time allowed for a client to find its server.
const CONNECT: Duration = Duration::from_secs(10);

/// A short I/O timeout for tests that exercise expiry.
const SHORT: Duration = Duration::from_millis(100);

fn wait<T>(receiver: &Receiver<T>, what: &str) -> T {
    receiver.recv_timeout(PATIENCE).unwrap_or_else(|_| panic!("timed out waiting for {what}"))
}

/// Starts a server and returns it with one connected pair.
fn connected_pair() -> (Arc<PipeServer>, PipeConnection, PipeClient) {
    let name = unique_name();
    let server = Arc::new(PipeServer::create(&name, &same_user_policy()).unwrap());
    // The client can complete its open against the listening instance before
    // `accept` is called, so no second thread is needed.
    let client = PipeClient::connect(&name, CONNECT).unwrap();
    let connection = server.accept().unwrap();
    (server, connection, client)
}

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn types_can_cross_threads() {
    assert_send_sync::<PipeServer>();
    assert_send_sync::<PipeConnection>();
    assert_send_sync::<PipeClient>();
    assert_send_sync::<super::PipeCanceller>();
    assert_send_sync::<super::server::PipeShutdown>();
}

#[test]
fn round_trip_with_a_server_thread() {
    let name = unique_name();
    let server = Arc::new(PipeServer::create(&name, &same_user_policy()).unwrap());
    assert_eq!(server.name(), name);
    let (sender, receiver) = channel();
    let acceptor = Arc::clone(&server);
    let worker = thread::spawn(move || {
        let mut connection = acceptor.accept().unwrap();
        let mut request = [0u8; 5];
        connection.read_exact(&mut request).unwrap();
        connection.write_all(b"world").unwrap();
        connection.flush().unwrap();
        sender.send((request, connection.client().unwrap())).unwrap();
        // Keep the connection until the client has read the reply.
        connection
    });

    let mut client = PipeClient::connect(&name, CONNECT).unwrap();
    client.write_all(b"hello").unwrap();
    let mut reply = [0u8; 5];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"world");

    let (request, seen) = wait(&receiver, "the server thread");
    assert_eq!(&request, b"hello");

    // The server identified us: our token, our process instance, our image.
    let own_token = TokenInfo::current_process().unwrap();
    let own_process = crate::process::query(std::process::id()).unwrap();
    assert_eq!(seen.token, own_token);
    assert_eq!(seen.process, own_process.key);
    assert!(seen.process.is_exact());
    assert_eq!(Some(seen.image.clone()), own_process.image);
    assert_eq!(seen.pipe_session, own_token.session);
    assert_eq!(seen.process_user_sid.as_deref(), Some(own_token.user_sid.as_str()));
    assert!(seen.process_predates_connection);
    assert!(seen.process_matches_token());
    assert_eq!(seen.to_actor(), own_token.to_actor());

    let connection = worker.join().unwrap();
    assert_eq!(server.connections(), 1);
    // Identification is cached: a second call gives the same facts.
    assert_eq!(connection.client().unwrap(), seen);
    drop(connection);
    assert_eq!(server.connections(), 0);
}

#[test]
fn client_sees_its_server_and_checks_the_owner() {
    let (_server, _connection, client) = connected_pair();
    let info = client.server().unwrap();
    let own_process = crate::process::query(std::process::id()).unwrap();
    assert_eq!(info.process, own_process.key);
    assert_eq!(info.image, own_process.image);
    // Without an explicit owner in the descriptor the pipe is owned by the
    // creator's default owner: the user, or Administrators when elevated.
    let user = TokenInfo::current_process().unwrap().user_sid;
    assert!(info.owner_sid == user || info.owner_sid == SID_BUILTIN_ADMINISTRATORS, "{}", info.owner_sid);
    assert_eq!(client.server().unwrap(), info);

    // Right expectation: accepted, with and without the image requirement.
    let right = ServerExpectation { allowed_owner_sids: vec![info.owner_sid.clone()], expected_image: None };
    assert_eq!(client.verify_server(&right), Ok(info.clone()));
    let own_image = own_process.image.clone().unwrap();
    assert_eq!(client.verify_server(&right.clone().with_image(&own_image)), Ok(info.clone()));

    // Wrong owner: rejected, and the rejection names the real owner.
    let wrong_owner =
        ServerExpectation { allowed_owner_sids: vec![SID_LOCAL_SYSTEM.to_string()], expected_image: None };
    assert_eq!(
        client.verify_server(&wrong_owner),
        Err(ServerRejected::OwnerNotAllowed { owner_sid: info.owner_sid.clone() })
    );
    let nobody = ServerExpectation { allowed_owner_sids: Vec::new(), expected_image: None };
    assert!(matches!(client.verify_server(&nobody), Err(ServerRejected::OwnerNotAllowed { .. })));
    // Right owner, wrong image: rejected.
    let wrong_image = right.with_image(r"C:\Windows\System32\services.exe");
    assert_eq!(client.verify_server(&wrong_image), Err(ServerRejected::ImageMismatch { actual: own_image }));
}

#[test]
fn a_taken_name_cannot_be_created_again() {
    let name = unique_name();
    let policy = same_user_policy();
    let first = PipeServer::create(&name, &policy).unwrap();
    // Somebody already owns the name: creation must fail, not join.
    assert_eq!(PipeServer::create(&name, &policy).unwrap_err(), WinError::PipeNameTaken);
    assert_eq!(
        PipeServer::create(&name, &PipePolicy::from_sddl("D:P(A;;GA;;;WD)")).unwrap_err(),
        WinError::PipeNameTaken
    );
    // The original server is unaffected.
    let client = PipeClient::connect(&name, CONNECT).unwrap();
    let connection = first.accept().unwrap();
    drop((client, connection));
    // Once the owner is gone the name is free again.
    drop(first);
    assert!(PipeClient::connect(&name, Duration::ZERO).unwrap_err().is_win32(ERROR_FILE_NOT_FOUND));
    drop(PipeServer::create(&name, &policy).unwrap());
}

#[test]
fn a_squatter_that_holds_the_name_first_is_detected() {
    let name = unique_name();
    let wide = to_wide(&name).unwrap();
    // A foreign process would do exactly this before the service starts.
    // SAFETY: `wide` is NUL-terminated and outlives the call; default security.
    let raw = unsafe {
        CreateNamedPipeW(
            PCWSTR(wide.as_ptr()),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            255,
            4096,
            4096,
            0,
            None,
        )
    };
    // SAFETY: a successful CreateNamedPipeW returns a handle we own.
    let squatter = unsafe { OwnedHandle::from_raw(raw) }.expect("squatter pipe");
    assert_eq!(PipeServer::create(&name, &same_user_policy()).unwrap_err(), WinError::PipeNameTaken);
    drop(squatter);
    drop(PipeServer::create(&name, &same_user_policy()).unwrap());
}

#[test]
fn invalid_names_and_descriptors_are_refused_before_anything_is_created() {
    let policy = same_user_policy();
    for bad in [r"\\server\pipe\x", r"\\.\pipe\", "x", r"\\.\pipe\a\b"] {
        assert!(matches!(PipeServer::create(bad, &policy), Err(WinError::InvalidArgument { .. })), "{bad}");
    }
    let name = unique_name();
    assert!(matches!(PipeServer::create(&name, &PipePolicy::from_sddl("not sddl")), Err(WinError::Api { .. })));
    // The failed attempt left no pipe behind.
    assert!(PipeClient::connect(&name, Duration::ZERO).unwrap_err().is_win32(ERROR_FILE_NOT_FOUND));
}

#[test]
fn one_mebibyte_in_each_direction() {
    let (_server, connection, client) = connected_pair();
    let payload: Vec<u8> = (0..(1usize << 20)).map(|index| (index.wrapping_mul(31) >> 3) as u8).collect();

    // Client -> server. The writer blocks whenever the 64 KiB buffer is full,
    // so reader and writer must run concurrently.
    let (sender, receiver) = channel();
    let expected = payload.clone();
    let reader = thread::spawn(move || {
        let mut connection = connection;
        let mut received = vec![0u8; expected.len()];
        connection.read_exact(&mut received).unwrap();
        sender.send(received == expected).unwrap();
        connection
    });
    (&client).write_all(&payload).unwrap();
    assert!(wait(&receiver, "the server to read 1 MiB"));
    let connection = reader.join().unwrap();

    // Server -> client.
    let (sender, receiver) = channel();
    let to_send = payload.clone();
    let writer = thread::spawn(move || {
        let mut connection = connection;
        sender.send(connection.write_all(&to_send).is_ok()).unwrap();
        connection
    });
    let mut received = vec![0u8; payload.len()];
    (&client).read_exact(&mut received).unwrap();
    assert!(received == payload);
    assert!(wait(&receiver, "the server to write 1 MiB"));
    drop(writer.join().unwrap());
}

#[test]
fn a_single_read_or_write_is_chunked() {
    let (_server, connection, client) = connected_pair();
    // One write call takes at most one buffer's worth.
    let big = vec![0xA5u8; 3 * PIPE_BUFFER_BYTES as usize];
    let written = (&client).write(&big).unwrap();
    assert_eq!(written, PIPE_BUFFER_BYTES as usize);
    let mut sink = vec![0u8; 4 * PIPE_BUFFER_BYTES as usize];
    let read = (&connection).read(&mut sink).unwrap();
    assert!(read > 0 && read <= PIPE_BUFFER_BYTES as usize);
    assert!(sink[..read].iter().all(|&byte| byte == 0xA5));
    // Empty buffers do nothing and do not block.
    assert_eq!((&client).write(&[]).unwrap(), 0);
    assert_eq!((&connection).read(&mut []).unwrap(), 0);
}

#[test]
fn closing_the_client_unblocks_the_server() {
    let (_server, connection, client) = connected_pair();
    let (sender, receiver) = channel();
    let (started_sender, started) = channel();
    let reader = thread::spawn(move || {
        let mut connection = connection;
        started_sender.send(()).unwrap();
        let mut buffer = [0u8; 16];
        sender.send(connection.read(&mut buffer).map_err(|error| error.kind())).unwrap();
    });
    wait(&started, "the reader to start");
    drop(client);
    // End of stream, not an error.
    assert_eq!(wait(&receiver, "the server read to end"), Ok(0));
    reader.join().unwrap();
}

#[test]
fn closing_the_server_side_unblocks_the_client() {
    let (_server, connection, client) = connected_pair();
    let (sender, receiver) = channel();
    let (started_sender, started) = channel();
    let reader = thread::spawn(move || {
        let mut client = client;
        started_sender.send(()).unwrap();
        let mut buffer = [0u8; 16];
        let read = client.read(&mut buffer).map_err(|error| error.kind());
        // With the server gone, writing fails as a broken pipe.
        let write = client.write(b"x").map_err(|error| error.kind());
        sender.send((read, write)).unwrap();
    });
    wait(&started, "the reader to start");
    drop(connection);
    let (read, write) = wait(&receiver, "the client read to end");
    assert_eq!(read, Ok(0));
    assert_eq!(write, Err(ErrorKind::BrokenPipe));
    reader.join().unwrap();
}

#[test]
fn data_written_before_close_is_still_delivered() {
    let (_server, mut connection, mut client) = connected_pair();
    connection.write_all(b"last words").unwrap();
    drop(connection);
    let mut received = Vec::new();
    client.read_to_end(&mut received).unwrap();
    assert_eq!(received, b"last words");
}

#[test]
fn disconnect_drops_the_client_at_once() {
    let (_server, mut connection, mut client) = connected_pair();
    connection.write_all(b"unread").unwrap();
    connection.disconnect().unwrap();
    // Unlike a plain close, disconnect discards what the client has not read.
    let mut buffer = [0u8; 16];
    assert_eq!(client.read(&mut buffer).unwrap(), 0);
    assert_eq!(client.write(b"x").unwrap_err().kind(), ErrorKind::BrokenPipe);
    // The server end reports end of stream too.
    assert_eq!(connection.read(&mut buffer).unwrap(), 0);
}

#[test]
fn accept_can_be_cancelled_from_another_thread() {
    let name = unique_name();
    let server = Arc::new(PipeServer::create(&name, &same_user_policy()).unwrap());
    let (sender, receiver) = channel();
    let acceptor = Arc::clone(&server);
    let worker = thread::spawn(move || {
        sender.send(acceptor.accept().map(|_| ())).unwrap();
    });
    let shutdown = server.shutdown_handle();
    shutdown.shutdown();
    assert_eq!(wait(&receiver, "accept to be cancelled"), Err(WinError::Cancelled));
    worker.join().unwrap();
    // Shutdown is permanent and idempotent.
    shutdown.shutdown();
    server.shutdown();
    assert_eq!(server.accept().map(|_| ()), Err(WinError::Cancelled));
    // The handle may outlive the server.
    drop(server);
    shutdown.shutdown();
}

#[test]
fn accept_blocked_in_the_kernel_is_cancelled() {
    // Make sure the accepting thread is really inside ConnectNamedPipe: let
    // it accept one client first, then block on the next accept.
    let name = unique_name();
    let server = Arc::new(PipeServer::create(&name, &same_user_policy()).unwrap());
    let (sender, receiver) = channel();
    let acceptor = Arc::clone(&server);
    let worker = thread::spawn(move || {
        let first = acceptor.accept().map(|_| ());
        sender.send(first).unwrap();
        sender.send(acceptor.accept().map(|_| ())).unwrap();
    });
    let client = PipeClient::connect(&name, CONNECT).unwrap();
    assert_eq!(wait(&receiver, "the first accept"), Ok(()));
    drop(client);
    server.shutdown();
    assert_eq!(wait(&receiver, "the second accept to be cancelled"), Err(WinError::Cancelled));
    worker.join().unwrap();
}

#[test]
fn a_silent_client_cannot_pin_a_reader() {
    let (_server, mut connection, mut client) = connected_pair();
    assert_eq!(connection.read_timeout(), None);
    connection.set_read_timeout(Some(SHORT));
    assert_eq!(connection.read_timeout(), Some(SHORT));
    let mut buffer = [0u8; 8];
    assert_eq!(connection.read(&mut buffer).unwrap_err().kind(), ErrorKind::TimedOut);
    assert_eq!(connection.read(&mut buffer).unwrap_err().kind(), ErrorKind::TimedOut);
    // The connection survives a read timeout and loses nothing.
    client.write_all(b"late").unwrap();
    connection.set_read_timeout(Some(PATIENCE));
    assert_eq!(connection.read(&mut buffer).unwrap(), 4);
    assert_eq!(&buffer[..4], b"late");
    // Zero is treated as the shortest timeout, not as "forever".
    connection.set_read_timeout(Some(Duration::ZERO));
    assert_eq!(connection.read_timeout(), Some(Duration::from_millis(1)));
    assert_eq!(connection.read(&mut buffer).unwrap_err().kind(), ErrorKind::TimedOut);
    // The same on the client side.
    client.set_read_timeout(Some(SHORT));
    assert_eq!(client.read(&mut buffer).unwrap_err().kind(), ErrorKind::TimedOut);
}

#[test]
fn a_client_that_never_reads_cannot_pin_a_writer() {
    let (_server, mut connection, client) = connected_pair();
    assert_eq!(connection.write_timeout(), None);
    connection.set_write_timeout(Some(SHORT));
    // Four buffers' worth: the first chunk fits the pipe buffer, a later one cannot.
    let flood = vec![0u8; 4 * PIPE_BUFFER_BYTES as usize];
    assert_eq!(connection.write_all(&flood).unwrap_err().kind(), ErrorKind::TimedOut);
    drop(client);
}

#[test]
fn cancel_aborts_a_blocked_read_and_everything_after_it() {
    let (_server, connection, client) = connected_pair();
    let connection = Arc::new(connection);
    let canceller = connection.canceller();
    let (sender, receiver) = channel();
    let (started_sender, started) = channel();
    let reading = Arc::clone(&connection);
    let reader = thread::spawn(move || {
        started_sender.send(()).unwrap();
        let mut buffer = [0u8; 8];
        sender.send((&*reading).read(&mut buffer).map_err(|error| error.kind())).unwrap();
    });
    wait(&started, "the reader to start");
    canceller.cancel();
    assert_eq!(wait(&receiver, "the read to be cancelled"), Err(ErrorKind::ConnectionAborted));
    reader.join().unwrap();
    // Cancellation is permanent for this end, for reads and writes alike.
    let mut buffer = [0u8; 8];
    assert_eq!((&*connection).read(&mut buffer).unwrap_err().kind(), ErrorKind::ConnectionAborted);
    assert_eq!((&*connection).write(b"x").unwrap_err().kind(), ErrorKind::ConnectionAborted);
    // The other end is unaffected until the cancelled end is closed.
    client.set_read_timeout(Some(SHORT));
    assert_eq!((&client).read(&mut buffer).unwrap_err().kind(), ErrorKind::TimedOut);
    // A canceller may outlive its pipe end.
    drop(connection);
    canceller.cancel();
    assert_eq!((&client).read(&mut buffer).unwrap(), 0);
}

#[test]
fn the_client_can_cancel_too() {
    let (_server, _connection, mut client) = connected_pair();
    client.canceller().cancel();
    let mut buffer = [0u8; 8];
    assert_eq!(client.read(&mut buffer).unwrap_err().kind(), ErrorKind::ConnectionAborted);
}

#[test]
fn connections_are_bounded_and_overflow_clients_wait() {
    let name = unique_name();
    // Two instances: one listener, one connection.
    let policy = same_user_policy().with_max_instances(2).unwrap();
    let server = Arc::new(PipeServer::create(&name, &policy).unwrap());

    let first_client = PipeClient::connect(&name, CONNECT).unwrap();
    let first = server.accept().unwrap();
    assert_eq!(server.connections(), 1);

    // The second client completes its open against the listening instance…
    let mut second_client = PipeClient::connect(&name, CONNECT).unwrap();
    // …and a third finds every instance busy.
    assert_eq!(PipeClient::connect(&name, Duration::ZERO).unwrap_err(), WinError::TimedOut { api: "WaitNamedPipeW" });
    assert_eq!(PipeClient::connect(&name, SHORT).unwrap_err(), WinError::TimedOut { api: "WaitNamedPipeW" });

    // accept() must not hand out the second connection while the first is
    // alive. No clock is involved: the acceptor reports whether the slot had
    // been released by the time accept returned.
    let released = Arc::new(AtomicBool::new(false));
    let (sender, receiver) = channel();
    let (started_sender, started) = channel();
    let acceptor = Arc::clone(&server);
    let flag = Arc::clone(&released);
    let worker = thread::spawn(move || {
        started_sender.send(()).unwrap();
        let mut connection = acceptor.accept().unwrap();
        let slot_was_released_first = flag.load(Ordering::SeqCst);
        connection.write_all(b"served").unwrap();
        sender.send(slot_was_released_first).unwrap();
        connection
    });
    wait(&started, "the acceptor to start");
    // Meanwhile every instance is still busy for newcomers.
    assert_eq!(PipeClient::connect(&name, Duration::ZERO).unwrap_err(), WinError::TimedOut { api: "WaitNamedPipeW" });
    assert_eq!(server.connections(), 1);

    // Freeing the slot lets the waiting client be served, and not before.
    released.store(true, Ordering::SeqCst);
    drop(first);
    assert!(wait(&receiver, "the second connection"), "accept returned although the only slot was taken");
    let mut reply = [0u8; 6];
    second_client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"served");
    assert_eq!(server.connections(), 1);
    drop(worker.join().unwrap());
    assert_eq!(server.connections(), 0);
    drop(first_client);
}

#[test]
fn a_client_that_left_before_accept_does_not_block_the_next_one() {
    let name = unique_name();
    let server = Arc::new(PipeServer::create(&name, &same_user_policy()).unwrap());
    // Connect and leave before the server ever calls accept.
    drop(PipeClient::connect(&name, CONNECT).unwrap());

    let (sender, receiver) = channel();
    let acceptor = Arc::clone(&server);
    let worker = thread::spawn(move || {
        let mut connection = acceptor.accept().unwrap();
        let mut buffer = [0u8; 2];
        connection.read_exact(&mut buffer).unwrap();
        sender.send(buffer).unwrap();
    });
    // The stale instance must be recycled for this client to get in.
    let mut client = PipeClient::connect(&name, CONNECT).unwrap();
    client.write_all(b"ok").unwrap();
    assert_eq!(&wait(&receiver, "the real client to be served"), b"ok");
    worker.join().unwrap();
}

#[test]
fn many_sequential_connections_do_not_leak_slots_or_lose_the_name() {
    let name = unique_name();
    let server = PipeServer::create(&name, &same_user_policy().with_max_instances(2).unwrap()).unwrap();
    for round in 0u8..50 {
        let mut client = PipeClient::connect(&name, CONNECT).unwrap();
        let mut connection = server.accept().unwrap();
        client.write_all(&[round]).unwrap();
        let mut byte = [0u8; 1];
        connection.read_exact(&mut byte).unwrap();
        assert_eq!(byte[0], round);
    }
    assert_eq!(server.connections(), 0);
    // The name stayed ours the whole time.
    assert_eq!(PipeServer::create(&name, &same_user_policy()).unwrap_err(), WinError::PipeNameTaken);
}

// ---------------------------------------------------------------------------
// Tests of the real policies. They need an elevated token (to own the pipe as
// Administrators) from an interactive logon (to hold the INTERACTIVE group).
// ---------------------------------------------------------------------------

/// The identity this user has without elevation, made inside the test
/// process and impersonated by the calling thread until the value is dropped.
///
/// The token is built the way the system builds the limited half of a split
/// administrator logon: `CreateRestrictedToken(LUA_TOKEN)` makes
/// `BUILTIN\Administrators` deny-only (without the owner attribute), removes
/// the administrative privileges and clears the elevation flag; the integrity
/// level is then lowered to medium. [`limited_identity_matches_the_real_limited_token`]
/// compares the result with the logon's real limited token.
///
/// It is still not a second process: the test thread impersonates, the
/// process token stays elevated.
struct LimitedIdentity {
    _token: OwnedHandle,
}

/// Opens the test process's own token with every right.
fn own_token_all_access() -> OwnedHandle {
    let mut process_token = HANDLE::default();
    // SAFETY: the pseudo-handle is always valid; the out pointer is valid for writes.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut process_token) }.unwrap();
    // SAFETY: OpenProcessToken succeeded, so the handle is ours.
    unsafe { OwnedHandle::from_raw(process_token) }.unwrap()
}

/// A string SID converted to binary form in a `LocalAlloc` block.
fn sid_from_string(sid: &str) -> LocalMem {
    let wide = to_wide(sid).unwrap();
    let mut binary = PSID::default();
    // SAFETY: `wide` is NUL-terminated; on success the SID is a LocalAlloc block.
    unsafe { ConvertStringSidToSidW(PCWSTR(wide.as_ptr()), &mut binary) }.unwrap();
    // SAFETY: the block was just allocated for us by the system.
    unsafe { LocalMem::from_raw(binary.0) }.unwrap()
}

/// Builds the limited token described at [`LimitedIdentity`].
fn limited_token() -> OwnedHandle {
    let elevated = own_token_all_access();
    let mut filtered = HANDLE::default();
    // SAFETY: the token handle is valid and the out pointer is valid for writes.
    unsafe { CreateRestrictedToken(elevated.as_raw(), LUA_TOKEN, None, None, None, &mut filtered) }.unwrap();
    // SAFETY: CreateRestrictedToken succeeded, so the handle is ours.
    let filtered = unsafe { OwnedHandle::from_raw(filtered) }.unwrap();

    let medium = sid_from_string("S-1-16-8192");
    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES { Sid: PSID(medium.as_ptr()), Attributes: SE_GROUP_INTEGRITY as u32 },
    };
    // SAFETY: `label` and the SID it points to outlive the call; the size is that of the structure passed.
    unsafe {
        SetTokenInformation(
            filtered.as_raw(),
            TokenIntegrityLevel,
            std::ptr::addr_of!(label).cast(),
            std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32,
        )
    }
    .unwrap();
    filtered
}

/// Attributes of the group `sid` in `token`; `None` when the token does not hold it.
fn group_attributes(token: &OwnedHandle, sid: &str) -> Option<u32> {
    let mut needed = 0u32;
    // SAFETY: a size query: no buffer, only the length is written.
    let _ = unsafe { GetTokenInformation(token.as_raw(), TokenGroups, None, 0, &mut needed) };
    // u64 elements keep the buffer aligned for TOKEN_GROUPS.
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: `buffer` is writable for `needed` bytes.
    unsafe { GetTokenInformation(token.as_raw(), TokenGroups, Some(buffer.as_mut_ptr().cast()), needed, &mut needed) }
        .unwrap();
    let groups = buffer.as_ptr().cast::<TOKEN_GROUPS>();
    // SAFETY: the system filled the buffer with a TOKEN_GROUPS structure.
    let count = unsafe { (*groups).GroupCount } as usize;
    // SAFETY: `Groups` is the first of `count` entries inside the buffer.
    let first = unsafe { std::ptr::addr_of!((*groups).Groups).cast::<SID_AND_ATTRIBUTES>() };
    (0..count).find_map(|index| {
        // SAFETY: `index < count`, so the entry lies inside the buffer.
        let entry = unsafe { first.add(index).read() };
        // SAFETY: the SID pointer comes from the token information just read and points into `buffer`.
        let text = unsafe { crate::security::sid_to_string(entry.Sid) }.ok()?;
        (text == sid).then_some(entry.Attributes)
    })
}

impl LimitedIdentity {
    fn impersonate() -> Self {
        let token = limited_token();
        // SAFETY: `token` is a valid primary token of the same user.
        unsafe { ImpersonateLoggedOnUser(token.as_raw()) }.unwrap();
        Self { _token: token }
    }
}

impl Drop for LimitedIdentity {
    fn drop(&mut self) {
        // SAFETY: no arguments; affects only the calling thread.
        unsafe { RevertToSelf() }.expect("the test thread must get its own identity back");
    }
}

#[test]
#[ignore = "needs an elevated token from an interactive logon"]
fn limited_identity_matches_the_real_limited_token() {
    let elevated = own_token_all_access();
    let elevated_info = TokenInfo::from_token(&elevated).unwrap();
    assert!(elevated_info.elevated, "run this test elevated");
    let made = limited_token();
    let made_info = TokenInfo::from_token(&made).unwrap();
    let administrators = |token: &OwnedHandle| group_attributes(token, SID_BUILTIN_ADMINISTRATORS);
    println!(
        "elevated token: Administrators attributes={:?} integrity={:#x}",
        administrators(&elevated),
        elevated_info.integrity_rid
    );
    println!(
        "test's limited token: Administrators attributes={:?} elevated={} integrity={:#x}",
        administrators(&made),
        made_info.elevated,
        made_info.integrity_rid
    );
    // Enabled + owner in the elevated token; deny-only and nothing else in the limited one.
    assert_eq!(administrators(&elevated), Some(0xF));
    assert_eq!(administrators(&made), Some(SE_GROUP_USE_FOR_DENY_ONLY as u32));
    assert!(!made_info.elevated);
    assert_eq!(made_info.integrity_rid, crate::token::INTEGRITY_MEDIUM);
    assert_eq!(made_info.user_sid, elevated_info.user_sid);
    assert_eq!(made_info.session, elevated_info.session);

    // The logon's real limited token, when this is a split (UAC) logon. It
    // can be read but not impersonated for access checks, which is why the
    // tests use the token made above.
    let mut linked = TOKEN_LINKED_TOKEN::default();
    let mut returned = 0u32;
    // SAFETY: `linked` is writable for its own size, which is the size passed.
    let read = unsafe {
        GetTokenInformation(
            elevated.as_raw(),
            TokenLinkedToken,
            Some(std::ptr::addr_of_mut!(linked).cast()),
            std::mem::size_of::<TOKEN_LINKED_TOKEN>() as u32,
            &mut returned,
        )
    };
    if read.is_err() {
        println!("no linked token: not a split-token logon, nothing to compare with");
        return;
    }
    // SAFETY: the query succeeded, so the handle it returned is ours.
    let real = unsafe { OwnedHandle::from_raw(linked.LinkedToken) }.unwrap();
    let real_info = TokenInfo::from_token(&real).unwrap();
    println!(
        "real limited token: Administrators attributes={:?} elevated={} integrity={:#x}",
        administrators(&real),
        real_info.elevated,
        real_info.integrity_rid
    );
    assert_eq!(administrators(&real), administrators(&made));
    assert_eq!(real_info.elevated, made_info.elevated);
    assert_eq!(real_info.integrity_rid, made_info.integrity_rid);
    assert_eq!(real_info.user_sid, made_info.user_sid);
    assert_eq!(real_info.is_app_container, made_info.is_app_container);
}

// Tries to create one more server instance of an existing pipe, the way a
/// program that wants to answer in the service's place would.
fn try_create_second_instance(name: &str) -> Result<OwnedHandle, WinError> {
    let wide = to_wide(name).unwrap();
    // SAFETY: `wide` is NUL-terminated and outlives the call; default security.
    let raw = unsafe {
        CreateNamedPipeW(
            PCWSTR(wide.as_ptr()),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            super::DEFAULT_MAX_INSTANCES,
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            0,
            None,
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(WinError::last("CreateNamedPipeW"));
    }
    // SAFETY: a successful CreateNamedPipeW returns a handle we own.
    Ok(unsafe { OwnedHandle::from_raw(raw) }.unwrap())
}

/// Opens the pipe the careless way, asking for `GENERIC_READ | GENERIC_WRITE`.
fn try_open_with_generic_write(name: &str) -> Result<OwnedHandle, WinError> {
    let wide = to_wide(name).unwrap();
    // SAFETY: `wide` is NUL-terminated and outlives the call.
    let raw = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            None,
        )
    }
    .map_err(|error| WinError::from_win("CreateFileW", &error))?;
    // SAFETY: a successful CreateFileW returns a handle we own.
    Ok(unsafe { OwnedHandle::from_raw(raw) }.unwrap())
}

/// The installed descriptor with the owner an elevated administrator may
/// assign (`O:BA`). The installed descriptor itself (`O:SY`) can be created
/// only by LocalSystem or with `SeRestorePrivilege` enabled, a state these
/// tests do not depend on; its DACL, the part that decides who connects and
/// who creates further instances, is the same.
const INSTALLED_DACL_ADMIN_OWNED: &str = "O:BAD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)";

#[test]
fn the_admin_owned_variant_differs_from_the_installed_descriptor_only_in_its_owner() {
    assert_eq!(super::INSTALLED_SDDL.replacen("O:SY", "O:BA", 1), INSTALLED_DACL_ADMIN_OWNED);
}

/// Sets the enabled state of `SeRestorePrivilege` in this process's token
/// and returns whether it was enabled before. An elevated administrator's
/// token holds the privilege, disabled by default; some shells enable it for
/// every process they start, so the tests that depend on it set it.
fn set_restore_privilege(enable: bool) -> bool {
    let token = own_token_all_access();
    let name = to_wide("SeRestorePrivilege").unwrap();
    let mut luid = LUID::default();
    // SAFETY: `name` is NUL-terminated and outlives the call; the out pointer is valid for writes.
    unsafe { LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(name.as_ptr()), &mut luid) }.unwrap();
    let attributes = if enable { SE_PRIVILEGE_ENABLED } else { TOKEN_PRIVILEGES_ATTRIBUTES(0) };
    let state = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: attributes }],
    };
    let mut previous = TOKEN_PRIVILEGES::default();
    let mut length = 0u32;
    let size = u32::try_from(std::mem::size_of::<TOKEN_PRIVILEGES>()).unwrap();
    // SAFETY: the token was opened with all access (TOKEN_ADJUST_PRIVILEGES included); `state` is a valid
    // TOKEN_PRIVILEGES with one entry, `previous` has room for one entry (`size` bytes), `length` is writable.
    unsafe {
        AdjustTokenPrivileges(
            token.as_raw(),
            false,
            Some(&raw const state),
            size,
            Some(&raw mut previous),
            Some(&raw mut length),
        )
    }
    .unwrap();
    // Only privileges whose state changed are reported.
    previous.PrivilegeCount == 1 && previous.Privileges[0].Attributes.0 & SE_PRIVILEGE_ENABLED.0 != 0
}

#[test]
#[ignore = "needs an elevated token from an interactive logon"]
fn installed_policy_is_created_by_an_administrator_only_with_the_restore_privilege() {
    assert!(TokenInfo::current_process().unwrap().elevated, "run this test elevated");
    let was_enabled = set_restore_privilege(false);
    // Owner SYSTEM: an elevated administrator's token may not assign it while the privilege is disabled ...
    let without = PipeServer::create(&unique_name(), &PipePolicy::installed()).map(|_| ());
    // ... and may with it enabled: the owner keeps out ordinary processes, not an administrator.
    set_restore_privilege(true);
    let with = PipeServer::create(&unique_name(), &PipePolicy::installed()).map(|_| ());
    set_restore_privilege(was_enabled);
    println!("SeRestorePrivilege was enabled at the start: {was_enabled}");
    assert_eq!(without, Err(WinError::Api { api: "CreateNamedPipeW", code: 1307 }), "expected ERROR_INVALID_OWNER");
    assert_eq!(with, Ok(()), "SeRestorePrivilege enabled lets the token assign the owner SYSTEM");
}

#[test]
#[ignore = "needs an elevated token from an interactive logon"]
fn installed_policy_elevated_server_is_verified_by_owner() {
    let own = TokenInfo::current_process().unwrap();
    assert!(own.elevated, "run this test elevated");
    let name = unique_name();
    let server = PipeServer::create(&name, &PipePolicy::from_sddl(INSTALLED_DACL_ADMIN_OWNED)).unwrap();
    let mut client = PipeClient::connect(&name, CONNECT).unwrap();
    let mut connection = server.accept().unwrap();

    // The explicit owner of the descriptor.
    let info = client.server().unwrap();
    assert_eq!(info.owner_sid, SID_BUILTIN_ADMINISTRATORS);
    let own_image = crate::process::query(std::process::id()).unwrap().image.unwrap();
    assert_eq!(client.verify_server(&ServerExpectation::privileged_service()), Ok(info.clone()));
    assert_eq!(client.verify_server(&ServerExpectation::privileged_service().with_image(&own_image)), Ok(info.clone()));
    // An expectation that does not include the actual owner must reject.
    let system_only =
        ServerExpectation { allowed_owner_sids: vec![SID_LOCAL_SYSTEM.to_string()], expected_image: None };
    assert_eq!(
        client.verify_server(&system_only),
        Err(ServerRejected::OwnerNotAllowed { owner_sid: SID_BUILTIN_ADMINISTRATORS.to_string() })
    );
    let user_only = ServerExpectation { allowed_owner_sids: vec![own.user_sid.clone()], expected_image: None };
    assert!(matches!(client.verify_server(&user_only), Err(ServerRejected::OwnerNotAllowed { .. })));

    client.write_all(b"ping").unwrap();
    let mut buffer = [0u8; 4];
    connection.read_exact(&mut buffer).unwrap();
    assert_eq!(&buffer, b"ping");
    let seen = connection.client().unwrap();
    assert_eq!(seen.token, own);
    assert!(seen.process_matches_token());
    println!(
        "installed policy: owner={} client_integrity={:#x} client_elevated={}",
        info.owner_sid, seen.token.integrity_rid, seen.token.elevated
    );
}

/// The descriptor as first drafted: interactive users get `GRGW`.
const NAIVE_SDDL: &str = "O:BAD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

#[test]
#[ignore = "needs an elevated token from an interactive logon"]
fn developer_clients_can_connect_but_cannot_create_instances() {
    assert!(TokenInfo::current_process().unwrap().elevated, "run this test elevated");
    let label = "developer";
    let policy = PipePolicy::developer_for_current_user().unwrap();
    let name = unique_name();
    let server = PipeServer::create(&name, &policy).unwrap();

    // Control: as an elevated administrator a second instance can be
    // created, so a refusal below is the DACL's doing and nothing else.
    drop(try_create_second_instance(&name).expect("an administrator may create instances"));

    let ordinary = LimitedIdentity::impersonate();
    // 1. Creating a server instance is refused.
    let instance = try_create_second_instance(&name).map(|_| ());
    // 2. The rights the client really needs are granted.
    let connected = PipeClient::connect(&name, CONNECT);
    // 3. The ordinary identity cannot become a server under this policy at all.
    let squat = PipeServer::create(&unique_name(), &policy).map(|_| ());
    drop(ordinary);

    assert_eq!(instance, Err(WinError::Api { api: "CreateNamedPipeW", code: ERROR_ACCESS_DENIED.0 }), "{label}");
    assert_eq!(
        squat,
        Err(WinError::Api { api: "CreateNamedPipeW", code: 1307 }),
        "{label}: expected ERROR_INVALID_OWNER"
    );
    let mut client = connected.unwrap_or_else(|error| panic!("{label}: ordinary client refused: {error}"));

    // The connection made as the ordinary identity works end to end, and
    // the server sees the identity the client had when it connected.
    let mut connection = server.accept().unwrap();
    client.write_all(b"hi").unwrap();
    let mut buffer = [0u8; 2];
    connection.read_exact(&mut buffer).unwrap();
    connection.write_all(b"ok").unwrap();
    client.read_exact(&mut buffer).unwrap();
    assert_eq!(&buffer, b"ok");
    let seen = connection.client().unwrap();
    let own = TokenInfo::current_process().unwrap();
    assert_eq!(seen.token.user_sid, own.user_sid);
    assert_eq!(seen.token.session, own.session);

    // An observation, not a requirement: what a client open that asks
    // for GENERIC_WRITE gets under this policy. `accept` has put a fresh
    // listening instance in place, so the answer is about access.
    let ordinary = LimitedIdentity::impersonate();
    let generic = try_open_with_generic_write(&name).map(|_| ());
    drop(ordinary);
    println!(
        "{label}: ordinary identity: create-instance denied, connect ok, own server refused (1307); \
         client token as seen by the server: elevated={} integrity={:#x}; GENERIC_WRITE client open: {generic:?}",
        seen.token.elevated, seen.token.integrity_rid
    );
}

#[test]
#[ignore = "needs an elevated token from an interactive logon"]
fn installed_pipe_rejects_ordinary_clients_and_instance_creators() {
    assert!(TokenInfo::current_process().unwrap().elevated, "run this test elevated");
    let name = unique_name();
    let _server = PipeServer::create(&name, &PipePolicy::from_sddl(INSTALLED_DACL_ADMIN_OWNED)).unwrap();
    drop(try_create_second_instance(&name).expect("administrative maintenance remains allowed"));
    let ordinary = LimitedIdentity::impersonate();
    let client = PipeClient::connect(&name, CONNECT).map(|_| ());
    let instance = try_create_second_instance(&name).map(|_| ());
    drop(ordinary);
    assert!(matches!(client, Err(ref error) if error.is_win32(ERROR_ACCESS_DENIED)), "{client:?}");
    assert!(matches!(instance, Err(ref error) if error.is_win32(ERROR_ACCESS_DENIED)), "{instance:?}");
}

#[test]
#[ignore = "needs an elevated token from an interactive logon"]
fn the_naive_descriptor_really_lets_ordinary_users_create_instances() {
    // The counterpart of the test above: with `GRGW` for interactive users
    // the very same call from the very same identity succeeds. This is the
    // trap the built-in policies avoid.
    assert!(TokenInfo::current_process().unwrap().elevated, "run this test elevated");
    let name = unique_name();
    let server = PipeServer::create(&name, &PipePolicy::from_sddl(NAIVE_SDDL)).unwrap();
    let ordinary = LimitedIdentity::impersonate();
    let instance = try_create_second_instance(&name);
    drop(ordinary);
    let rogue = instance.expect("GRGW includes the right to create pipe instances");
    println!("naive GRGW descriptor: the ordinary identity created a second server instance");
    drop(rogue);
    drop(server);
}

#[test]
#[ignore = "needs an elevated token from an interactive logon"]
fn a_pipe_created_without_administrator_rights_is_rejected_by_the_client() {
    assert!(TokenInfo::current_process().unwrap().elevated, "run this test elevated");
    let name = unique_name();
    // What a squatter running as the plain user can do: create the name first,
    // with a descriptor that lets everybody in.
    let ordinary = LimitedIdentity::impersonate();
    let squatter = PipeServer::create(&name, &PipePolicy::from_sddl("D:P(A;;GA;;;WD)"));
    drop(ordinary);
    let squatter = squatter.expect("anybody can create a pipe under a free name");

    // The real service notices at start-up…
    assert_eq!(
        PipeServer::create(&name, &PipePolicy::from_sddl(INSTALLED_DACL_ADMIN_OWNED)).unwrap_err(),
        WinError::PipeNameTaken
    );

    // …and a client that reaches the squatter rejects it by its owner.
    let client = PipeClient::connect(&name, CONNECT).unwrap();
    let _connection = squatter.accept().unwrap();
    let info = client.server().unwrap();
    let user = TokenInfo::current_process().unwrap().user_sid;
    println!("squatter pipe owner: {} (current user: {user})", info.owner_sid);
    assert_eq!(info.owner_sid, user, "a pipe created without Administrators is owned by the user");
    assert_eq!(
        client.verify_server(&ServerExpectation::privileged_service()),
        Err(ServerRejected::OwnerNotAllowed { owner_sid: user })
    );
}

/// Whether the calling thread currently runs under an impersonation token.
fn thread_is_impersonating() -> bool {
    let mut token = HANDLE::default();
    // SAFETY: the pseudo-handle is always valid; the out pointer is valid for writes.
    match unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) } {
        Ok(()) => {
            // SAFETY: the call succeeded, so the handle is ours; dropping the wrapper closes it.
            drop(unsafe { OwnedHandle::from_raw(token) });
            true
        }
        Err(error) => {
            assert!(WinError::from_win("OpenThreadToken", &error).is_win32(ERROR_NO_TOKEN), "{error:?}");
            false
        }
    }
}

#[test]
fn the_client_is_identified_before_any_data_is_exchanged() {
    let (_server, connection, _client) = connected_pair();
    assert!(!thread_is_impersonating());
    // A service identifies its client first and reads the request afterwards.
    let seen = connection.client().unwrap();
    assert_eq!(seen.token, TokenInfo::current_process().unwrap());
    assert_eq!(seen.process.pid, std::process::id());
    // Identification impersonates for one call only and always reverts.
    assert!(!thread_is_impersonating());
}

#[test]
fn an_anonymous_client_cannot_be_identified() {
    let name = unique_name();
    let server = PipeServer::create(&name, &same_user_policy()).unwrap();
    let wide = to_wide(&name).unwrap();
    // A client that forbids the server to learn who it is.
    // SAFETY: `wide` is NUL-terminated and outlives the call.
    let raw = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            super::CLIENT_DESIRED_ACCESS,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
            None,
        )
    }
    .unwrap();
    // SAFETY: a successful CreateFileW returns a handle we own.
    let anonymous = unsafe { OwnedHandle::from_raw(raw) }.unwrap();

    let connection = server.accept().unwrap();
    let refused = connection.client().unwrap_err();
    println!("anonymous client: {refused}");
    assert!(matches!(refused, WinError::Api { .. }), "{refused:?}");
    // The failed attempt did not leave the thread impersonating, nothing was
    // cached, and the server can throw the client out.
    assert!(!thread_is_impersonating());
    assert!(connection.client().is_err());
    connection.disconnect().unwrap();
    drop(anonymous);
}

// ---------------------------------------------------------------------------
// Several clients: `send` from any thread, `shutdown_all`, `serve`.
// ---------------------------------------------------------------------------

/// Waits, polling every few milliseconds, until `condition` holds; fails the
/// test after [`PATIENCE`].
fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let began = Instant::now();
    while !condition() {
        assert!(began.elapsed() < PATIENCE, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// Starts a thread that blocks in one read of `connection` (as the
/// connection's reader thread would) and reports how that read ended.
/// Returns after the thread has started.
fn blocked_reader(connection: &Arc<PipeConnection>) -> (thread::JoinHandle<()>, Receiver<Result<usize, ErrorKind>>) {
    let (sender, receiver) = channel();
    let (started_sender, started) = channel();
    let reading = Arc::clone(connection);
    let reader = thread::spawn(move || {
        started_sender.send(()).unwrap();
        let mut buffer = [0u8; 8];
        sender.send((&*reading).read(&mut buffer).map_err(|error| error.kind())).unwrap();
    });
    wait(&started, "the reader to start");
    (reader, receiver)
}

#[test]
fn concurrent_sends_arrive_whole_and_never_interleave() {
    const SENDERS: u8 = 4;
    const MESSAGES: usize = 20;
    const HEAD: usize = 1000;
    const TAIL: usize = 2000;
    const BIG: u8 = 0xFF;
    let (_server, connection, mut client) = connected_pair();
    let connection = Arc::new(connection);
    let mut senders = Vec::new();
    for id in 1..=SENDERS {
        let sending = Arc::clone(&connection);
        senders.push(thread::spawn(move || {
            let (head, tail) = (vec![id; HEAD], vec![id; TAIL]);
            (0..MESSAGES).map(|_| sending.send(&[&head, &tail], PATIENCE)).collect::<Vec<_>>()
        }));
    }
    // The largest message allowed, from one more thread at the same time.
    let sending = Arc::clone(&connection);
    let big_sender = thread::spawn(move || sending.send(&[&vec![BIG; MAX_SEND_BYTES]], PATIENCE));

    let total = usize::from(SENDERS) * MESSAGES * (HEAD + TAIL) + MAX_SEND_BYTES;
    let mut received = vec![0u8; total];
    client.set_read_timeout(Some(PATIENCE));
    client.read_exact(&mut received).unwrap();
    for sender in senders {
        assert!(sender.join().unwrap().iter().all(Result::is_ok));
    }
    assert_eq!(big_sender.join().unwrap(), Ok(()));
    client.set_read_timeout(Some(SHORT));
    let mut extra = [0u8; 1];
    assert_eq!(client.read(&mut extra).unwrap_err().kind(), ErrorKind::TimedOut);

    // Cut the stream into messages: every message is one run of one byte value.
    let mut counts = [0usize; 256];
    let mut rest: &[u8] = &received;
    while let Some(&first) = rest.first() {
        let length = if first == BIG { MAX_SEND_BYTES } else { HEAD + TAIL };
        let (message, after) = rest.split_at(length.min(rest.len()));
        assert_eq!(message.len(), length, "a message was cut short");
        assert!(message.iter().all(|&byte| byte == first), "two messages interleaved");
        counts[usize::from(first)] += 1;
        rest = after;
    }
    for id in 1..=SENDERS {
        assert_eq!(counts[usize::from(id)], MESSAGES);
    }
    assert_eq!(counts[usize::from(BIG)], 1);
    assert!(!connection.is_cancelled());
}

#[test]
fn an_oversized_send_is_refused_before_anything_is_written() {
    let (_server, connection, mut client) = connected_pair();
    let too_long = vec![0u8; MAX_SEND_BYTES];
    let outcome = connection.send(&[&too_long, b"!"], PATIENCE);
    assert!(matches!(outcome, Err(WinError::InvalidArgument { .. })), "{outcome:?}");
    assert!(!connection.is_cancelled());
    // An empty message is accepted and writes nothing.
    assert_eq!(connection.send(&[], SHORT), Ok(()));
    assert_eq!(connection.send(&[b"", b""], SHORT), Ok(()));
    client.set_read_timeout(Some(SHORT));
    let mut buffer = [0u8; 8];
    assert_eq!(client.read(&mut buffer).unwrap_err().kind(), ErrorKind::TimedOut);

    // The client end sends by the same rules.
    client.send(&[b"ab", b"cd"], PATIENCE).unwrap();
    let outcome = client.send(&[&too_long, b"!"], PATIENCE);
    assert!(matches!(outcome, Err(WinError::InvalidArgument { .. })), "{outcome:?}");
    assert!(!client.is_cancelled());
    let mut reader: &PipeConnection = &connection;
    reader.read_exact(&mut buffer[..4]).unwrap();
    assert_eq!(&buffer[..4], b"abcd");

    // Both ends are still usable.
    connection.send(&[b"ok"], PATIENCE).unwrap();
    client.set_read_timeout(Some(PATIENCE));
    client.read_exact(&mut buffer[..2]).unwrap();
    assert_eq!(&buffer[..2], b"ok");
}

#[test]
fn a_send_the_client_does_not_read_times_out_and_ends_the_connection() {
    let (_server, connection, client) = connected_pair();
    let connection = Arc::new(connection);
    let (reader, read_outcome) = blocked_reader(&connection);
    // Four pipe buffers' worth: more than the pipe holds while the client does not read.
    let flood = vec![7u8; 4 * PIPE_BUFFER_BYTES as usize];
    let began = Instant::now();
    let outcome = connection.send(&[&flood], SHORT);
    let took = began.elapsed();
    assert!(matches!(outcome, Err(WinError::TimedOut { .. })), "{outcome:?}");
    // The budget bounds the whole call (wait resolution allows a little either way).
    assert!(took >= SHORT / 2 && took < SHORT + Duration::from_secs(5), "{took:?}");
    // The connection is finished: its reader woke, and everything later fails.
    assert!(connection.is_cancelled());
    assert_eq!(wait(&read_outcome, "the reader to be woken"), Err(ErrorKind::ConnectionAborted));
    reader.join().unwrap();
    assert_eq!(connection.send(&[b"x"], PATIENCE), Err(WinError::Cancelled));
    drop(client);
}

#[test]
fn a_send_that_cannot_get_its_turn_in_time_writes_nothing_and_keeps_the_connection() {
    let (_server, connection, mut client) = connected_pair();
    let connection = Arc::new(connection);
    let flood = vec![1u8; 4 * PIPE_BUFFER_BYTES as usize];
    let length = flood.len();
    let holding = Arc::clone(&connection);
    let holder = thread::spawn(move || holding.send(&[&flood], PATIENCE));
    // Once the first byte of the long message has arrived, its sender holds
    // the turn, and keeps it while the client does not read the rest.
    client.set_read_timeout(Some(PATIENCE));
    let mut first = [0u8; 1];
    client.read_exact(&mut first).unwrap();
    let outcome = connection.send(&[b"intruder"], SHORT);
    assert!(matches!(outcome, Err(WinError::TimedOut { .. })), "{outcome:?}");
    assert!(!connection.is_cancelled());

    // The long message arrives whole, and nothing of the refused one.
    let mut rest = vec![0u8; length - 1];
    client.read_exact(&mut rest).unwrap();
    assert!(rest.iter().all(|&byte| byte == 1));
    assert_eq!(holder.join().unwrap(), Ok(()));
    client.set_read_timeout(Some(SHORT));
    let mut extra = [0u8; 8];
    assert_eq!(client.read(&mut extra).unwrap_err().kind(), ErrorKind::TimedOut);
    // The connection is still usable.
    connection.send(&[b"after"], PATIENCE).unwrap();
    client.set_read_timeout(Some(PATIENCE));
    client.read_exact(&mut extra[..5]).unwrap();
    assert_eq!(&extra[..5], b"after");
}

#[test]
fn shutdown_all_cancels_every_connection_and_accept() {
    let name = unique_name();
    let server = Arc::new(PipeServer::create(&name, &same_user_policy().with_max_instances(4).unwrap()).unwrap());
    let mut clients = Vec::new();
    let mut connections = Vec::new();
    for _ in 0..2 {
        clients.push(PipeClient::connect(&name, CONNECT).unwrap());
        connections.push(Arc::new(server.accept().unwrap()));
    }
    let readers: Vec<_> = connections.iter().map(blocked_reader).collect();
    let acceptor = Arc::clone(&server);
    let (accept_sender, accepted) = channel();
    let accepting = thread::spawn(move || accept_sender.send(acceptor.accept().map(|_| ())).unwrap());

    let shutdown = server.shutdown_handle();
    shutdown.shutdown_all();
    // Whether a read had already started or not, it ends the same way.
    for (reader, outcome) in readers {
        assert_eq!(wait(&outcome, "a reader to be woken"), Err(ErrorKind::ConnectionAborted));
        reader.join().unwrap();
    }
    assert_eq!(wait(&accepted, "accept to be cancelled"), Err(WinError::Cancelled));
    accepting.join().unwrap();
    for connection in &connections {
        assert!(connection.is_cancelled());
        assert_eq!(connection.send(&[b"x"], PATIENCE), Err(WinError::Cancelled));
    }
    assert!(server.is_shut_down());

    // Once the server drops the cancelled connections, each client sees end of stream.
    drop(connections);
    assert_eq!(server.connections(), 0);
    for mut client in clients {
        client.set_read_timeout(Some(PATIENCE));
        let mut buffer = [0u8; 8];
        assert_eq!(client.read(&mut buffer).unwrap(), 0);
    }
    // Permanent and idempotent.
    shutdown.shutdown_all();
    server.shutdown_all();
    assert_eq!(server.accept().map(|_| ()), Err(WinError::Cancelled));
}

/// The handler of the `serve` tests: identifies the client, refuses one that
/// may not send commands, then answers every 4-byte request with `re:` and
/// the request until the client leaves. The request `!!!!` makes it panic.
fn echo(connection: &Arc<PipeConnection>) {
    let Ok(client) = connection.client() else { return };
    if !client.may_send_commands() {
        return;
    }
    let mut reader: &PipeConnection = connection;
    let mut request = [0u8; 4];
    while reader.read_exact(&mut request).is_ok() {
        assert_ne!(&request, b"!!!!", "the test asked this handler to panic");
        if connection.send(&[b"re:", &request], PATIENCE).is_err() {
            break;
        }
    }
}

/// One request/answer exchange with [`echo`].
fn ask(client: &mut PipeClient, request: &[u8; 4]) {
    client.set_read_timeout(Some(PATIENCE));
    client.write_all(request).unwrap();
    let mut answer = [0u8; 7];
    client.read_exact(&mut answer).unwrap();
    assert_eq!(&answer[..3], b"re:");
    assert_eq!(&answer[3..], request);
}

#[test]
fn serve_answers_several_clients_at_once() {
    const CLIENTS: usize = 3;
    let name = unique_name();
    let server = Arc::new(PipeServer::create(&name, &same_user_policy().with_max_instances(4).unwrap()).unwrap());
    assert_eq!(server.capacity(), CLIENTS);
    // Every handler notes the name of its thread, then waits until all
    // handlers run at the same time. Handlers that ran one after another
    // would never meet.
    let meeting = Arc::new((Mutex::new(0usize), Condvar::new()));
    let thread_names = Arc::new(Mutex::new(Vec::new()));
    let (met_sender, met) = channel();
    let (handler_meeting, handler_names) = (Arc::clone(&meeting), Arc::clone(&thread_names));
    let mut serving = server
        .serve(move |connection| {
            handler_names.lock().unwrap().push(thread::current().name().map(str::to_string));
            let (count, changed) = &*handler_meeting;
            let mut arrived = count.lock().unwrap();
            *arrived += 1;
            changed.notify_all();
            let (arrived, _) = changed.wait_timeout_while(arrived, PATIENCE, |arrived| *arrived < CLIENTS).unwrap();
            met_sender.send(*arrived >= CLIENTS).unwrap();
            drop(arrived);
            echo(connection);
        })
        .unwrap();

    let mut clients: Vec<PipeClient> = (0..CLIENTS).map(|_| PipeClient::connect(&name, CONNECT).unwrap()).collect();
    for _ in 0..CLIENTS {
        assert!(wait(&met, "the handlers to meet"), "the handlers did not run at the same time");
    }
    for round in 0u8..10 {
        for (index, client) in clients.iter_mut().enumerate() {
            ask(client, &[round, u8::try_from(index).unwrap(), 0xA5, 0x5A]);
        }
    }
    let stats = serving.stats();
    assert_eq!((stats.accepted, stats.active, stats.handler_panics), (3, 3, 0));
    assert!(stats.accepting);
    assert_eq!(server.connections(), CLIENTS);
    let names = thread_names.lock().unwrap().clone();
    assert_eq!(names.len(), CLIENTS);
    assert!(names.iter().all(|name| name.as_deref() == Some(super::serve::READER_THREAD_NAME)), "{names:?}");

    // Clients that leave end their handlers, and their slots become free.
    drop(clients);
    wait_until("the handlers to return", || serving.stats().active == 0);
    wait_until("the slots to be free", || server.connections() == 0);
    let stats = serving.stop(PATIENCE).unwrap();
    assert_eq!(
        (stats.accepted, stats.accept_errors, stats.spawn_failures, stats.handler_panics, stats.active),
        (3, 0, 0, 0, 0)
    );
    assert_eq!(stats.last_accept_error, None);
    assert!(!stats.accepting);
    assert!(server.is_shut_down());
}

#[test]
fn a_panicking_handler_costs_only_its_own_connection() {
    let name = unique_name();
    let server = Arc::new(PipeServer::create(&name, &same_user_policy()).unwrap());
    let mut serving = server.serve(echo).unwrap();
    let mut calm = PipeClient::connect(&name, CONNECT).unwrap();
    let mut doomed = PipeClient::connect(&name, CONNECT).unwrap();
    ask(&mut calm, b"ping");
    ask(&mut doomed, b"ping");

    // The panic is caught on the handler's thread, its connection is
    // cancelled and dropped: that client sees end of stream.
    doomed.write_all(b"!!!!").unwrap();
    let mut buffer = [0u8; 8];
    assert_eq!(doomed.read(&mut buffer).unwrap(), 0);
    wait_until("the panic to be counted", || serving.stats().handler_panics == 1);

    // The other conversation goes on, and new clients are still served.
    ask(&mut calm, b"pong");
    let mut late = PipeClient::connect(&name, CONNECT).unwrap();
    ask(&mut late, b"late");
    assert!(serving.stats().accepting);
    drop((calm, doomed, late));
    let stats = serving.stop(PATIENCE).unwrap();
    assert_eq!((stats.accepted, stats.handler_panics, stats.active), (3, 1, 0));
}

#[test]
fn stop_waits_for_handlers_and_can_be_repeated() {
    let name = unique_name();
    let server = Arc::new(PipeServer::create(&name, &same_user_policy()).unwrap());
    let (release_sender, release) = channel::<()>();
    let release = Mutex::new(release);
    let (done_sender, done) = channel();
    let mut serving = server
        .serve(move |connection| {
            // Blocked outside the pipe, where shutdown cannot reach.
            let released = release.lock().unwrap().recv_timeout(PATIENCE).is_ok();
            done_sender.send((released, connection.is_cancelled())).unwrap();
        })
        .unwrap();
    let client = PipeClient::connect(&name, CONNECT).unwrap();
    wait_until("the handler to start", || serving.stats().active == 1);

    let began = Instant::now();
    let outcome = serving.stop(SHORT);
    assert!(matches!(outcome, Err(WinError::TimedOut { .. })), "{outcome:?}");
    assert!(began.elapsed() < PATIENCE);
    // Shut down for good although the handler still runs.
    assert!(server.is_shut_down());
    let stats = serving.stats();
    assert_eq!(stats.active, 1);
    assert!(!stats.accepting);

    release_sender.send(()).unwrap();
    // The handler finds its connection cancelled by the first `stop`.
    assert_eq!(wait(&done, "the handler to finish"), (true, true));
    let stats = serving.stop(PATIENCE).unwrap();
    assert_eq!((stats.accepted, stats.active), (1, 0));
    wait_until("the slot to be free", || server.connections() == 0);
    drop(client);
}

#[test]
fn dropping_the_serve_handle_shuts_the_server_down() {
    let name = unique_name();
    let server = Arc::new(PipeServer::create(&name, &same_user_policy()).unwrap());
    let serving = server.serve(echo).unwrap();
    assert!(Arc::ptr_eq(serving.server(), &server));
    let mut client = PipeClient::connect(&name, CONNECT).unwrap();
    ask(&mut client, b"ping");
    assert!(serving.stats().accepting);

    drop(serving);
    assert!(server.is_shut_down());
    // The handler blocked in its read was cancelled and has left: end of stream.
    let mut buffer = [0u8; 8];
    assert_eq!(client.read(&mut buffer).unwrap(), 0);
    wait_until("the slot to be free", || server.connections() == 0);
    assert_eq!(server.accept().map(|_| ()), Err(WinError::Cancelled));
}
