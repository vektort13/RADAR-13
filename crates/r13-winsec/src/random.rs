//! Cryptographically secure random values from the operating system.
//!
//! # Algorithm
//!
//! All values come from `BCryptGenRandom` with
//! `BCRYPT_USE_SYSTEM_PREFERRED_RNG` (the system's default CSPRNG; no
//! algorithm handle, no state in this process to protect). Buffers larger
//! than 1 MiB are filled in 1 MiB pieces.
//!
//! # Guarantees and limits
//!
//! * A failure of the system generator is returned as an error. There is no
//!   fallback to a weaker source (time, counters, addresses): a nonce that is
//!   merely "probably unique" would silently void the replay protection built
//!   on it.
//! * Requests are bounded: [`nonce_hex`] accepts 1..=[`MAX_NONCE_BYTES`].
//! * Uniqueness of nonces is probabilistic. With the recommended 16 bytes
//!   (128 bits) a collision is not a practical concern; with very short
//!   nonces it is the caller's.

use windows::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};

use crate::error::WinError;
use crate::util::hex_lower;

/// Largest nonce [`nonce_hex`] produces, in bytes (the text is twice as long).
pub const MAX_NONCE_BYTES: usize = 1024;

/// Largest piece requested from the generator in one call.
const CHUNK_BYTES: usize = 1 << 20;

/// Fills `buffer` with random bytes. An empty buffer is a no-op.
///
/// On error the content of `buffer` is unspecified and must not be used.
pub fn random_bytes(buffer: &mut [u8]) -> Result<(), WinError> {
    for chunk in buffer.chunks_mut(CHUNK_BYTES) {
        // SAFETY: `chunk` is a valid writable slice of at most 1 MiB; no
        // algorithm handle is needed with BCRYPT_USE_SYSTEM_PREFERRED_RNG.
        let status = unsafe { BCryptGenRandom(None, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
        if status.is_err() {
            return Err(WinError::Status { api: "BCryptGenRandom", status: status.0 });
        }
    }
    Ok(())
}

/// A random 64-bit value, e.g. for a service start generation.
pub fn random_u64() -> Result<u64, WinError> {
    let mut bytes = [0u8; 8];
    random_bytes(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

/// A random nonce of `bytes` random bytes, as `2 * bytes` lower-case hex digits.
///
/// Fails with [`WinError::InvalidArgument`] when `bytes` is 0 or greater than
/// [`MAX_NONCE_BYTES`].
pub fn nonce_hex(bytes: usize) -> Result<String, WinError> {
    if bytes == 0 || bytes > MAX_NONCE_BYTES {
        return Err(WinError::InvalidArgument { what: "nonce length must be between 1 and 1024 bytes" });
    }
    let mut buffer = vec![0u8; bytes];
    random_bytes(&mut buffer)?;
    Ok(hex_lower(&buffer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn nonce_shape() {
        let nonce = nonce_hex(16).unwrap();
        assert_eq!(nonce.len(), 32);
        assert!(nonce.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
        assert_eq!(nonce_hex(1).unwrap().len(), 2);
        assert_eq!(nonce_hex(MAX_NONCE_BYTES).unwrap().len(), 2 * MAX_NONCE_BYTES);
    }

    #[test]
    fn nonce_length_bounds() {
        assert!(matches!(nonce_hex(0), Err(WinError::InvalidArgument { .. })));
        assert!(matches!(nonce_hex(MAX_NONCE_BYTES + 1), Err(WinError::InvalidArgument { .. })));
        assert!(matches!(nonce_hex(usize::MAX), Err(WinError::InvalidArgument { .. })));
    }

    #[test]
    fn ten_thousand_nonces_are_distinct() {
        let mut seen = HashSet::with_capacity(10_000);
        for _ in 0..10_000 {
            assert!(seen.insert(nonce_hex(16).unwrap()), "128-bit nonce repeated");
        }
        assert_eq!(seen.len(), 10_000);
    }

    #[test]
    fn bytes_are_not_left_untouched() {
        // 64 zero bytes surviving a fill has probability 2^-512.
        let mut buffer = [0u8; 64];
        random_bytes(&mut buffer).unwrap();
        assert_ne!(buffer, [0u8; 64]);
        let mut other = [0u8; 64];
        random_bytes(&mut other).unwrap();
        assert_ne!(buffer, other);
    }

    #[test]
    fn empty_and_multi_chunk_buffers() {
        random_bytes(&mut []).unwrap();
        // Crosses the 1 MiB chunk boundary; the tail must be filled too.
        let mut large = vec![0u8; CHUNK_BYTES + 4096];
        random_bytes(&mut large).unwrap();
        assert!(large[CHUNK_BYTES..].iter().any(|&byte| byte != 0));
        assert!(large[..4096].iter().any(|&byte| byte != 0));
    }

    #[test]
    fn random_u64_varies() {
        let values: HashSet<u64> = (0..64).map(|_| random_u64().unwrap()).collect();
        assert_eq!(values.len(), 64);
    }
}
