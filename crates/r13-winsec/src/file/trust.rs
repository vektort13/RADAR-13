//! Authenticode: is this file signed, by whom, and does the chain validate.
//!
//! # Algorithm ([`authenticode_detailed`])
//!
//! The file is opened once (without write sharing when possible) and every
//! step below works on that one handle, so all of them see the same content.
//!
//! 0. An empty file is reported as unsigned (`None`) without asking the
//!    system: it can hold no embedded signature, and the catalog hash API
//!    refuses empty files (`ERROR_FILE_INVALID`), so no catalog can vouch
//!    for one either.
//! 1. **Embedded signature.** `WinVerifyTrust` with
//!    `WINTRUST_ACTION_GENERIC_VERIFY_V2`, `WTD_CHOICE_FILE`, `WTD_UI_NONE`,
//!    `WTD_REVOKE_NONE`, provider flags `WTD_CACHE_ONLY_URL_RETRIEVAL |
//!    WTD_REVOCATION_CHECK_NONE`, state action `WTD_STATEACTION_VERIFY`. The
//!    window handle is `INVALID_HANDLE_VALUE` ("no interactive user").
//!    While the state is open the signer is read:
//!    `WTHelperProvDataFromStateData` → `WTHelperGetProvSignerFromChain(0)` →
//!    `WTHelperGetProvCertFromChain(0)` → `CertGetNameStringW(
//!    CERT_NAME_SIMPLE_DISPLAY_TYPE)`. The state is always closed again
//!    (`WTD_STATEACTION_CLOSE`).
//! 2. The result is classified:
//!    * status `0` → trusted, signer known;
//!    * failure with a signer present → a signature exists but is not trusted;
//!    * `TRUST_E_NOSIGNATURE`, `TRUST_E_SUBJECT_FORM_UNKNOWN`,
//!      `TRUST_E_PROVIDER_UNKNOWN` without a signer → no embedded signature;
//!    * another trust/certificate failure code without a signer (for example
//!      `TRUST_E_BAD_DIGEST`: the file was modified after signing) → a
//!      signature exists, is not trusted, signer unreadable;
//!    * anything else (I/O failure, out of memory) → **error**, not "unsigned".
//! 3. **Catalog signature**, unless step 1 already produced a trusted
//!    signer. Windows components carry no embedded signature; their hashes
//!    are listed in signed catalog files. For SHA-256 and then SHA-1:
//!    `CryptCATAdminAcquireContext2(DRIVER_ACTION_VERIFY, algorithm)`,
//!    `CryptCATAdminCalcHashFromFileHandle2` (the Authenticode hash of the
//!    open file), `CryptCATAdminEnumCatalogFromHash`. If a catalog lists the
//!    hash: `WinVerifyTrust` with `WTD_CHOICE_CATALOG` (catalog path, member
//!    tag = upper-case hex of the hash, the member file handle, the hash),
//!    same flags as step 1, and the signer of the *catalog* is read.
//! 4. Outcome: a trusted catalog signature wins; otherwise an untrusted
//!    embedded signature is reported; otherwise an untrusted catalog
//!    signature; otherwise `None` (no signature of either kind).
//!
//! # Guarantees and limits
//!
//! * `trusted == true` means: at check time `WinVerifyTrust` accepted the
//!   signature and the chain ended in a root this machine trusts. It does
//!   **not** mean the program is benign, and the local trust store is itself
//!   under an administrator's control.
//! * Revocation is not checked (no CRL/OCSP), by design: the check must not
//!   touch the network. A certificate revoked after signing still validates.
//! * `WTD_CACHE_ONLY_URL_RETRIEVAL` is what keeps the chain builder off the
//!   network. That no packet leaves the machine was not verified with a
//!   capture.
//! * The subject is the certificate's display name (normally its CN),
//!   stripped of control characters and capped at 512 UTF-16 units. For an
//!   untrusted signature it is whatever the signer wrote into a self-made
//!   certificate: never match on the subject without `trusted`.
//! * Only the first signature of a multiply-signed file and only the first
//!   catalog that lists the hash are examined.
//! * The catalog lookup depends on the Cryptographic Services service; if
//!   it cannot be reached the result is an error, not "unsigned".
//! * MSIX/AppX package signatures (the package's `AppxSignature.p7x`) are
//!   not evaluated: an executable inside a signed package that carries no
//!   embedded signature and is in no system catalog is reported as `None`.

use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use r13_model::{SignatureState, Signer};
use windows::Win32::Foundation::{HANDLE, HWND, INVALID_HANDLE_VALUE};
use windows::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
    CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows::Win32::Security::Cryptography::{CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW};
use windows::Win32::Security::WinTrust::{
    DRIVER_ACTION_VERIFY, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvCertFromChain,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows::core::PCWSTR;

use super::hash::open_for_inspection;
use crate::error::WinError;
use crate::util::{from_wide_until_nul, hex_upper, to_wide};

/// `TRUST_E_NOSIGNATURE`: no signature was present in the subject.
const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100_u32 as i32;
/// `TRUST_E_SUBJECT_FORM_UNKNOWN`: the file type cannot carry an embedded signature.
const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B_0003_u32 as i32;
/// `TRUST_E_PROVIDER_UNKNOWN`: no trust provider handles this file type.
const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B_0001_u32 as i32;
/// `TRUST_E_SYSTEM_ERROR`: a system-level failure during verification.
const TRUST_E_SYSTEM_ERROR: i32 = 0x8009_6001_u32 as i32;

/// Longest signer subject kept, in UTF-16 units.
const MAX_SUBJECT_UNITS: usize = 512;

/// Largest catalog hash this code handles (SHA-512 would be 64 bytes).
const MAX_HASH_BYTES: usize = 64;

/// Where a signature was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignatureSource {
    /// Inside the file itself.
    Embedded,
    /// In a signed catalog of the system that lists the file's hash.
    Catalog,
}

/// A signature found for a file. See the [module documentation](self).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureInfo {
    /// Subject and trust verdict. An empty `subject` (only possible with
    /// `trusted == false`) means a signature is present but its signer
    /// certificate could not be read.
    pub signer: Signer,
    /// Embedded in the file or found through a catalog.
    pub source: SignatureSource,
    /// The raw `WinVerifyTrust` result (`0` when trusted, an `HRESULT` otherwise).
    pub status: i32,
}

/// What one `WinVerifyTrust` call established.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Verdict {
    /// Valid signature, chain trusted.
    Trusted(String),
    /// A signature exists but was not accepted. The subject may be unreadable.
    Untrusted(Option<String>),
    /// No signature of this kind.
    Absent,
}

/// Pure classification of a `WinVerifyTrust` status and the signer read from
/// its state. See step 2 of the module algorithm.
fn classify(status: i32, subject: Option<String>) -> Result<Verdict, WinError> {
    const API: &str = "WinVerifyTrust";
    if status == 0 {
        return match subject {
            Some(subject) if !subject.is_empty() => Ok(Verdict::Trusted(subject)),
            // A rule may match on the signer name; never report "trusted" without one.
            _ => Err(WinError::Unexpected { api: API, what: "trusted signature without a readable signer" }),
        };
    }
    if let Some(subject) = subject.filter(|subject| !subject.is_empty()) {
        return Ok(Verdict::Untrusted(Some(subject)));
    }
    if matches!(status, TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN) {
        return Ok(Verdict::Absent);
    }
    let bits = status as u32;
    let certificate_facility = (0x800B_0000..=0x800B_FFFF).contains(&bits);
    let signature_errors = (0x8009_6002..=0x8009_601F).contains(&bits);
    if (certificate_facility || signature_errors) && status != TRUST_E_SYSTEM_ERROR {
        return Ok(Verdict::Untrusted(None));
    }
    Err(WinError::Status { api: API, status })
}

/// Pure combination of the embedded and the catalog verdict. See step 4 of
/// the module algorithm. `catalog` is `None` when the catalog was not consulted.
fn combine(embedded: (Verdict, i32), catalog: Option<(Verdict, i32)>) -> Option<SignatureInfo> {
    let info = |subject: String, trusted: bool, source: SignatureSource, status: i32| {
        Some(SignatureInfo { signer: Signer { subject, trusted }, source, status })
    };
    match (embedded, catalog) {
        ((Verdict::Trusted(subject), status), _) => info(subject, true, SignatureSource::Embedded, status),
        (_, Some((Verdict::Trusted(subject), status))) => info(subject, true, SignatureSource::Catalog, status),
        ((Verdict::Untrusted(subject), status), _) => {
            info(subject.unwrap_or_default(), false, SignatureSource::Embedded, status)
        }
        ((Verdict::Absent, _), Some((Verdict::Untrusted(subject), status))) => {
            info(subject.unwrap_or_default(), false, SignatureSource::Catalog, status)
        }
        ((Verdict::Absent, _), Some((Verdict::Absent, _)) | None) => None,
    }
}

/// Removes control characters from a certificate display name.
fn clean_subject(raw: &str) -> String {
    raw.chars().filter(|character| !character.is_control()).collect::<String>().trim().to_string()
}

/// Reads the display name of the first signer from an open WinVerifyTrust state.
///
/// # Safety
///
/// `state` must be null or the `hWVTStateData` of a `WINTRUST_DATA` on which
/// `WTD_STATEACTION_VERIFY` was performed and `WTD_STATEACTION_CLOSE` was not yet.
unsafe fn signer_subject(state: HANDLE) -> Option<String> {
    if state.0.is_null() {
        return None;
    }
    // SAFETY: `state` is an open verification state (caller contract).
    let provider = unsafe { WTHelperProvDataFromStateData(state) };
    if provider.is_null() {
        return None;
    }
    // SAFETY: `provider` is the non-null provider data of the open state.
    let signer = unsafe { WTHelperGetProvSignerFromChain(provider, 0, false, 0) };
    if signer.is_null() {
        return None;
    }
    // SAFETY: `signer` is a non-null signer of the open state.
    let certificate = unsafe { WTHelperGetProvCertFromChain(signer, 0) };
    if certificate.is_null() {
        return None;
    }
    // SAFETY: `certificate` is non-null and owned by the open state.
    let context = unsafe { (*certificate).pCert };
    if context.is_null() {
        return None;
    }
    let mut name = [0u16; MAX_SUBJECT_UNITS];
    // SAFETY: `context` is a valid certificate context owned by the open
    // state; `name` is a writable buffer; the function truncates to its length.
    let written = unsafe { CertGetNameStringW(context, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut name)) };
    if written <= 1 {
        return None;
    }
    let subject = clean_subject(&from_wide_until_nul(&name));
    if subject.is_empty() { None } else { Some(subject) }
}

/// Performs one verification described by `data` (whose subject union must
/// already be filled in), reads the signer and closes the state.
///
/// Returns the raw status and the signer subject, if one could be read.
///
/// # Safety
///
/// Every pointer inside `data` (the file or catalog info and everything it
/// points to) must be valid until this function returns.
unsafe fn verify(data: &mut WINTRUST_DATA) -> (i32, Option<String>) {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let no_user = HWND(INVALID_HANDLE_VALUE.0);
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    // SAFETY: `action` and `data` are valid for the call (caller contract for
    // what `data` points to).
    let status = unsafe { WinVerifyTrust(no_user, &mut action, std::ptr::from_mut(data).cast::<c_void>()) };
    // SAFETY: the state was opened by the call above and is closed below.
    let subject = unsafe { signer_subject(data.hWVTStateData) };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: same structure, now asking the provider to release its state.
    let _ = unsafe { WinVerifyTrust(no_user, &mut action, std::ptr::from_mut(data).cast::<c_void>()) };
    (status, subject)
}

fn base_data() -> WINTRUST_DATA {
    WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
        ..Default::default()
    }
}

/// Step 1: the signature embedded in the file.
fn verify_embedded(wide_path: &[u16], file: HANDLE) -> (i32, Option<String>) {
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide_path.as_ptr()),
        hFile: file,
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = base_data();
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.Anonymous = WINTRUST_DATA_0 { pFile: &mut file_info };
    // SAFETY: `file_info`, the path it points to and the file handle are all
    // alive until `verify` returns.
    unsafe { verify(&mut data) }
}

/// A catalog administrator context, released on drop.
struct CatAdmin(isize);

/// SHA-256 Authenticode image hash used by Windows catalog and WDAC policies.
/// This differs from a raw SHA-256 fingerprint: PE certificate/checksum fields
/// are excluded by the Windows subject interface package.
pub fn authenticode_sha256(path: &Path) -> Result<String, WinError> {
    let (file, locked) = open_for_inspection(path)?;
    if !locked || file.metadata().map_err(|e| WinError::io("metadata", &e))?.len() > 128 * 1024 * 1024 {
        return Err(WinError::Unexpected { api: "authenticode_sha256", what: "file writable or over size cap" });
    }
    let mut raw = 0;
    // SAFETY: the context output is writable; algorithm and subsystem are static.
    unsafe {
        CryptCATAdminAcquireContext2(&mut raw, Some(&DRIVER_ACTION_VERIFY), windows::core::w!("SHA256"), None, Some(0))
    }
    .map_err(|e| WinError::from_win("CryptCATAdminAcquireContext2", &e))?;
    if raw == 0 {
        return Err(WinError::Unexpected { api: "CryptCATAdminAcquireContext2", what: "null context" });
    }
    let admin = CatAdmin(raw);
    let mut hash = [0u8; 32];
    let mut length = 32;
    // SAFETY: readable file stays open; buffer spans exactly the supplied length.
    unsafe {
        CryptCATAdminCalcHashFromFileHandle2(
            admin.0,
            HANDLE(file.as_raw_handle()),
            &mut length,
            Some(hash.as_mut_ptr()),
            Some(0),
        )
    }
    .map_err(|e| WinError::from_win("CryptCATAdminCalcHashFromFileHandle2", &e))?;
    if length != 32 {
        return Err(WinError::Unexpected { api: "CryptCATAdminCalcHashFromFileHandle2", what: "not SHA256" });
    }
    Ok(crate::util::hex_lower(&hash))
}

impl Drop for CatAdmin {
    fn drop(&mut self) {
        // SAFETY: the context was acquired by CryptCATAdminAcquireContext2
        // and is released only here.
        let _ = unsafe { CryptCATAdminReleaseContext(self.0, 0) };
    }
}

/// A catalog context found by hash, released on drop (before its `CatAdmin`).
struct CatInfo<'a> {
    admin: &'a CatAdmin,
    info: isize,
}

impl Drop for CatInfo<'_> {
    fn drop(&mut self) {
        // SAFETY: the catalog context belongs to `admin`, which is still
        // alive (borrowed), and is released only here.
        let _ = unsafe { CryptCATAdminReleaseCatalogContext(self.admin.0, self.info, 0) };
    }
}

/// Step 3 for one hash algorithm. `Ok(None)` means no catalog lists the file.
fn verify_catalog_with(
    algorithm: PCWSTR,
    wide_path: &[u16],
    file: HANDLE,
) -> Result<Option<(i32, Option<String>)>, WinError> {
    let mut raw_admin = 0isize;
    // SAFETY: `raw_admin` is valid for writes; the subsystem GUID and the
    // algorithm name are static.
    unsafe { CryptCATAdminAcquireContext2(&mut raw_admin, Some(&DRIVER_ACTION_VERIFY), algorithm, None, Some(0)) }
        .map_err(|error| WinError::from_win("CryptCATAdminAcquireContext2", &error))?;
    if raw_admin == 0 {
        return Err(WinError::Unexpected { api: "CryptCATAdminAcquireContext2", what: "null context on success" });
    }
    let admin = CatAdmin(raw_admin);

    let mut hash = [0u8; MAX_HASH_BYTES];
    let mut hash_length = MAX_HASH_BYTES as u32;
    // SAFETY: `hash` is writable for `hash_length` bytes; `file` is an open,
    // readable file handle owned by the caller.
    unsafe { CryptCATAdminCalcHashFromFileHandle2(admin.0, file, &mut hash_length, Some(hash.as_mut_ptr()), Some(0)) }
        .map_err(|error| WinError::from_win("CryptCATAdminCalcHashFromFileHandle2", &error))?;
    let Some(hash_bytes) = hash.get(..hash_length as usize).filter(|bytes| !bytes.is_empty()) else {
        return Err(WinError::Unexpected {
            api: "CryptCATAdminCalcHashFromFileHandle2",
            what: "implausible hash length",
        });
    };

    // SAFETY: `admin` is a live context and `hash_bytes` a valid slice.
    let raw_info = unsafe { CryptCATAdminEnumCatalogFromHash(admin.0, hash_bytes, Some(0), None) };
    if raw_info == 0 {
        return Ok(None);
    }
    let found = CatInfo { admin: &admin, info: raw_info };

    let mut catalog = CATALOG_INFO { cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32, ..Default::default() };
    // SAFETY: `found.info` is a live catalog context; `catalog` has cbStruct set and is valid for writes.
    unsafe { CryptCATCatalogInfoFromContext(found.info, &mut catalog, 0) }
        .map_err(|error| WinError::from_win("CryptCATCatalogInfoFromContext", &error))?;
    // Guarantee termination of the catalog path whatever the API wrote.
    if let Some(last) = catalog.wszCatalogFile.last_mut() {
        *last = 0;
    }

    let member_tag = to_wide(&hex_upper(hash_bytes))?;
    let mut hash_copy = hash;
    let mut catalog_info = WINTRUST_CATALOG_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
        pcwszCatalogFilePath: PCWSTR(catalog.wszCatalogFile.as_ptr()),
        pcwszMemberTag: PCWSTR(member_tag.as_ptr()),
        pcwszMemberFilePath: PCWSTR(wide_path.as_ptr()),
        hMemberFile: file,
        pbCalculatedFileHash: hash_copy.as_mut_ptr(),
        cbCalculatedFileHash: hash_length,
        hCatAdmin: admin.0,
        ..Default::default()
    };
    let mut data = base_data();
    data.dwUnionChoice = WTD_CHOICE_CATALOG;
    data.Anonymous = WINTRUST_DATA_0 { pCatalog: &mut catalog_info };
    // SAFETY: `catalog_info` and everything it points to (catalog path,
    // member tag, file path, file handle, hash, admin context) stay alive
    // until `verify` returns.
    Ok(Some(unsafe { verify(&mut data) }))
}

/// Step 3: SHA-256 catalogs first, then SHA-1 catalogs.
fn verify_catalog(wide_path: &[u16], file: HANDLE) -> Result<Option<(i32, Option<String>)>, WinError> {
    for algorithm in [windows::core::w!("SHA256"), windows::core::w!("SHA1")] {
        if let Some(found) = verify_catalog_with(algorithm, wide_path, file)? {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

/// Checks the Authenticode signature of an already opened file.
pub(crate) fn authenticode_opened(path: &Path, file: &std::fs::File) -> Result<Option<SignatureInfo>, WinError> {
    let text = path.to_str().ok_or(WinError::InvalidArgument { what: "path is not valid Unicode" })?;
    let wide_path = to_wide(text)?;
    let handle = HANDLE(file.as_raw_handle());
    // Step 0: see the module documentation.
    if file.metadata().map_err(|error| WinError::io("stat", &error))?.len() == 0 {
        return Ok(None);
    }

    let (status, subject) = verify_embedded(&wide_path, handle);
    let embedded = classify(status, subject)?;
    if matches!(embedded, Verdict::Trusted(_)) {
        return Ok(combine((embedded, status), None));
    }
    let catalog = match verify_catalog(&wide_path, handle) {
        Ok(Some((catalog_status, catalog_subject))) => {
            Some((classify(catalog_status, catalog_subject)?, catalog_status))
        }
        Ok(None) => Some((Verdict::Absent, 0)),
        // An untrusted embedded signature is already a definite finding;
        // without one, a failed catalog lookup leaves the answer unknown.
        Err(error) => match embedded {
            Verdict::Untrusted(_) => None,
            _ => return Err(error),
        },
    };
    Ok(combine((embedded, status), catalog))
}

/// Checks the Authenticode signature of the file at `path`, embedded or by catalog.
///
/// * `Ok(Some(info))`: a signature exists; `info.signer.trusted` says whether it was accepted;
/// * `Ok(None)`: the file has neither an embedded nor a catalog signature;
/// * `Err`: the question could not be answered (file unreadable, catalog
///   service unavailable, system error). Never to be read as "unsigned".
///
/// See the [module documentation](self) for the algorithm and its limits.
pub fn authenticode_detailed(path: impl AsRef<Path>) -> Result<Option<SignatureInfo>, WinError> {
    let path = path.as_ref();
    let (file, _write_locked) = open_for_inspection(path)?;
    authenticode_opened(path, &file)
}

/// As [`authenticode_detailed`], reduced to the model's [`Signer`].
pub fn authenticode(path: impl AsRef<Path>) -> Result<Option<Signer>, WinError> {
    Ok(authenticode_detailed(path)?.map(|info| info.signer))
}

/// Reduces the outcome of a signature check to the model's pair
/// (`AppIdentity::signature`, `AppIdentity::signer`), keeping the two
/// consistent.
///
/// | outcome of the check | state | signer |
/// |----------------------|-------|--------|
/// | `Err(_)`: the check could not be made or failed (file unreadable, catalog service unreachable, system error, a "trusted" verdict without a readable signer) | `Unknown` | `None` |
/// | `Ok(None)`: the check completed and found neither an embedded nor a catalog signature | `Unsigned` | `None` |
/// | `Ok(Some(info))` with `info.signer.trusted == false`: a signature is present, its chain or the file's hash was not accepted | `Untrusted` | `Some`, subject possibly empty |
/// | `Ok(Some(info))` with `info.signer.trusted == true` | `Trusted` | `Some`, subject never empty |
///
/// So a signer is present exactly when the state is `Untrusted` or
/// `Trusted`, and an error is never turned into `Unsigned`: "we could not
/// look" and "we looked and there is nothing" stay different answers.
///
/// What the states do not prove is in the [module documentation](self):
/// `Trusted` is a statement about this machine's trust store at check time,
/// not about the program; `Unsigned` does not cover MSIX package signatures;
/// the subject of an `Untrusted` signer is whatever the signer wrote.
pub fn signature_state(outcome: &Result<Option<SignatureInfo>, WinError>) -> (SignatureState, Option<Signer>) {
    match outcome {
        Err(_) => (SignatureState::Unknown, None),
        Ok(None) => (SignatureState::Unsigned, None),
        Ok(Some(info)) if info.signer.trusted => (SignatureState::Trusted, Some(info.signer.clone())),
        Ok(Some(info)) => (SignatureState::Untrusted, Some(info.signer.clone())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::testing::TempFile;

    const TRUST_E_BAD_DIGEST: i32 = 0x8009_6010_u32 as i32;
    const CERT_E_UNTRUSTEDROOT: i32 = 0x800B_0109_u32 as i32;
    const CRYPT_E_FILE_ERROR: i32 = 0x8009_2003_u32 as i32;
    const E_OUTOFMEMORY: i32 = 0x8007_000E_u32 as i32;

    fn subject(text: &str) -> Option<String> {
        Some(text.to_string())
    }

    #[test]
    fn classify_table() {
        assert_eq!(classify(0, subject("Google LLC")), Ok(Verdict::Trusted("Google LLC".to_string())));
        // Trusted without a name is refused rather than reported.
        assert!(matches!(classify(0, None), Err(WinError::Unexpected { .. })));
        assert!(matches!(classify(0, subject("")), Err(WinError::Unexpected { .. })));
        // A signer plus a failure: signed, not trusted.
        assert_eq!(classify(CERT_E_UNTRUSTEDROOT, subject("Evil Corp")), Ok(Verdict::Untrusted(subject("Evil Corp"))));
        assert_eq!(classify(TRUST_E_BAD_DIGEST, subject("Google LLC")), Ok(Verdict::Untrusted(subject("Google LLC"))));
        assert_eq!(classify(TRUST_E_NOSIGNATURE, subject("Odd")), Ok(Verdict::Untrusted(subject("Odd"))));
        // The three "nothing there" codes without a signer.
        for status in [TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_PROVIDER_UNKNOWN] {
            assert_eq!(classify(status, None), Ok(Verdict::Absent));
            assert_eq!(classify(status, subject("")), Ok(Verdict::Absent));
        }
        // Trust failures without a readable signer: present, untrusted.
        assert_eq!(classify(TRUST_E_BAD_DIGEST, None), Ok(Verdict::Untrusted(None)));
        assert_eq!(classify(CERT_E_UNTRUSTEDROOT, None), Ok(Verdict::Untrusted(None)));
        // Environment failures are errors, never "unsigned" and never "untrusted".
        for status in [CRYPT_E_FILE_ERROR, E_OUTOFMEMORY, TRUST_E_SYSTEM_ERROR, -1] {
            assert_eq!(classify(status, None), Err(WinError::Status { api: "WinVerifyTrust", status }));
        }
    }

    #[test]
    fn combine_table() {
        let trusted = |name: &str| Verdict::Trusted(name.to_string());
        let signer = |name: &str, trusted: bool| Signer { subject: name.to_string(), trusted };

        // Trusted embedded: the catalog is irrelevant.
        let result = combine((trusted("A"), 0), None).unwrap();
        assert_eq!((result.signer, result.source, result.status), (signer("A", true), SignatureSource::Embedded, 0));
        // No embedded, trusted catalog.
        let result = combine((Verdict::Absent, TRUST_E_NOSIGNATURE), Some((trusted("Microsoft Windows"), 0))).unwrap();
        assert_eq!(
            (result.signer, result.source, result.status),
            (signer("Microsoft Windows", true), SignatureSource::Catalog, 0)
        );
        // Broken embedded but a valid catalog entry: the valid one wins.
        let result =
            combine((Verdict::Untrusted(subject("A")), CERT_E_UNTRUSTEDROOT), Some((trusted("B"), 0))).unwrap();
        assert_eq!((result.signer, result.source), (signer("B", true), SignatureSource::Catalog));
        // Broken embedded, nothing in catalogs: the embedded finding is reported with its status.
        let result = combine((Verdict::Untrusted(None), TRUST_E_BAD_DIGEST), Some((Verdict::Absent, 0))).unwrap();
        assert_eq!(
            (result.signer, result.source, result.status),
            (signer("", false), SignatureSource::Embedded, TRUST_E_BAD_DIGEST)
        );
        // Broken embedded, catalog not consulted.
        let result = combine((Verdict::Untrusted(subject("A")), CERT_E_UNTRUSTEDROOT), None).unwrap();
        assert_eq!((result.signer, result.source), (signer("A", false), SignatureSource::Embedded));
        // No embedded, untrusted catalog.
        let result = combine(
            (Verdict::Absent, TRUST_E_NOSIGNATURE),
            Some((Verdict::Untrusted(subject("C")), CERT_E_UNTRUSTEDROOT)),
        )
        .unwrap();
        assert_eq!(
            (result.signer, result.source, result.status),
            (signer("C", false), SignatureSource::Catalog, CERT_E_UNTRUSTEDROOT)
        );
        // Nothing anywhere.
        assert_eq!(combine((Verdict::Absent, TRUST_E_NOSIGNATURE), Some((Verdict::Absent, 0))), None);
        assert_eq!(combine((Verdict::Absent, TRUST_E_NOSIGNATURE), None), None);
    }

    #[test]
    fn subject_cleaning() {
        assert_eq!(clean_subject("Google LLC"), "Google LLC");
        assert_eq!(clean_subject("  Evil\r\nCorp\u{7}\t "), "EvilCorp");
        assert_eq!(clean_subject("\u{0}\u{1b}"), "");
        assert_eq!(clean_subject("Ünïcödé GmbH"), "Ünïcödé GmbH");
    }

    #[test]
    fn signature_state_table() {
        let info = |subject: &str, trusted: bool, status: i32| SignatureInfo {
            signer: Signer { subject: subject.to_string(), trusted },
            source: SignatureSource::Embedded,
            status,
        };
        // Errors of every kind: unknown, never unsigned.
        for error in [
            WinError::Status { api: "WinVerifyTrust", status: CRYPT_E_FILE_ERROR },
            WinError::Unexpected { api: "WinVerifyTrust", what: "trusted signature without a readable signer" },
            WinError::InvalidArgument { what: "path is not valid Unicode" },
        ] {
            assert_eq!(signature_state(&Err(error)), (SignatureState::Unknown, None));
        }
        assert_eq!(signature_state(&Ok(None)), (SignatureState::Unsigned, None));
        assert_eq!(
            signature_state(&Ok(Some(info("Example Corp", false, CERT_E_UNTRUSTEDROOT)))),
            (SignatureState::Untrusted, Some(Signer { subject: "Example Corp".to_string(), trusted: false }))
        );
        // A signature whose signer could not be read: still "present, not trusted".
        assert_eq!(
            signature_state(&Ok(Some(info("", false, TRUST_E_BAD_DIGEST)))),
            (SignatureState::Untrusted, Some(Signer { subject: String::new(), trusted: false }))
        );
        assert_eq!(
            signature_state(&Ok(Some(info("Microsoft Windows", true, 0)))),
            (SignatureState::Trusted, Some(Signer { subject: "Microsoft Windows".to_string(), trusted: true }))
        );
        // The pair is the one the model's own helper produces.
        for outcome in [None, Some(info("A", false, 1)), Some(info("B", true, 0))] {
            let mut identity = r13_model::AppIdentity::from_path_only(r"C:\x.exe", r13_model::PathClass::Other);
            identity.set_checked_signer(outcome.clone().map(|info| info.signer));
            assert_eq!(signature_state(&Ok(outcome)), (identity.signature, identity.signer));
        }
    }

    #[test]
    fn missing_file_is_an_error_not_unsigned() {
        let temp = TempFile::with_content("trust-gone", b"x");
        let path = temp.path().to_path_buf();
        drop(temp);
        assert!(matches!(authenticode(&path), Err(WinError::Io { kind: std::io::ErrorKind::NotFound, .. })));
    }

    #[test]
    fn a_plain_data_file_is_unsigned() {
        let temp = TempFile::with_content("trust-text.txt", b"just some text, not an executable\r\n");
        assert_eq!(authenticode_detailed(temp.path()).unwrap(), None);
        let empty = TempFile::with_content("trust-empty.bin", b"");
        assert_eq!(authenticode(empty.path()).unwrap(), None);
    }

    #[test]
    fn the_freshly_built_test_binary_is_unsigned() {
        let own = std::env::current_exe().unwrap();
        assert_eq!(authenticode_detailed(&own).unwrap(), None);
    }

    #[test]
    fn a_windows_component_is_signed_by_microsoft() {
        let windows = std::env::var("SystemRoot").unwrap();
        let notepad = format!(r"{windows}\System32\notepad.exe");
        let info = authenticode_detailed(&notepad).unwrap().expect("notepad.exe is signed");
        assert!(info.signer.trusted, "{info:?}");
        assert!(info.signer.subject.contains("Microsoft"), "{info:?}");
        assert_eq!(info.status, 0);
    }

    #[test]
    #[ignore = "prints where the signatures of Windows components come from, for the report"]
    fn live_signatures() {
        use crate::file::testing::{EMBEDDED_CANDIDATES, embedded_signed_component};
        let windows = std::env::var("SystemRoot").unwrap();
        let notepad = format!(r"{windows}\System32\notepad.exe");
        let info = authenticode_detailed(&notepad).unwrap().expect("notepad.exe is signed");
        println!("notepad.exe: {info:?}");
        assert_eq!(info.source, SignatureSource::Catalog);

        for relative in EMBEDDED_CANDIDATES {
            let outcome = authenticode_detailed(format!(r"{windows}\{relative}"));
            let summary = outcome.map(|found| found.map(|info| (info.source, info.signer.trusted, info.status)));
            println!("{relative}: {summary:?}");
        }
        let embedded = embedded_signed_component();
        let info = authenticode_detailed(&embedded).unwrap().expect("the component is signed");
        assert_eq!(info.source, SignatureSource::Embedded);
        assert!(info.signer.trusted);
        assert!(info.signer.subject.contains("Microsoft"), "{info:?}");

        // A copy of a signed file with one byte changed must not be trusted.
        let mut bytes = std::fs::read(&embedded).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0xFF;
        let tampered = TempFile::with_content("trust-tampered.exe", &bytes);
        let info = authenticode_detailed(tampered.path()).unwrap().expect("a signature is still present");
        println!("tampered copy of a Windows component: {info:?}");
        assert!(!info.signer.trusted);
        assert_eq!(info.source, SignatureSource::Embedded);
        assert_ne!(info.status, 0);

        let own = std::env::current_exe().unwrap();
        println!("own test binary: {:?}", authenticode_detailed(&own).unwrap());
    }
}
