//! The numeric file version from a module's version resource.
//!
//! # Why the file is parsed here instead of asking `GetFileVersionInfoW`
//!
//! Windows applies its "version lie" compatibility behaviour to
//! `GetFileVersionInfoW`: in a process whose manifest does not declare
//! support for the running Windows release, the fixed version of system
//! modules is reported with a major.minor of `6.2`. This was observed with
//! this crate's own (unmanifested) test binary: `kernel32.dll` came back as
//! `6.2.26100.x` instead of `10.0.26100.x`. A library must not report
//! different facts depending on its host's manifest, so the version resource
//! is read straight from the file with ordinary, bounded reads. As a side
//! effect the file is never mapped into the process, and the version is taken
//! through the same handle as the hash and the signature.
//!
//! # Algorithm
//!
//! All integers are little-endian; every read is at an absolute offset and a
//! short read anywhere ends the search with `None`.
//!
//! 1. DOS header: bytes 0..2 are `MZ`; `e_lfanew` is the `u32` at `0x3C`.
//! 2. At `e_lfanew`: `PE\0\0`, then the COFF header. `NumberOfSections` must
//!    be 1..=96; `SizeOfOptionalHeader` locates the section table.
//! 3. Optional header: magic `0x10B` (PE32, data directories at +96) or
//!    `0x20B` (PE32+, at +112). `NumberOfRvaAndSizes` must be at least 3 and
//!    directory 2 (resources) must lie inside the optional header and be
//!    non-empty.
//! 4. Section table: an RVA is translated to a file offset through the first
//!    section whose raw data contains it
//!    (`VirtualAddress <= rva < VirtualAddress + SizeOfRawData`,
//!    offset = `PointerToRawData + (rva - VirtualAddress)`).
//! 5. Resource tree, three levels below the root directory: the entry with
//!    numeric id 16 (`RT_VERSION`), below it the entry with numeric id 1
//!    (`VS_VERSION_INFO`), below it the first entry (first language). The
//!    first two must be subdirectories, the third a data entry. At most
//!    4096 entries of a directory are examined.
//! 6. The data entry gives the RVA and size of the `VS_VERSIONINFO` block.
//!    Its first 56 bytes are read: `wValueLength` (offset 2) must be at least
//!    52, the key (offset 6) must be `VS_VERSION_INFO`, the
//!    `VS_FIXEDFILEINFO` signature (offset 40) must be `0xFEEF04BD`. The
//!    result is `dwFileVersionMS` (offset 48) and `dwFileVersionLS`
//!    (offset 52), printed as `major.minor.build.revision`.
//!
//! # Limits
//!
//! * Only PE files (PE32 and PE32+). 16-bit modules and anything else: `None`.
//! * Only the fixed (binary) file version; the version *strings* of the
//!   resource are not read.
//! * Files whose headers rely on loader leniencies (sections that overlap the
//!   headers, raw offsets that are not multiples of the file alignment) may
//!   yield `None` although Windows can load them.
//! * The value is whatever the file's author wrote. It is descriptive, not
//!   evidence of anything, and must never be used to grant trust.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use super::hash::open_for_inspection;

/// Largest number of sections a PE file may declare (the loader's own limit).
const MAX_SECTIONS: usize = 96;

/// Most entries of one resource directory that are examined.
const MAX_DIRECTORY_ENTRIES: usize = 4096;

/// Resource type id of version resources.
const RT_VERSION: u32 = 16;

/// Resource name id of the version resource.
const VS_VERSION_INFO_ID: u32 = 1;

/// `VS_FIXEDFILEINFO::dwSignature`.
const FIXED_INFO_SIGNATURE: u32 = 0xFEEF_04BD;

/// `sizeof(VS_FIXEDFILEINFO)`.
const FIXED_INFO_BYTES: usize = 52;

/// Bytes of `VS_VERSIONINFO` needed to reach `dwFileVersionLS`:
/// 6 (three words) + 32 (key) + 2 (padding) + 16 (signature, structure
/// version, file version MS and LS).
const VERSION_PREFIX_BYTES: usize = 56;

/// High bit of a resource directory entry's `OffsetToData`: it is a subdirectory.
const SUBDIRECTORY: u32 = 0x8000_0000;

/// The part of a section header needed to translate RVAs.
#[derive(Clone, Copy, Debug)]
struct Section {
    virtual_address: u32,
    raw_size: u32,
    raw_offset: u32,
}

/// Formats the two version DWORDs as `major.minor.build.revision`.
fn format_version(most_significant: u32, least_significant: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        most_significant >> 16,
        most_significant & 0xFFFF,
        least_significant >> 16,
        least_significant & 0xFFFF
    )
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes(slice.try_into().ok()?))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

/// Reads exactly `N` bytes at the absolute `offset`; `None` on any shortfall.
fn read_at<const N: usize>(reader: &mut (impl Read + Seek), offset: u64) -> Option<[u8; N]> {
    let mut buffer = [0u8; N];
    reader.seek(SeekFrom::Start(offset)).ok()?;
    reader.read_exact(&mut buffer).ok()?;
    Some(buffer)
}

/// Step 4: RVA → file offset.
fn rva_to_offset(sections: &[Section], rva: u32) -> Option<u64> {
    sections.iter().find_map(|section| {
        let delta = rva.checked_sub(section.virtual_address)?;
        (delta < section.raw_size).then(|| u64::from(section.raw_offset) + u64::from(delta))
    })
}

/// Looks through the resource directory at file offset `directory` and
/// returns the `OffsetToData` field of the entry with numeric id `wanted`,
/// or of the first entry when `wanted` is `None`.
fn find_entry(reader: &mut (impl Read + Seek), directory: u64, wanted: Option<u32>) -> Option<u32> {
    let header: [u8; 16] = read_at(reader, directory)?;
    let named = usize::from(u16_at(&header, 12)?);
    let numbered = usize::from(u16_at(&header, 14)?);
    let examined = (named + numbered).min(MAX_DIRECTORY_ENTRIES);
    let mut entries = vec![0u8; examined * 8];
    reader.seek(SeekFrom::Start(directory.checked_add(16)?)).ok()?;
    reader.read_exact(&mut entries).ok()?;
    entries.as_chunks::<8>().0.iter().find_map(|entry| {
        let name = u32_at(entry, 0)?;
        let target = u32_at(entry, 4)?;
        match wanted {
            None => Some(target),
            // Named entries have the high bit set, so equality with an id
            // (always below 2^31 here) selects numeric entries only.
            Some(id) => (name == id).then_some(target),
        }
    })
}

/// Steps 1–5 and the data entry of step 6: file offset and size of the
/// `VS_VERSIONINFO` block.
fn locate_version_block(reader: &mut (impl Read + Seek)) -> Option<(u64, u32)> {
    let dos: [u8; 64] = read_at(reader, 0)?;
    if dos.get(..2)? != b"MZ" {
        return None;
    }
    let pe_offset = u64::from(u32_at(&dos, 0x3C)?);
    let coff: [u8; 24] = read_at(reader, pe_offset)?;
    if coff.get(..4)? != b"PE\0\0" {
        return None;
    }
    let section_count = usize::from(u16_at(&coff, 6)?);
    let optional_size = u64::from(u16_at(&coff, 20)?);
    if section_count == 0 || section_count > MAX_SECTIONS {
        return None;
    }

    let optional_offset = pe_offset + 24;
    let magic: [u8; 2] = read_at(reader, optional_offset)?;
    let directories_at: u64 = match u16::from_le_bytes(magic) {
        0x10B => 96,
        0x20B => 112,
        _ => return None,
    };
    // Directory 2 (resources) must be inside the optional header.
    if directories_at + 3 * 8 > optional_size {
        return None;
    }
    let directory_count: [u8; 4] = read_at(reader, optional_offset + directories_at - 4)?;
    if u32::from_le_bytes(directory_count) < 3 {
        return None;
    }
    let resources: [u8; 8] = read_at(reader, optional_offset + directories_at + 2 * 8)?;
    let resources_rva = u32_at(&resources, 0)?;
    if resources_rva == 0 || u32_at(&resources, 4)? == 0 {
        return None;
    }

    let section_table = optional_offset + optional_size;
    let mut sections = Vec::with_capacity(section_count);
    for index in 0..section_count {
        let raw: [u8; 40] = read_at(reader, section_table + index as u64 * 40)?;
        sections.push(Section {
            virtual_address: u32_at(&raw, 12)?,
            raw_size: u32_at(&raw, 16)?,
            raw_offset: u32_at(&raw, 20)?,
        });
    }
    let root = rva_to_offset(&sections, resources_rva)?;

    // Offsets inside the resource tree are relative to its root.
    let subdirectory = |target: u32| (target & SUBDIRECTORY != 0).then(|| root + u64::from(target & !SUBDIRECTORY));
    let types = subdirectory(find_entry(reader, root, Some(RT_VERSION))?)?;
    let names = subdirectory(find_entry(reader, types, Some(VS_VERSION_INFO_ID))?)?;
    let leaf = find_entry(reader, names, None)?;
    if leaf & SUBDIRECTORY != 0 {
        return None;
    }
    let data_entry: [u8; 16] = read_at(reader, root + u64::from(leaf))?;
    let offset = rva_to_offset(&sections, u32_at(&data_entry, 0)?)?;
    Some((offset, u32_at(&data_entry, 4)?))
}

/// Step 6: the fixed file version from the first bytes of a `VS_VERSIONINFO` block.
fn parse_fixed_version(block: &[u8]) -> Option<String> {
    if usize::from(u16_at(block, 2)?) < FIXED_INFO_BYTES {
        return None;
    }
    let key = block.get(6..38)?;
    let expected = "VS_VERSION_INFO\0".encode_utf16().flat_map(u16::to_le_bytes);
    if !key.iter().copied().eq(expected) {
        return None;
    }
    if u32_at(block, 40)? != FIXED_INFO_SIGNATURE {
        return None;
    }
    Some(format_version(u32_at(block, 48)?, u32_at(block, 52)?))
}

/// The fixed file version of the PE image that `reader` yields.
/// See the [module documentation](self).
pub(crate) fn version_from_reader(reader: &mut (impl Read + Seek)) -> Option<String> {
    let (offset, size) = locate_version_block(reader)?;
    if (size as usize) < VERSION_PREFIX_BYTES {
        return None;
    }
    let block: [u8; VERSION_PREFIX_BYTES] = read_at(reader, offset)?;
    parse_fixed_version(&block)
}

/// The fixed file version of an already opened file.
pub(crate) fn file_version_opened(file: &mut File) -> Option<String> {
    version_from_reader(file)
}

/// The binary file version (`VS_FIXEDFILEINFO::dwFileVersion`) of the PE
/// file at `path`, formatted as `major.minor.build.revision`.
///
/// `None` when the file cannot be opened or read, is not a PE image, has no
/// version resource, or the resource is malformed. The file is read with
/// ordinary bounded reads (a few hundred bytes plus at most three resource
/// directories of at most 4096 entries each); it is neither mapped
/// nor loaded, and no code of it runs. Unlike `GetFileVersionInfoW` the
/// result does not depend on the calling process's manifest.
///
/// See the [module documentation](self) for the algorithm and its limits.
pub fn file_version(path: impl AsRef<Path>) -> Option<String> {
    let (mut file, _write_locked) = open_for_inspection(path.as_ref()).ok()?;
    file_version_opened(&mut file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::testing::TempFile;
    use std::io::Cursor;

    /// Knobs of the synthetic PE image built by [`image`].
    #[derive(Clone, Copy)]
    struct Shape {
        /// PE32+ instead of PE32.
        plus: bool,
        /// Resource type id of the first-level entry.
        type_id: u32,
        /// Resource name id of the second-level entry.
        name_id: u32,
        /// Number of named entries placed before the version entry at the first level.
        named_before: u16,
        /// `NumberOfRvaAndSizes`.
        directory_count: u32,
    }

    const PLAIN: Shape =
        Shape { plus: false, type_id: RT_VERSION, name_id: VS_VERSION_INFO_ID, named_before: 0, directory_count: 16 };

    const SECTION_RVA: u32 = 0x2000;
    const SECTION_FILE_OFFSET: u32 = 0x400;

    fn put16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// A `VS_VERSIONINFO` block with the given version and nothing after the fixed part.
    fn version_block(most_significant: u32, least_significant: u32) -> Vec<u8> {
        let mut block = vec![0u8; 40 + FIXED_INFO_BYTES];
        put16(&mut block, 0, (40 + FIXED_INFO_BYTES) as u16);
        put16(&mut block, 2, FIXED_INFO_BYTES as u16);
        for (index, unit) in "VS_VERSION_INFO\0".encode_utf16().enumerate() {
            put16(&mut block, 6 + index * 2, unit);
        }
        put32(&mut block, 40, FIXED_INFO_SIGNATURE);
        put32(&mut block, 44, 0x0001_0000);
        put32(&mut block, 48, most_significant);
        put32(&mut block, 52, least_significant);
        block
    }

    /// The resource section: three directory levels, a data entry and the block.
    fn resource_section(shape: Shape, block: &[u8]) -> Vec<u8> {
        let named = usize::from(shape.named_before);
        let level_one = 16 + (named + 1) * 8;
        let level_two = level_one + 16 + 8;
        let level_three = level_two + 16 + 8;
        let data_entry = level_three;
        let data = data_entry + 16;
        let mut section = vec![0u8; data + block.len()];
        // Level 1: optional named entries (pointing nowhere useful), then the type entry.
        put16(&mut section, 12, shape.named_before);
        put16(&mut section, 14, 1);
        for index in 0..named {
            put32(&mut section, 16 + index * 8, SUBDIRECTORY | 0x7000);
            put32(&mut section, 16 + index * 8 + 4, SUBDIRECTORY | 0x7000);
        }
        put32(&mut section, 16 + named * 8, shape.type_id);
        put32(&mut section, 16 + named * 8 + 4, SUBDIRECTORY | level_one as u32);
        // Level 2: the name entry.
        put16(&mut section, level_one + 14, 1);
        put32(&mut section, level_one + 16, shape.name_id);
        put32(&mut section, level_one + 20, SUBDIRECTORY | level_two as u32);
        // Level 3: one language, pointing at the data entry.
        put16(&mut section, level_two + 14, 1);
        put32(&mut section, level_two + 16, 0x0409);
        put32(&mut section, level_two + 20, data_entry as u32);
        // Data entry: RVA and size of the block.
        put32(&mut section, data_entry, SECTION_RVA + data as u32);
        put32(&mut section, data_entry + 4, block.len() as u32);
        section[data..].copy_from_slice(block);
        section
    }

    /// A minimal PE image with one section that holds the resources.
    fn image(shape: Shape, block: &[u8]) -> Vec<u8> {
        let section = resource_section(shape, block);
        let pe_offset = 0x80usize;
        let directories_at = if shape.plus { 112 } else { 96 };
        let optional_size = directories_at + 16 * 8;
        let optional_offset = pe_offset + 24;
        let section_table = optional_offset + optional_size;
        let mut file = vec![0u8; SECTION_FILE_OFFSET as usize];
        file[..2].copy_from_slice(b"MZ");
        put32(&mut file, 0x3C, pe_offset as u32);
        file[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");
        put16(&mut file, pe_offset + 6, 1);
        put16(&mut file, pe_offset + 20, optional_size as u16);
        put16(&mut file, optional_offset, if shape.plus { 0x20B } else { 0x10B });
        put32(&mut file, optional_offset + directories_at - 4, shape.directory_count);
        put32(&mut file, optional_offset + directories_at + 16, SECTION_RVA);
        put32(&mut file, optional_offset + directories_at + 20, section.len() as u32);
        file[section_table..section_table + 5].copy_from_slice(b".rsrc");
        put32(&mut file, section_table + 8, section.len() as u32);
        put32(&mut file, section_table + 12, SECTION_RVA);
        put32(&mut file, section_table + 16, section.len() as u32);
        put32(&mut file, section_table + 20, SECTION_FILE_OFFSET);
        file.extend_from_slice(&section);
        file
    }

    fn version_of(bytes: &[u8]) -> Option<String> {
        version_from_reader(&mut Cursor::new(bytes))
    }

    #[test]
    fn version_formatting() {
        assert_eq!(format_version(0x000A_0000, 0x6658_1234), "10.0.26200.4660");
        assert_eq!(format_version(0, 0), "0.0.0.0");
        assert_eq!(format_version(u32::MAX, u32::MAX), "65535.65535.65535.65535");
    }

    #[test]
    fn fixed_version_block_rules() {
        let good = version_block(0x0001_0002, 0x0003_0004);
        assert_eq!(parse_fixed_version(&good).as_deref(), Some("1.2.3.4"));
        // Only the first 56 bytes are needed.
        assert_eq!(parse_fixed_version(&good[..VERSION_PREFIX_BYTES]).as_deref(), Some("1.2.3.4"));
        assert_eq!(parse_fixed_version(&good[..VERSION_PREFIX_BYTES - 1]), None);
        assert_eq!(parse_fixed_version(&[]), None);

        let mut no_value = good.clone();
        put16(&mut no_value, 2, 0);
        assert_eq!(parse_fixed_version(&no_value), None);
        let mut short_value = good.clone();
        put16(&mut short_value, 2, FIXED_INFO_BYTES as u16 - 1);
        assert_eq!(parse_fixed_version(&short_value), None);
        let mut wrong_key = good.clone();
        wrong_key[6] = b'X';
        assert_eq!(parse_fixed_version(&wrong_key), None);
        let mut wrong_signature = good;
        put32(&mut wrong_signature, 40, 0xFEEF_04BE);
        assert_eq!(parse_fixed_version(&wrong_signature), None);
    }

    #[test]
    fn synthetic_images_of_both_formats() {
        let block = version_block(0x007B_0000, 0x1A2B_0007);
        assert_eq!(version_of(&image(PLAIN, &block)).as_deref(), Some("123.0.6699.7"));
        assert_eq!(version_of(&image(Shape { plus: true, ..PLAIN }, &block)).as_deref(), Some("123.0.6699.7"));
        // Named entries in front of the version entry are skipped.
        assert_eq!(version_of(&image(Shape { named_before: 3, ..PLAIN }, &block)).as_deref(), Some("123.0.6699.7"));
    }

    #[test]
    fn images_without_a_usable_version_resource() {
        let block = version_block(1, 2);
        // No RT_VERSION type, or a version resource under another name id.
        assert_eq!(version_of(&image(Shape { type_id: 3, ..PLAIN }, &block)), None);
        assert_eq!(version_of(&image(Shape { name_id: 2, ..PLAIN }, &block)), None);
        // Too few data directories to have a resource directory.
        assert_eq!(version_of(&image(Shape { directory_count: 2, ..PLAIN }, &block)), None);
        // A block too small to hold the fixed part.
        assert_eq!(version_of(&image(PLAIN, &block[..VERSION_PREFIX_BYTES - 1])), None);

        let good = image(PLAIN, &block);
        let pe_offset = 0x80usize;
        let mutate = |change: &dyn Fn(&mut Vec<u8>)| {
            let mut copy = good.clone();
            change(&mut copy);
            version_of(&copy)
        };
        assert_eq!(mutate(&|file| file[0] = b'Z'), None, "DOS signature");
        assert_eq!(mutate(&|file| file[pe_offset] = b'X'), None, "PE signature");
        assert_eq!(mutate(&|file| put32(file, 0x3C, u32::MAX)), None, "e_lfanew beyond the file");
        assert_eq!(mutate(&|file| put16(file, pe_offset + 6, 0)), None, "no sections");
        assert_eq!(mutate(&|file| put16(file, pe_offset + 6, 97)), None, "too many sections");
        assert_eq!(mutate(&|file| put16(file, pe_offset + 24, 0x107)), None, "ROM image magic");
        assert_eq!(
            mutate(&|file| put16(file, pe_offset + 20, 96 + 16)),
            None,
            "optional header too small for directory 2"
        );
        assert_eq!(mutate(&|file| put32(file, pe_offset + 24 + 96 + 16, 0)), None, "no resource directory");
        assert_eq!(
            mutate(&|file| put32(file, pe_offset + 24 + 96 + 16, 0x9000)),
            None,
            "resource RVA outside every section"
        );
        // The first-level entry claims to be data, not a subdirectory.
        assert_eq!(
            mutate(&|file| put32(file, SECTION_FILE_OFFSET as usize + 20, 0x18)),
            None,
            "type entry is not a directory"
        );
        // A directory that claims 65535 + 65535 entries in a file that does not hold them.
        assert_eq!(
            mutate(&|file| {
                put16(file, SECTION_FILE_OFFSET as usize + 12, u16::MAX);
                put16(file, SECTION_FILE_OFFSET as usize + 14, u16::MAX);
            }),
            None,
            "entry count beyond the file"
        );
        // Unchanged, the image is fine.
        assert_eq!(mutate(&|_| {}).as_deref(), Some("0.1.0.2"));
    }

    #[test]
    fn truncation_at_any_length_never_panics_and_never_invents() {
        let full = image(Shape { plus: true, named_before: 2, ..PLAIN }, &version_block(0x0005_0006, 0x0007_0008));
        // Everything up to and including dwFileVersionLS is needed.
        let needed = full.len() - (40 + FIXED_INFO_BYTES) + VERSION_PREFIX_BYTES;
        for length in 0..full.len() {
            let result = version_of(&full[..length]);
            if length < needed {
                assert_eq!(result, None, "truncated to {length} bytes");
            } else {
                assert_eq!(result.as_deref(), Some("5.6.7.8"), "truncated to {length} bytes");
            }
        }
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        // A deterministic pseudo-random walk over header-shaped garbage.
        let base = image(PLAIN, &version_block(1, 2));
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..2000 {
            let mut copy = base.clone();
            for _ in 0..4 {
                state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                let position = (state >> 33) as usize % copy.len();
                copy[position] = (state >> 24) as u8;
            }
            // Any answer is acceptable; reaching the end of the loop is the test.
            let _ = version_of(&copy);
        }
    }

    #[test]
    fn a_system_module_reports_its_true_version() {
        let windows = std::env::var("SystemRoot").unwrap();
        let version =
            file_version(format!(r"{windows}\System32\kernel32.dll")).expect("kernel32.dll has a version resource");
        let parts: Vec<&str> = version.split('.').collect();
        assert_eq!(parts.len(), 4, "{version}");
        assert!(parts.iter().all(|part| part.parse::<u16>().is_ok()), "{version}");
        // Not the 6.2 that GetFileVersionInfoW reports to this unmanifested test binary.
        assert!(version.starts_with("10.0."), "{version}");
        assert!(file_version(format!(r"{windows}\System32\notepad.exe")).is_some());
    }

    #[test]
    fn files_without_a_version_resource_have_none() {
        let text = TempFile::with_content("version-none.txt", b"no resources here");
        assert_eq!(file_version(text.path()), None);
        let empty = TempFile::with_content("version-empty.bin", b"");
        assert_eq!(file_version(empty.path()), None);
        let path = text.path().to_path_buf();
        drop(text);
        assert_eq!(file_version(&path), None);
        assert_eq!(file_version("bad\0path"), None);
        // The test binary itself is a PE image without a version resource.
        assert_eq!(file_version(std::env::current_exe().unwrap()), None);
    }

    #[test]
    fn a_synthetic_image_on_disk_is_read_through_the_file_api() {
        let temp =
            TempFile::with_content("version-synthetic.dll", &image(PLAIN, &version_block(0x0002_0003, 0x0004_0005)));
        assert_eq!(file_version(temp.path()).as_deref(), Some("2.3.4.5"));
    }
}
