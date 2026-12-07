//! Checks the built `radar13-setup.exe` against the crate documentation,
//! section *The executable*: the embedded manifest asks for elevation, no C
//! runtime DLL is imported, and every imported DLL other than
//! `kernel32.dll`, `ntdll.dll` and API sets is delay-loaded.
//!
//! The file is read as a PE32+ image with a minimal reader written for this
//! test (DOS header, COFF header, data directories, section table, import,
//! delay-import and resource directories).

#![cfg(all(windows, target_env = "msvc"))]

/// Most descriptors or resource entries read from one table.
const MAX_ENTRIES: usize = 512;

struct Image {
    bytes: Vec<u8>,
    /// (virtual address, virtual size, raw offset, raw size) per section.
    sections: Vec<(u32, u32, u32, u32)>,
    /// (RVA, size) of the data directories.
    directories: Vec<(u32, u32)>,
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]])
}

impl Image {
    fn read(path: &str) -> Image {
        let bytes = std::fs::read(path).expect("the built program");
        assert_eq!(&bytes[..2], b"MZ");
        let pe = u32_at(&bytes, 0x3C) as usize;
        assert_eq!(&bytes[pe..pe + 4], b"PE\0\0");
        let coff = pe + 4;
        let section_count = u16_at(&bytes, coff + 2) as usize;
        let optional_size = u16_at(&bytes, coff + 16) as usize;
        let optional = coff + 20;
        assert_eq!(u16_at(&bytes, optional), 0x20B, "PE32+");
        let directory_count = (u32_at(&bytes, optional + 108) as usize).min(16);
        let directories = (0..directory_count)
            .map(|i| (u32_at(&bytes, optional + 112 + i * 8), u32_at(&bytes, optional + 116 + i * 8)))
            .collect();
        let table = optional + optional_size;
        let sections = (0..section_count)
            .map(|i| {
                let at = table + i * 40;
                (u32_at(&bytes, at + 12), u32_at(&bytes, at + 8), u32_at(&bytes, at + 20), u32_at(&bytes, at + 16))
            })
            .collect();
        Image { bytes, sections, directories }
    }

    fn offset(&self, rva: u32) -> usize {
        for &(address, virtual_size, raw, raw_size) in &self.sections {
            if rva >= address && rva < address + virtual_size.max(raw_size) {
                return (rva - address + raw) as usize;
            }
        }
        panic!("RVA {rva:#x} is in no section");
    }

    fn c_string(&self, rva: u32) -> String {
        let start = self.offset(rva);
        let end = self.bytes[start..].iter().position(|byte| *byte == 0).map_or(self.bytes.len(), |n| start + n);
        String::from_utf8_lossy(&self.bytes[start..end]).to_lowercase()
    }

    /// Names of the DLLs of the import directory (index 1).
    fn imports(&self) -> Vec<String> {
        let (rva, _) = self.directories[1];
        let mut names = Vec::new();
        for index in 0..MAX_ENTRIES {
            let at = self.offset(rva) + index * 20;
            let name = u32_at(&self.bytes, at + 12);
            if name == 0 {
                return names;
            }
            names.push(self.c_string(name));
        }
        panic!("more than {MAX_ENTRIES} import descriptors");
    }

    /// Names of the DLLs of the delay-import directory (index 13).
    fn delay_imports(&self) -> Vec<String> {
        let (rva, size) = self.directories[13];
        let mut names = Vec::new();
        if rva == 0 || size == 0 {
            return names;
        }
        for index in 0..MAX_ENTRIES {
            let at = self.offset(rva) + index * 32;
            let name = u32_at(&self.bytes, at + 4);
            if name == 0 {
                return names;
            }
            names.push(self.c_string(name));
        }
        panic!("more than {MAX_ENTRIES} delay-import descriptors");
    }

    /// The bytes of resource `type_id`/`name_id` (first language).
    fn resource(&self, type_id: u32, name_id: u32) -> Option<Vec<u8>> {
        let (rva, _) = self.directories[2];
        if rva == 0 {
            return None;
        }
        let root = self.offset(rva);
        let entry = |directory: usize, id: u32| -> Option<u32> {
            let named = u16_at(&self.bytes, directory + 12) as usize;
            let ids = u16_at(&self.bytes, directory + 14) as usize;
            (0..(named + ids).min(MAX_ENTRIES)).find_map(|i| {
                let at = directory + 16 + i * 8;
                (u32_at(&self.bytes, at) == id).then(|| u32_at(&self.bytes, at + 4))
            })
        };
        let first = |directory: usize| -> u32 { u32_at(&self.bytes, directory + 16 + 4) };
        let types = entry(root, type_id)?;
        let names = entry(root + (types & 0x7FFF_FFFF) as usize, name_id)?;
        let languages = root + (names & 0x7FFF_FFFF) as usize;
        let data = root + (first(languages) & 0x7FFF_FFFF) as usize;
        let (data_rva, data_size) = (u32_at(&self.bytes, data), u32_at(&self.bytes, data + 4) as usize);
        let start = self.offset(data_rva);
        Some(self.bytes[start..start + data_size].to_vec())
    }
}

fn program() -> Image {
    Image::read(env!("CARGO_BIN_EXE_radar13-setup"))
}

#[test]
fn the_manifest_requires_an_administrator() {
    let manifest = program().resource(24, 1).expect("an RT_MANIFEST resource with id 1");
    let text = String::from_utf8_lossy(&manifest);
    assert!(text.contains("requestedExecutionLevel"), "{text}");
    assert!(text.contains("requireAdministrator"), "{text}");
}

#[test]
fn only_kernel32_ntdll_and_api_sets_load_at_start() {
    let imports = program().imports();
    assert!(imports.iter().any(|name| name == "kernel32.dll"), "{imports:?}");
    for name in &imports {
        assert!(
            name == "kernel32.dll" || name == "ntdll.dll" || name.starts_with("api-ms-win-"),
            "{name} would be loaded before main, searched in the program's folder first: {imports:?}"
        );
    }
    assert!(!imports.iter().any(|name| name.starts_with("vcruntime") || name.starts_with("msvcp")), "{imports:?}");
}

#[test]
fn the_other_dlls_are_delay_loaded() {
    let delayed = program().delay_imports();
    assert!(!delayed.is_empty(), "the program calls advapi32, shell32 and user32");
    for name in ["advapi32.dll", "shell32.dll", "user32.dll"] {
        assert!(delayed.iter().any(|known| known == name), "{name}: {delayed:?}");
    }
    for name in &delayed {
        assert!(!name.starts_with("vcruntime"), "{delayed:?}");
    }
}
