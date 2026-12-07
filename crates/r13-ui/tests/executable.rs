//! Checks the built `radar13.exe` against `build.rs`: the program imports
//! no C runtime DLL (`vcruntime*`, `msvcp*`), only API sets of the universal
//! C runtime, and no `WebView2Loader.dll` (the loader is linked statically),
//! so it starts on a computer without the Visual C++ redistributable and
//! nothing next to the program is searched for.
//!
//! The file is read as a PE32+ image with a minimal reader written for this
//! test (DOS header, COFF header, data directories, section table, import
//! directory and CFG load configuration), with every offset checked against
//! the file's length. Set `R13_UI_EXE` to verify a release/package binary. The
//! same reader checks `radar13-service.exe` (`r13-service`,
//! `tests/executable.rs`).

#![cfg(all(windows, target_env = "msvc"))]

/// Most import descriptors read.
const MAX_IMPORTS: usize = 512;

struct Image {
    bytes: Vec<u8>,
    /// (virtual address, virtual size, raw offset, raw size, permissions) per section.
    sections: Vec<(u32, u32, u32, u32, u32)>,
    /// RVA of the import directory.
    imports_rva: u32,
    resources_rva: u32,
    image_base: u64,
    dll_characteristics: u16,
    load_config_rva: u32,
    load_config_size: u32,
}

fn binary_path() -> std::path::PathBuf {
    std::env::var_os("R13_UI_EXE").map(std::path::PathBuf::from).unwrap_or_else(|| env!("CARGO_BIN_EXE_radar13").into())
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    let field = bytes.get(offset..offset + 2).expect("inside the file");
    u16::from_le_bytes([field[0], field[1]])
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    let field = bytes.get(offset..offset + 4).expect("inside the file");
    u32::from_le_bytes([field[0], field[1], field[2], field[3]])
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    let field = bytes.get(offset..offset + 8).expect("inside the file");
    u64::from_le_bytes(field.try_into().expect("eight bytes"))
}

impl Image {
    fn read(path: impl AsRef<std::path::Path>) -> Image {
        let bytes = std::fs::read(path).expect("the built program");
        assert_eq!(bytes.get(..2), Some(&b"MZ"[..]));
        let pe = u32_at(&bytes, 0x3C) as usize;
        assert_eq!(bytes.get(pe..pe + 4), Some(&b"PE\0\0"[..]));
        let coff = pe + 4;
        let section_count = u16_at(&bytes, coff + 2) as usize;
        let optional_size = u16_at(&bytes, coff + 16) as usize;
        let optional = coff + 20;
        assert_eq!(u16_at(&bytes, optional), 0x20B, "PE32+");
        let imports_rva = u32_at(&bytes, optional + 112 + 8);
        let resources_rva = u32_at(&bytes, optional + 112 + 16);
        let image_base = u64_at(&bytes, optional + 24);
        let dll_characteristics = u16_at(&bytes, optional + 70);
        let load_config_rva = u32_at(&bytes, optional + 112 + 10 * 8);
        let load_config_size = u32_at(&bytes, optional + 112 + 10 * 8 + 4);
        let table = optional + optional_size;
        let sections = (0..section_count)
            .map(|i| {
                let at = table + i * 40;
                (
                    u32_at(&bytes, at + 12),
                    u32_at(&bytes, at + 8),
                    u32_at(&bytes, at + 20),
                    u32_at(&bytes, at + 16),
                    u32_at(&bytes, at + 36),
                )
            })
            .collect();
        Image {
            bytes,
            sections,
            imports_rva,
            resources_rva,
            image_base,
            dll_characteristics,
            load_config_rva,
            load_config_size,
        }
    }

    fn offset(&self, rva: u32) -> usize {
        self.sections
            .iter()
            .find(|&&(address, _, _, raw_size, _)| {
                rva >= address && u64::from(rva) < u64::from(address) + u64::from(raw_size)
            })
            .map(|&(address, _, raw, _, _)| (rva - address + raw) as usize)
            .expect("the RVA lies in a section")
    }

    fn permissions(&self, rva: u32) -> u32 {
        self.sections
            .iter()
            .find(|&&(address, virtual_size, _, raw_size, _)| {
                rva >= address && u64::from(rva) < u64::from(address) + u64::from(virtual_size.max(raw_size))
            })
            .map(|section| section.4)
            .expect("the RVA lies in a section")
    }

    fn rva_of_va(&self, va: u64) -> u32 {
        u32::try_from(va.checked_sub(self.image_base).expect("VA follows image base")).expect("VA lies in the image")
    }

    /// Check the final linker's CFG output, not just a Cargo configuration flag.
    fn assert_cfg(&self) {
        // IMAGE_LOAD_CONFIG_DIRECTORY64 offsets from winnt.h; PE data directory 10.
        // https://learn.microsoft.com/windows/win32/secbp/pe-metadata
        assert_eq!(self.dll_characteristics & 0x0160, 0x0160, "NX compatible, dynamic base and high-entropy ASLR");
        assert_ne!(self.dll_characteristics & 0x4000, 0, "IMAGE_DLLCHARACTERISTICS_GUARD_CF");
        assert_ne!(self.load_config_rva, 0, "load configuration directory");
        assert!(self.load_config_size >= 148, "load config includes GuardFlags");
        let at = self.offset(self.load_config_rva);
        assert!(u32_at(&self.bytes, at) >= 148, "load config structure includes GuardFlags");
        let flags = u32_at(&self.bytes, at + 144);
        assert_eq!(flags & 0x500, 0x500, "CFG instrumented and function table present: {flags:#x}");
        let check = u64_at(&self.bytes, at + 112);
        let dispatch = u64_at(&self.bytes, at + 120);
        assert!(check != 0 || dispatch != 0, "CFG runtime check/dispatch pointer");
        for pointer in [check, dispatch].into_iter().filter(|value| *value != 0) {
            let rva = self.rva_of_va(pointer);
            let _ = u64_at(&self.bytes, self.offset(rva));
            assert_eq!(self.permissions(rva) & 0x8000_0000, 0, "CFG pointer slot must be read-only");
        }
        let table = self.rva_of_va(u64_at(&self.bytes, at + 128));
        let count = usize::try_from(u64_at(&self.bytes, at + 136)).expect("CFG target count");
        let stride = 4 + ((flags >> 28) as usize);
        assert!(count > 0 && count <= self.bytes.len() / stride, "nonempty, bounded CFG target count: {count}");
        assert_eq!(self.permissions(table) & 0x8000_0000, 0, "CFG target metadata must be read-only");
        let start = self.offset(table);
        let entries = self
            .bytes
            .get(start..start.checked_add(count.checked_mul(stride).expect("CFG size")).expect("CFG end"))
            .expect("complete CFG table in the file");
        let mut previous = None;
        for entry in entries.chunks_exact(stride) {
            let target = u32_at(entry, 0);
            if let Some(previous) = previous {
                assert!(target > previous, "CFG targets must be strictly sorted");
            }
            assert_ne!(self.permissions(target) & 0x2000_0000, 0, "CFG target must be executable");
            previous = Some(target);
        }
    }

    fn c_string(&self, rva: u32) -> String {
        let start = self.offset(rva);
        let rest = self.bytes.get(start..).expect("inside the file");
        let end = rest.iter().position(|byte| *byte == 0).unwrap_or(rest.len());
        String::from_utf8_lossy(&rest[..end]).to_lowercase()
    }

    /// Names of the DLLs of the import directory.
    fn imports(&self) -> Vec<String> {
        let mut names = Vec::new();
        for index in 0..MAX_IMPORTS {
            let at = self.offset(self.imports_rva) + index * 20;
            let name = u32_at(&self.bytes, at + 12);
            if name == 0 {
                return names;
            }
            names.push(self.c_string(name));
        }
        panic!("more than {MAX_IMPORTS} import descriptors");
    }

    /// The bytes of resource `type_id`/`name_id` (first language).
    fn resource(&self, type_id: u32, name_id: u32) -> Option<Vec<u8>> {
        let rva = self.resources_rva;
        if rva == 0 {
            return None;
        }
        let root = self.offset(rva);
        let entry = |directory: usize, id: u32| -> Option<u32> {
            let named = u16_at(&self.bytes, directory + 12) as usize;
            let ids = u16_at(&self.bytes, directory + 14) as usize;
            (0..(named + ids).min(MAX_IMPORTS)).find_map(|i| {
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

#[test]
fn the_window_host_imports_no_c_runtime_dll() {
    let imports = Image::read(binary_path()).imports();
    assert!(imports.iter().any(|name| name == "kernel32.dll"), "{imports:?}");
    assert!(
        !imports.iter().any(|name| name.starts_with("vcruntime") || name.starts_with("msvcp")),
        "the Visual C++ runtime must be linked statically: {imports:?}"
    );
    assert!(imports.iter().any(|name| name.starts_with("api-ms-win-crt-")), "the universal C runtime: {imports:?}");
    assert!(!imports.iter().any(|name| name == "webview2loader.dll"), "the WebView2 loader is linked in: {imports:?}");
}

#[test]
fn the_manifest_requires_an_administrator() {
    let manifest = Image::read(binary_path()).resource(24, 1).expect("embedded RT_MANIFEST");
    let text = String::from_utf8_lossy(&manifest);
    assert!(text.contains("requireAdministrator"), "{text}");
    assert!(text.replace('\'', "\"").contains("uiAccess=\"false\""), "{text}");
}

#[test]
fn the_window_host_has_instrumented_control_flow_guard() {
    Image::read(binary_path()).assert_cfg();
}
