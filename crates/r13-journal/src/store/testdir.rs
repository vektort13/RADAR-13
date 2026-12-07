//! Test-only temporary directories under `<cargo target dir>/tmp`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// Finds the cargo target directory of the running test binary: the nearest
/// ancestor of the executable that contains cargo's `CACHEDIR.TAG`.
fn target_dir() -> PathBuf {
    let exe = std::env::current_exe().expect("test executable path");
    for dir in exe.ancestors().skip(1) {
        if dir.join("CACHEDIR.TAG").is_file() {
            return dir.to_path_buf();
        }
    }
    panic!("no CACHEDIR.TAG above {}", exe.display());
}

/// A directory that is unique to one test and removed when dropped (also
/// when the test panics).
pub(crate) struct TestDir {
    path: PathBuf,
}

impl TestDir {
    pub(crate) fn new(name: &str) -> Self {
        let unique = format!("r13-journal-{name}-{}-{}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed));
        let path = target_dir().join("tmp").join(unique);
        fs::create_dir_all(&path).expect("create test directory");
        Self { path }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
