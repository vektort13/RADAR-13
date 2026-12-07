//! Helpers shared by the unit tests.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use r13_model::Prompt;

/// A new, empty directory under the OS temporary directory. The test removes it.
pub fn temp_dir(label: &str) -> PathBuf {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    let dir = std::env::temp_dir().join(format!(
        "r13-ui-test-{label}-{}-{}-{nanos}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("temporary directory");
    dir
}

/// A prompt in the model's JSON shape (sample program, no real data).
pub fn sample_prompt() -> Prompt {
    serde_json::from_str(
        r#"{"seq":1,"nonce":"n-0001","expires_utc_ms":1796566634000,"policy_version":1,"timing":"before",
        "capability":"net",
        "app":{"key":"c:\\users\\user\\appdata\\local\\example\\example.exe",
               "path":"C:\\Users\\user\\AppData\\Local\\Example\\example.exe","path_class":"user_profile",
               "sha256":"9eaf351d1cf1091fbb851ab8a9e943fc6837f02d11412d566844bdec173b7326","signature":"unsigned",
               "signer":null,"package_family":null,"service":null,"file_version":"1.0.0"},
        "subject":{"app":"c:\\users\\user\\appdata\\local\\example\\example.exe",
               "sha256":"9eaf351d1cf1091fbb851ab8a9e943fc6837f02d11412d566844bdec173b7326","signer":null,"service":null},
        "risk":null,
        "offers":[{"capability":"net","decision":"deny","term":{"type":"forever"}}],
        "withheld":[],
        "on_timeout":"deny"}"#,
    )
    .expect("sample prompt matches the model")
}
