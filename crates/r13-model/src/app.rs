use serde::{Deserialize, Serialize};

use crate::{AppKey, ProcessKey};

/// Result of an Authenticode check made when the file was first seen.
///
/// A signature is one input to trust, never trust itself: signed programs can
/// load foreign code or be compromised.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Signer {
    /// Common name of the signing certificate's subject as Windows displays
    /// it (for example `Microsoft Windows`), not a full distinguished name.
    /// Empty when a signature is present but its signer could not be read.
    pub subject: String,
    /// The chain validated to a trusted root at check time.
    pub trusted: bool,
}

/// What is known about the Authenticode signature of a file.
///
/// "Not signed" is a statement about the file; "unknown" is a statement about
/// the check. The two must never be shown or scored as the same thing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureState {
    /// Not checked yet, or the check itself failed (file unreadable, error
    /// from the verification service).
    #[default]
    Unknown,
    /// Checked: the file carries no embedded signature and no catalog lists it.
    Unsigned,
    /// Checked: a signature is present but did not validate to a trusted root.
    Untrusted,
    /// Checked: the signature validated to a trusted root.
    Trusted,
}

/// Coarse location class of an executable, used by risk scoring and by the
/// rule that permanent trust is not granted to user-writable locations in
/// strict mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathClass {
    /// Under the Windows directory.
    System,
    /// Under Program Files / Program Files (x86).
    ProgramFiles,
    /// Under ProgramData.
    ProgramData,
    /// Under a user profile, outside temporary directories.
    UserProfile,
    /// A temporary directory.
    Temp,
    Other,
    Unknown,
}

/// One primary group shared by application lists, rules and activity queries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppCategory {
    System,
    Installed,
    Service,
    Portable,
    Driver,
    Other,
}

impl AppCategory {
    pub const ALL: [Self; 6] =
        [Self::System, Self::Installed, Self::Service, Self::Portable, Self::Driver, Self::Other];
}

impl PathClass {
    /// Whether an unprivileged user can normally replace files there.
    pub const fn user_writable(self) -> bool {
        matches!(
            self,
            PathClass::UserProfile | PathClass::Temp | PathClass::ProgramData | PathClass::Other | PathClass::Unknown
        )
    }
}

/// Everything known about *what program* a process runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppIdentity {
    pub key: AppKey,
    /// Full Win32 path as observed (original case).
    pub path: String,
    pub path_class: PathClass,
    /// Lower-case hex SHA-256 of the file content, when it could be read.
    pub sha256: Option<String>,
    /// Outcome of the signature check. `signer` is present exactly when the
    /// state is `untrusted` or `trusted`.
    pub signature: SignatureState,
    pub signer: Option<Signer>,
    /// MSIX package family name, when the process is packaged.
    pub package_family: Option<String>,
    /// The Win32 services the process hosts, when it hosts any: their names
    /// in sorted order joined by `,`, at most 8 names (a shared host with
    /// more gets the first 8 followed by `,...`). See the identity pipeline
    /// of `r13-service`.
    pub service: Option<String>,
    pub file_version: Option<String>,
    /// Display fingerprint. SHA-256 remains the policy binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5: Option<String>,
    /// Account of the particular process, attached after the file cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_as: Option<String>,
    /// Confirmed registration, when more specific than the path classification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<AppCategory>,
    /// SCM driver state. Absent for ordinary process identities.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component_running: Option<bool>,
}

impl AppIdentity {
    /// An identity that carries only the path. Used when the file cannot be
    /// opened (already deleted, access denied): risk scoring treats the
    /// missing fields as unknown, not as benign.
    pub fn from_path_only(path: &str, path_class: PathClass) -> Self {
        Self {
            key: AppKey::from_path(path),
            path: path.to_string(),
            path_class,
            sha256: None,
            signature: SignatureState::Unknown,
            signer: None,
            package_family: None,
            service: None,
            file_version: None,
            md5: None,
            run_as: None,
            category: None,
            component_running: None,
        }
    }

    /// Records the outcome of a completed signature check, keeping `signature`
    /// and `signer` consistent: `None` means the file is not signed.
    pub fn set_checked_signer(&mut self, signer: Option<Signer>) {
        self.signature = match &signer {
            None => SignatureState::Unsigned,
            Some(s) if s.trusted => SignatureState::Trusted,
            Some(_) => SignatureState::Untrusted,
        };
        self.signer = signer;
    }

    /// File name component of the path, for display.
    pub fn file_name(&self) -> &str {
        self.path.rsplit(['\\', '/']).next().unwrap_or(&self.path)
    }

    /// Driver and service registrations take precedence over origin.
    pub fn group(&self) -> AppCategory {
        if self.category == Some(AppCategory::Driver) {
            return AppCategory::Driver;
        }
        if self.service.as_ref().is_some_and(|s| !s.is_empty()) {
            return AppCategory::Service;
        }
        if let Some(category) = self.category {
            return category;
        }
        match self.path_class {
            PathClass::System => AppCategory::System,
            PathClass::ProgramFiles => AppCategory::Installed,
            _ if self.package_family.is_some() => AppCategory::Installed,
            _ => {
                let path = self.path.replace('/', "\\").to_lowercase();
                if path.split('\\').any(|part| matches!(part, "portable" | "portableapps")) {
                    AppCategory::Portable
                } else if path.contains("\\appdata\\local\\programs\\") {
                    AppCategory::Installed
                } else {
                    AppCategory::Other
                }
            }
        }
    }
}

/// Everything known about one process instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub key: ProcessKey,
    pub parent: Option<ProcessKey>,
    /// Terminal Services session id.
    pub session: u32,
    /// String SID of the process token user.
    pub user_sid: Option<String>,
    pub app: AppIdentity,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primary_groups_keep_roles_separate_from_origin() {
        let mut app = AppIdentity::from_path_only(r"C:\Windows\System32\svchost.exe", PathClass::System);
        assert_eq!(app.group(), AppCategory::System);
        app.service = Some("Dnscache".into());
        assert_eq!(app.group(), AppCategory::Service);
        app.category = Some(AppCategory::Driver);
        assert_eq!(app.group(), AppCategory::Driver);
        for (path, class, expected) in [
            (r"C:\Program Files\Editor\app.exe", PathClass::ProgramFiles, AppCategory::Installed),
            (r"C:\Users\a\AppData\Local\Programs\Tool\app.exe", PathClass::UserProfile, AppCategory::Installed),
            (r"D:\PortableApps\Tool\app.exe", PathClass::Other, AppCategory::Portable),
            (r"D:\PortableTools\app.exe", PathClass::Other, AppCategory::Other),
            (r"C:\Users\a\Downloads\installer.exe", PathClass::UserProfile, AppCategory::Other),
            (r"C:\WindowsTools\app.exe", PathClass::Other, AppCategory::Other),
        ] {
            assert_eq!(AppIdentity::from_path_only(path, class).group(), expected);
        }
    }

    #[test]
    fn identities_without_new_metadata_remain_readable() {
        let app = AppIdentity::from_path_only(r"C:\app.exe", PathClass::Other);
        let old = serde_json::to_value(&app).unwrap();
        for field in ["md5", "run_as", "category", "component_running"] {
            assert!(old.get(field).is_none());
        }
        assert_eq!(serde_json::from_value::<AppIdentity>(old).unwrap(), app);
    }

    #[test]
    fn file_name_is_last_component() {
        let app = AppIdentity::from_path_only(r"C:\Users\me\AppData\Local\Temp\x.exe", PathClass::Temp);
        assert_eq!(app.file_name(), "x.exe");
        assert!(app.path_class.user_writable());
        assert!(!PathClass::System.user_writable());
    }

    #[test]
    fn unknown_signature_is_not_unsigned() {
        let mut app = AppIdentity::from_path_only(r"C:\Tools\x.exe", PathClass::Other);
        assert_eq!(app.signature, SignatureState::Unknown);
        assert_eq!(serde_json::to_value(&app).unwrap()["signature"], "unknown");

        app.set_checked_signer(None);
        assert_eq!(app.signature, SignatureState::Unsigned);

        app.set_checked_signer(Some(Signer { subject: "Example Corp".to_string(), trusted: false }));
        assert_eq!(app.signature, SignatureState::Untrusted);

        app.set_checked_signer(Some(Signer { subject: "Example Corp".to_string(), trusted: true }));
        assert_eq!(app.signature, SignatureState::Trusted);
        assert!(app.signer.is_some());
    }
}
