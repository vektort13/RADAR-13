//! The only place the window may load anything from: `https://radar13.ui/`.
//!
//! The interface files are served by WebView2 from a folder mapped to the
//! virtual host [`VIRTUAL_HOST`] (`SetVirtualHostNameToFolderMapping`). The
//! product makes no network request at all, so every URL the browser engine
//! wants to load is checked with one predicate, [`is_allowed_url`]:
//! top-level and frame navigations, every web resource request, and the
//! source of every web message.
//!
//! # The predicate
//!
//! A URL is allowed when, in this order:
//!
//! 1. it is at most [`MAX_URL_BYTES`] (8 KiB) long;
//! 2. every byte is printable ASCII (`0x21..=0x7E`) and none is `\`: no
//!    spaces, no control characters, no non-ASCII host spellings, and none of
//!    the backslash forms that URL parsers treat as `/`;
//! 3. it starts with `https://`, compared without regard to ASCII case;
//! 4. the authority — everything up to the first `/`, `?` or `#` — equals
//!    `radar13.ui`, compared without regard to ASCII case. This one rule
//!    refuses user information (`radar13.ui@evil.example`), ports
//!    (`radar13.ui:443`), a trailing dot (`radar13.ui.`, which a resolver
//!    would send to DNS), longer names (`radar13.ui.evil.example`),
//!    percent-encoded hosts and address literals;
//! 5. what follows the authority is empty or starts with `/`, `?` or `#`.
//!
//! Every other scheme (`http`, `file`, `data`, `blob`, `javascript`,
//! `about`, `edge`, `ms-*` …) fails step 3.
//!
//! # What it does not prove
//!
//! An allowed URL names a file of the mapped folder (or nothing). The
//! predicate does not judge the path: the folder mapping confines it, and a
//! path that does not exist is a 404 of the mapping. Whoever can write the
//! mapped folder controls the page: in a release layout that is the program
//! folder (administrators only); in development it is the repository.

/// The virtual host name the `ui` folder is mapped to.
pub const VIRTUAL_HOST: &str = "radar13.ui";

/// URL of the main window's page.
pub const MAIN_PAGE_URL: &str = "https://radar13.ui/index.html";

/// URL of the stand-alone prompt window's page.
pub const POPUP_PAGE_URL: &str = "https://radar13.ui/popup.html";

/// Longest URL that can be allowed.
pub const MAX_URL_BYTES: usize = 8192;

const SCHEME: &str = "https://";

/// Whether the window may load `url`. See the [module documentation](self).
pub fn is_allowed_url(url: &str) -> bool {
    if url.len() > MAX_URL_BYTES || !url.bytes().all(|b| (0x21..=0x7E).contains(&b) && b != b'\\') {
        return false;
    }
    let Some(scheme) = url.get(..SCHEME.len()) else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case(SCHEME) {
        return false;
    }
    let rest = &url[SCHEME.len()..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    authority.eq_ignore_ascii_case(VIRTUAL_HOST) && (tail.is_empty() || tail.starts_with(['/', '?', '#']))
}

/// Whether a web message comes from a document of the virtual host. The
/// argument is the `Source` WebView2 reports for the message: the URL of the
/// top-level document that posted it.
pub fn is_allowed_message_source(source: &str) -> bool {
    is_allowed_url(source)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_virtual_host_is_allowed_in_any_case() {
        for good in [
            "https://radar13.ui/",
            "https://radar13.ui",
            "https://radar13.ui/index.html",
            "https://radar13.ui/index.html?demo=1",
            "https://radar13.ui/index.html#/overview",
            "https://radar13.ui?x",
            "https://radar13.ui#frag",
            "https://radar13.ui/fonts/golos-text-latin.woff2",
            "HTTPS://RADAR13.UI/INDEX.HTML",
            "hTtPs://RaDaR13.Ui/popup.html",
            MAIN_PAGE_URL,
            POPUP_PAGE_URL,
        ] {
            assert!(is_allowed_url(good), "{good}");
            assert!(is_allowed_message_source(good), "{good}");
        }
    }

    #[test]
    fn hostile_hosts_are_refused() {
        for bad in [
            "https://radar13.ui.evil.example/",
            "https://radar13.ui.evil.example",
            "https://radar13.ui@evil.example/",
            "https://user:pass@radar13.ui/",
            "https://evil.example@radar13.ui/",
            "https://evil.example/radar13.ui/",
            "https://evil.example/?https://radar13.ui/",
            "https://radar13.ui./",
            "https://radar13.ui.:443/",
            "https://radar13.ui:443/",
            "https://radar13.ui:8443/",
            "https://radar13.uix/",
            "https://xradar13.ui/",
            "https://sub.radar13.ui/",
            "https://radar13%2Eui/",
            "https://radar13.ui%2F@evil.example/",
            "https://127.0.0.1/",
            "https://[::1]/",
            "https:///radar13.ui/",
            "https:/radar13.ui/",
            "https:radar13.ui/",
            "//radar13.ui/",
            "radar13.ui/index.html",
            "",
        ] {
            assert!(!is_allowed_url(bad), "{bad}");
        }
    }

    #[test]
    fn other_schemes_are_refused() {
        for bad in [
            "http://radar13.ui/",
            "wss://radar13.ui/",
            "file:///C:/Windows/win.ini",
            "file://radar13.ui/index.html",
            "data:text/html,<script>alert(1)</script>",
            "blob:https://radar13.ui/5c1f0a2e-0000-4000-8000-000000000000",
            "javascript:alert(1)",
            "about:blank",
            "about:srcdoc",
            "edge://settings",
            "ms-settings:privacy",
            "mailto:someone@example.invalid",
            "view-source:https://radar13.ui/",
            "httpsx://radar13.ui/",
        ] {
            assert!(!is_allowed_url(bad), "{bad}");
        }
    }

    #[test]
    fn bytes_outside_printable_ascii_are_refused() {
        for bad in [
            "https://radar13.ui\\@evil.example/",
            "https://radar13.ui\\evil.example",
            "https://radar13.ui/ a",
            "https://radar13.ui/\ta",
            "https://radar13.ui/\na",
            "https://radar13.ui/\0",
            " https://radar13.ui/",
            "https://radar13.ui/\u{7f}",
            "https://radаr13.ui/",
            "https://radar13.ui/путь",
            "https://radar13\u{3002}ui/",
        ] {
            assert!(!is_allowed_url(bad), "{bad:?}");
        }
    }

    #[test]
    fn length_is_capped() {
        let longest = format!("https://radar13.ui/{}", "a".repeat(MAX_URL_BYTES - "https://radar13.ui/".len()));
        assert_eq!(longest.len(), MAX_URL_BYTES);
        assert!(is_allowed_url(&longest));
        assert!(!is_allowed_url(&format!("{longest}a")));
    }
}
