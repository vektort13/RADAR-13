//! Command line of `radar13.exe`.
//!
//! ```text
//! radar13 [--dev [--pipe \\.\pipe\NAME] [--ui-dir DIR]] [--demo]
//!         [--exclude-from-capture | --allow-capture] [--background]
//!         [--self-check OUT.png [--self-check-ms N] [--page main|popup]]
//! ```
//!
//! | option | effect |
//! |---|---|
//! | (none) | the product: the pipe is the installed service's `r13_model::PIPE_NAME` (`\\.\pipe\radar13-v1`) ([`Options::pipe_name`]) |
//! | `--dev` | developer mode: DevTools, the default context menu and browser keys are on; the pipe is `r13_model::DEV_PIPE_NAME` (`\\.\pipe\radar13-dev-v1`) |
//! | `--pipe NAME` | only with `--dev`: another pipe name (`\\.\pipe\` + `[A-Za-z0-9._-]{1,128}`); for tests |
//! | `--background` | start with the notification-area icon only: the main window stays hidden until the user opens it (icon, its menu, or a second start) or a prompt arrives (the prompt window). If the icon cannot be added (no taskbar yet), the window starts minimised without taking the focus instead, so it can still be reached. The installer's logon entry uses it. Not with `--self-check` |
//! | `--demo` | the page loads with `?demo=1` and shows sample data; the pipe is not touched and the bridge is hidden from the page |
//! | `--ui-dir DIR` | only with `--dev`: serve the interface from `DIR` (must hold `index.html`) instead of the detected `ui` folder. Whoever can write `DIR` controls the page, so a product start never takes the folder from the command line |
//! | `--exclude-from-capture` | explicitly exclude the window from screen capture; off by default |
//! | `--allow-capture` | keep the default capture permission; accepted for compatibility |
//! | `--self-check OUT.png` | render once off-screen, save a PNG, print one JSON line, exit |
//! | `--self-check-ms N` | with `--self-check`: how long to let the page run after it is ready, 0..=120000 ms (default 1500) |
//! | `--page main\|popup` | with `--self-check`: which page to load (default `main`) |
//!
//! Rules: every option at most once; at most [`MAX_ARGS`] (32) arguments;
//! unknown options, missing values and combinations outside the table are
//! usage errors (exit code 2). Nothing on the command line can make the
//! window load anything outside `https://radar13.ui/`.

use std::ffi::OsString;
use std::path::PathBuf;

use crate::link::PageId;

/// Largest number of arguments accepted.
pub const MAX_ARGS: usize = 32;
/// Default of `--self-check-ms`.
pub const DEFAULT_SELF_CHECK_MS: u64 = 1_500;
/// Largest `--self-check-ms`.
pub const MAX_SELF_CHECK_MS: u64 = 120_000;

/// One-paragraph usage text.
pub const USAGE: &str = "usage: radar13 [--dev [--pipe \\\\.\\pipe\\NAME] [--ui-dir DIR]] [--demo] \
                         [--exclude-from-capture | --allow-capture] \
                         [--background] [--self-check OUT.png [--self-check-ms N] [--page main|popup]]";

/// The self-check request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfCheck {
    pub out: PathBuf,
    pub wait_ms: u64,
    pub page: PageId,
}

/// Parsed options.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub dev: bool,
    pub pipe: Option<String>,
    pub demo: bool,
    pub ui_dir: Option<PathBuf>,
    pub exclude_from_capture: bool,
    pub allow_capture: bool,
    pub background: bool,
    pub self_check: Option<SelfCheck>,
}

impl Options {
    /// The pipe the host connects to: `--pipe` (developer mode only), else
    /// `r13_model::DEV_PIPE_NAME` with `--dev`, else the installed service's
    /// `r13_model::PIPE_NAME`.
    pub fn pipe_name(&self) -> &str {
        match (&self.pipe, self.dev) {
            (Some(pipe), true) => pipe,
            (_, true) => r13_model::DEV_PIPE_NAME,
            (_, false) => r13_model::PIPE_NAME,
        }
    }

    /// The name of this host's single-instance mutex: one host per logon
    /// session *and per thing it shows*. The product (with or without
    /// `--background`) is `Local\RADAR-13.ui.v1`; a developer host adds the
    /// leaf of its pipe (`Local\RADAR-13.ui.dev.radar13-dev-v1`), a demo
    /// host is `Local\RADAR-13.ui.demo.v1`. So a developer or demo host never
    /// stops the product host of the same session from starting, and the
    /// reverse. The leaf is `[A-Za-z0-9._-]` (checked by `--pipe`), valid in
    /// an object name.
    pub fn instance_name(&self) -> String {
        if self.demo {
            "Local\\RADAR-13.ui.demo.v1".to_string()
        } else if self.dev {
            let pipe = self.pipe_name();
            format!("Local\\RADAR-13.ui.dev.{}", pipe.rsplit('\\').next().unwrap_or(pipe))
        } else {
            "Local\\RADAR-13.ui.v1".to_string()
        }
    }
}

/// Parses the arguments after the program name.
pub fn parse<I: IntoIterator<Item = OsString>>(args: I) -> Result<Options, String> {
    let args: Vec<OsString> = args.into_iter().take(MAX_ARGS + 1).collect();
    if args.len() > MAX_ARGS {
        return Err(format!("more than {MAX_ARGS} arguments"));
    }
    let mut options = Options::default();
    let mut seen: Vec<String> = Vec::new();
    let mut self_check_out: Option<PathBuf> = None;
    let mut wait_ms: Option<u64> = None;
    let mut page: Option<PageId> = None;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let Some(name) = arg.to_str().map(str::to_string) else {
            return Err("an option is not valid text".to_string());
        };
        if seen.contains(&name) {
            return Err(format!("{name} given twice"));
        }
        let mut value = || iter.next().ok_or_else(|| format!("{name} needs a value"));
        match name.as_str() {
            "--dev" => options.dev = true,
            "--demo" => options.demo = true,
            "--exclude-from-capture" => options.exclude_from_capture = true,
            "--allow-capture" => options.allow_capture = true,
            "--background" => options.background = true,
            "--pipe" => {
                let pipe = value()?.into_string().map_err(|_| "--pipe is not valid text".to_string())?;
                r13_winsec::pipe::validate_pipe_name(&pipe)
                    .map_err(|_| r"--pipe must be \\.\pipe\<leaf>".to_string())?;
                options.pipe = Some(pipe);
            }
            "--ui-dir" => options.ui_dir = Some(PathBuf::from(value()?)),
            "--self-check" => self_check_out = Some(PathBuf::from(value()?)),
            "--self-check-ms" => {
                let text = value()?.into_string().map_err(|_| "--self-check-ms is not a number".to_string())?;
                let ms: u64 = text.parse().map_err(|_| "--self-check-ms is not a number".to_string())?;
                if ms > MAX_SELF_CHECK_MS {
                    return Err(format!("--self-check-ms is at most {MAX_SELF_CHECK_MS}"));
                }
                wait_ms = Some(ms);
            }
            "--page" => {
                page = Some(match value()?.to_str() {
                    Some("main") => PageId::Main,
                    Some("popup") => PageId::Popup,
                    _ => return Err("--page is main or popup".to_string()),
                });
            }
            other => return Err(format!("unknown option {other}")),
        }
        seen.push(name);
    }
    if options.pipe.is_some() && !options.dev {
        return Err("--pipe needs --dev".to_string());
    }
    if options.ui_dir.is_some() && !options.dev {
        return Err("--ui-dir needs --dev".to_string());
    }
    if options.exclude_from_capture && options.allow_capture {
        return Err("--exclude-from-capture and --allow-capture cannot be used together".to_string());
    }
    if options.background && self_check_out.is_some() {
        return Err("--background does not apply to --self-check".to_string());
    }
    match self_check_out {
        Some(out) => {
            options.self_check = Some(SelfCheck {
                out,
                wait_ms: wait_ms.unwrap_or(DEFAULT_SELF_CHECK_MS),
                page: page.unwrap_or(PageId::Main),
            })
        }
        None if wait_ms.is_some() || page.is_some() => {
            return Err("--self-check-ms and --page need --self-check".to_string());
        }
        None => {}
    }
    Ok(options)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str]) -> Result<Options, String> {
        parse(args.iter().map(OsString::from))
    }

    #[test]
    fn defaults_and_flags() {
        assert_eq!(run(&[]).unwrap(), Options::default());
        let options = run(&["--dev", "--demo", "--allow-capture", "--ui-dir", r"C:\x\ui"]).unwrap();
        assert!(options.dev && options.demo && options.allow_capture);
        assert_eq!(options.ui_dir, Some(PathBuf::from(r"C:\x\ui")));
        assert_eq!(options.self_check, None);
    }

    #[test]
    fn capture_exclusion_requires_an_explicit_opt_in() {
        assert!(!run(&[]).unwrap().exclude_from_capture);
        assert!(!run(&["--background"]).unwrap().exclude_from_capture);
        assert!(!run(&["--allow-capture"]).unwrap().exclude_from_capture);
        assert!(run(&["--exclude-from-capture"]).unwrap().exclude_from_capture);
        assert!(run(&["--exclude-from-capture", "--background"]).unwrap().exclude_from_capture);
        for flags in [["--exclude-from-capture", "--allow-capture"], ["--allow-capture", "--exclude-from-capture"]] {
            assert_eq!(run(&flags).unwrap_err(), "--exclude-from-capture and --allow-capture cannot be used together");
        }
        assert!(run(&["--exclude-from-capture", "--exclude-from-capture"]).is_err());
        assert!(super::USAGE.contains("[--exclude-from-capture | --allow-capture]"));
    }

    #[test]
    fn self_check_options() {
        let options = run(&["--self-check", "out.png"]).unwrap();
        assert_eq!(
            options.self_check,
            Some(SelfCheck { out: PathBuf::from("out.png"), wait_ms: DEFAULT_SELF_CHECK_MS, page: PageId::Main })
        );
        let options = run(&["--page", "popup", "--self-check-ms", "9000", "--self-check", "o.png", "--demo"]).unwrap();
        assert_eq!(options.self_check.unwrap().page, PageId::Popup);
        assert!(run(&["--self-check-ms", "10"]).is_err());
        assert!(run(&["--page", "main"]).is_err());
        assert!(run(&["--self-check", "o.png", "--self-check-ms", "120001"]).is_err());
        assert!(run(&["--self-check", "o.png", "--self-check-ms", "-1"]).is_err());
        assert!(run(&["--self-check", "o.png", "--page", "https://example.invalid/"]).is_err());
    }

    #[test]
    fn pipe_names_are_checked_and_need_dev() {
        let options = run(&["--dev", "--pipe", r"\\.\pipe\radar13-test-1"]).unwrap();
        assert_eq!(options.pipe.as_deref(), Some(r"\\.\pipe\radar13-test-1"));
        assert!(run(&["--pipe", r"\\.\pipe\radar13-test-1"]).is_err());
        for bad in [r"\\server\pipe\x", r"\\.\pipe\", r"\\.\pipe\a b", r"\\.\pipe\..\x", "radar13"] {
            assert!(run(&["--dev", "--pipe", bad]).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_product_connects_to_the_installed_service_pipe() {
        assert_eq!(run(&[]).unwrap().pipe_name(), r13_model::PIPE_NAME);
        assert_eq!(run(&[]).unwrap().pipe_name(), r"\\.\pipe\radar13-v1");
        assert_eq!(run(&["--background"]).unwrap().pipe_name(), r13_model::PIPE_NAME);
        assert_eq!(run(&["--dev"]).unwrap().pipe_name(), r13_model::DEV_PIPE_NAME);
        assert_eq!(
            run(&["--dev", "--pipe", r"\\.\pipe\radar13-test-3"]).unwrap().pipe_name(),
            r"\\.\pipe\radar13-test-3"
        );
    }

    #[test]
    fn each_mode_and_pipe_has_its_own_instance() {
        let product = run(&[]).unwrap().instance_name();
        assert_eq!(product, r"Local\RADAR-13.ui.v1");
        assert_eq!(run(&["--background"]).unwrap().instance_name(), product, "the logon start is the product");
        assert_eq!(run(&["--dev"]).unwrap().instance_name(), r"Local\RADAR-13.ui.dev.radar13-dev-v1");
        assert_eq!(
            run(&["--dev", "--pipe", r"\\.\pipe\radar13-test-3"]).unwrap().instance_name(),
            r"Local\RADAR-13.ui.dev.radar13-test-3"
        );
        assert_eq!(run(&["--demo"]).unwrap().instance_name(), r"Local\RADAR-13.ui.demo.v1");
        assert_eq!(run(&["--dev", "--demo"]).unwrap().instance_name(), r"Local\RADAR-13.ui.demo.v1");
        for options in [run(&["--dev"]), run(&["--demo"])] {
            let name = options.unwrap().instance_name();
            assert_ne!(name, product);
            assert_eq!(name.matches('\\').count(), 1, "only the namespace separator: {name}");
        }
    }

    #[test]
    fn background_starts_hidden_and_excludes_the_self_check() {
        let options = run(&["--background"]).unwrap();
        assert!(options.background && !options.dev && !options.demo);
        assert!(run(&["--dev", "--background", "--allow-capture"]).unwrap().background);
        assert!(!run(&[]).unwrap().background);
        assert_eq!(
            run(&["--background", "--self-check", "o.png"]).unwrap_err(),
            "--background does not apply to --self-check"
        );
        assert!(run(&["--background", "--background"]).is_err());
        assert!(run(&["--background=1"]).is_err());
        assert!(super::USAGE.contains("[--background]"));
    }

    #[test]
    fn the_interface_folder_comes_from_the_command_line_only_in_developer_mode() {
        assert_eq!(run(&["--dev", "--ui-dir", r"C:\x\ui"]).unwrap().ui_dir, Some(PathBuf::from(r"C:\x\ui")));
        assert_eq!(run(&["--ui-dir", r"C:\x\ui"]).unwrap_err(), "--ui-dir needs --dev");
        assert!(run(&["--demo", "--ui-dir", r"C:\x\ui", "--self-check", "o.png"]).is_err());
    }

    #[test]
    fn usage_errors() {
        assert!(run(&["--dev", "--dev"]).is_err());
        assert!(run(&["--unknown"]).is_err());
        assert!(run(&["--ui-dir"]).is_err());
        assert!(run(&["--self-check"]).is_err());
        assert!(run(&["https://example.invalid/"]).is_err());
        let many: Vec<&str> = std::iter::repeat_n("--demo", MAX_ARGS + 1).collect();
        assert!(run(&many).unwrap_err().contains("more than"));
    }
}
