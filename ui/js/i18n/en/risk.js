// RADAR-13 · English dictionary: reasons of the attention estimate, other
// explanations and the analytics vocabularies. Codes come from
// crates/r13-analytics/src (risk.rs WEIGHTS and ALTERNATIVES, dossier.rs,
// grouping.rs, scan.rs); ui/tests/reasons.test.mjs reads those files and
// fails when a code has no text here. A code this build does not know is
// shown as it is, in monospace.

export default {
  "level.info": "ordinary",
  "level.attention": "worth a look",
  "level.suspicious": "suspicion",

  // ---- who the program is
  "risk.unsigned": "the file is not signed: the signature was checked and there is none",
  "risk.signature_untrusted": "there is a signature, but Windows does not trust it",
  "risk.signature_trusted": "the file is signed and the signature is verified",
  "risk.signer_microsoft_windows": "signed as a Windows component",
  "risk.signature_unknown": "the signature was not checked — not the same as unsigned, and not taken as a good sign",
  "risk.temp_path": "runs from a temporary folder",
  "risk.user_profile_path": "lives in a user profile, where the file can be replaced without administrator rights",
  "risk.program_data_path": "lives in ProgramData",
  "risk.other_path": "lives outside the standard program folders",
  "risk.unknown_path": "the file location could not be classified",
  "risk.program_files_path": "installed under Program Files",
  "risk.system_path": "lives in the Windows folder",
  "risk.file_age_under_1_day": "the file appeared less than a day ago",
  "risk.file_age_under_7_days": "the file appeared less than a week ago",
  "risk.no_visible_window": "the process had no visible window",
  "risk.session_zero": "runs in service session 0, where no program has a window on the desktop",

  // ---- what it did
  "risk.kbd_hook_low_level": "installed a low-level keyboard hook (WH_KEYBOARD_LL): it receives every keystroke of the session",
  "risk.kbd_hook_low_level_failed": "asked for a low-level keyboard hook — Windows refused",
  "risk.kbd_hook_journal_record": "installed an input recording hook (WH_JOURNALRECORD)",
  "risk.kbd_hook_journal_record_failed": "asked for an input recording hook — Windows refused (Windows 11 does not support such hooks)",
  "risk.kbd_hook_keyboard": "installed a keyboard hook (WH_KEYBOARD)",
  "risk.kbd_hook_keyboard_failed": "asked for a keyboard hook — Windows refused",
  "risk.kbd_hook_getmessage": "installed a message queue hook (WH_GETMESSAGE): it also sees keystrokes",
  "risk.kbd_hook_getmessage_failed": "asked for a message queue hook — Windows refused",
  "risk.kbd_hook_message_filter": "installed a message-filtering hook from a module outside Windows: key messages pass through it in the programs it is loaded into",
  "risk.kbd_hook_message_filter_failed": "asked for a message-filtering hook from a module outside Windows — Windows refused",
  "risk.windows_hook_other": "installed a hook that does not see keystrokes; information only",
  "risk.raw_input_sink_hidden": "subscribed to the keyboard in the background with no visible window",
  "risk.raw_input_sink_hidden_failed": "asked for the keyboard in the background with no visible window — Windows refused",
  "risk.raw_input_sink_visible": "subscribed to the keyboard in the background",
  "risk.raw_input_sink_visible_failed": "asked for the keyboard in the background — Windows refused",
  "risk.raw_input_foreground": "subscribed to the keyboard for its own active window only",
  "risk.raw_input_foreground_failed": "asked for the keyboard for its own window — Windows refused",
  "risk.raw_input_remove": "withdrew a Raw Input subscription",
  "risk.raw_input_other_device": "a Raw Input subscription that is not for the keyboard",
  "risk.key_state_polling": "polled key state while its window was not active",
  "risk.key_state_polling_heavy": "the polling was heavy: at least 1000 calls in one report",
  "risk.clipboard_read": "asked for clipboard data",
  "risk.clipboard_read_repeated": "read the clipboard at least three times within the last hour",
  "risk.clipboard_read_many_calls": "asked for the same clipboard content at least 100 times",
  "risk.clipboard_read_own_data": "read data it had put there itself",
  "risk.clipboard_write": "put data on the clipboard",
  "risk.clipboard_write_suspected_rewrite": "the clipboard changed after it read it, and no other write was seen — a hypothesis",
  "risk.clipboard_write_render": "supplied data it had promised earlier because another program asked — part of its earlier copy",
  "risk.clipboard_write_denied": "Windows refused its clipboard write; information only",
  "risk.net_existing_connection_cut": "a restriction cut a connection that was already open — not a new attempt",

  // ---- findings about inbound traffic (model v4; the code has a dot)
  "risk.net.scan_lan": "an address on the local network was refused on several ports of this computer — it looks like a port scan",
  "risk.net.scan_internet": "a port sweep from an internet address — most often background scanning; it does not raise the estimate",

  // ---- patterns (combinations over time)
  "risk.first_network_after_collection": "network attempt after clipboard or keyboard access",
  "risk.clipboard_to_shell": "a command shell read the clipboard shortly after a browser wrote it",
  "risk.clipper_suspect": "clipboard change immediately after reading",
  "risk.repeated_background_read": "read the clipboard at least five times within ten minutes",
  "risk.mitigation_cap": "indirect signs alone do not raise the estimate above the suspicion threshold",

  // ---- other explanations (ALTERNATIVES)
  "alt.hotkey_utility": "a hotkey utility",
  "alt.accessibility_tool": "an accessibility tool",
  "alt.game_overlay": "a game overlay",
  "alt.keyboard_layout_switcher": "a keyboard layout switcher",
  "alt.game": "a game",
  "alt.media_keys_handler": "a media keys handler",
  "alt.clipboard_manager": "a clipboard manager",
  "alt.password_manager": "a password manager",
  "alt.remote_desktop_client": "a remote access program syncing the clipboard",
  "alt.office_app": "an office program",
  "alt.any_copy_action": "an ordinary copy",
  "alt.update_check": "an update check",
  "alt.cloud_sync": "cloud synchronisation",
  "alt.unrelated_network_activity": "network activity unrelated to the read",
  "alt.user_pasted_own_command": "you pasted the command into the shell yourself",
  "alt.clipboard_cleared_by_another_program": "clipboard cleared by another app",
  "alt.device_discovery": "a printer, console or another computer looking for services on the local network",
  "alt.network_monitoring_tool": "a network inventory or monitoring tool, for example the network administrator’s",
  "alt.owner_security_scan": "a port scan run on purpose by the owner or administrator of the network",
  "alt.internet_background_scanning": "background scanning of the internet: researchers, search engines and botnets try every public address, not necessarily this computer",

  // ---- pattern names (dossier.rs Pattern)
  "pattern.first_network_after_collection": "collection, then the first network attempt",
  "pattern.clipboard_to_shell": "from a browser into a command shell",
  "pattern.clipper_suspect": "possible clipboard replacement",
  "pattern.repeated_background_read": "repeated clipboard reads",
  "basis.read_then_rewrite": "the clipboard changed right after it read it",
  "basis.follow_up_write": "wrote the clipboard right after another program, and not for the first time",

  // ---- why a record was not added to an application history (dossier.rs SkipReason)
  "skip.no_subject": "the record is not about a program",
  "skip.weak_process_key": "the process has no start time — the record is not attributed",
  "skip.unknown_process": "this process instance is not known",
  "skip.no_identity": "the program could not be identified",
  "skip.identity_too_large": "the program details are too large",
  "skip.book_full": "the maximum number of programs is being tracked",

  // ---- how an incident is presented (grouping.rs Placement)
  "placement.show_new": "a new question window",
  "placement.update_existing": "the open window was updated",
  "placement.digest": "into the digest",

  // ---- inbound scan detection (scan.rs, source wfp_inbound)
  "scan.port_sweep": "many ports tried in a short time",
  "scan.scanner": "a slow port sweep",
};
