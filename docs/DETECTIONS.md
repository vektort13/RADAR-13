<p>
  <a href="DETECTIONS.md"><img src="../.github/assets/language-en.svg" alt="English" width="112" height="32"></a>
  <a href="DETECTIONS.ru.md"><img src="../.github/assets/language-ru.svg" alt="Русский" width="118" height="32"></a>
</p>

# Detection catalog

RADAR-13 connects sensitive Windows activity with the application, executable identity and timeline behind it. Clipboard access, keyboard input subscriptions, blocked connection attempts and remote sessions become a history you can investigate and act on.

**Observed activity** records events reported by Windows. **Behavioral patterns** connect related events in time. **Identity and integrity indicators** provide the context for an informed decision.

[Observed activity](#observed-activity) · [Windows security](#windows-security) · [Behavioral patterns](#behavioral-patterns) · [Identity and integrity](#identity-and-monitoring-integrity) · [Decisions and settings](#decisions-and-settings)

## Observed activity

| Signal | What RADAR-13 shows | Why it matters |
|---|---|---|
| **Clipboard reads** | The application requesting clipboard data, the clipboard owner when reported, the time and the number of grouped requests. | Identify applications accessing copied information. |
| **Repeated clipboard access** | An additional attention factor when the application has at least three previous clipboard-read occasions within one hour. | Bring persistent clipboard readers into view. |
| **High-volume clipboard reads** | An additional attention factor when one record groups at least 100 requests for the same clipboard sequence. | Highlight unusually intensive access to the same copied information. |
| **Clipboard writes** | The application calling the clipboard-write API and the number of grouped calls. | Trace which application is writing to the clipboard. |
| **Clipboard write context** | Ordinary writes, delayed rendering, Windows format conversion during a read, suspected rewrites and writes refused by a Windows job restriction are distinguished. Reads of the application's own clipboard data are identified separately. | Read clipboard history with the context of the operation that produced each record. |
| **Keyboard hooks** | Keyboard-capable hook calls, their type and module when available, success or failure, and grouped repeats. | Identify applications registering mechanisms that can receive keyboard input. |
| **Hidden background keyboard input** | A background Raw Input registration from a thread with no visible window, including whether the call succeeded. | Surface keyboard input subscriptions operating without a visible interface. |
| **Visible background keyboard input** | A background Raw Input registration from a thread with a visible window, including whether the call succeeded. | See which applications request keyboard input outside the foreground. |
| **Foreground input and registration context** | Foreground Raw Input registrations, removed registrations and registrations for other device classes. | Distinguish foreground controls and device configuration from background keyboard subscriptions. |
| **Background key-state polling** | Windows-reported background polling activity and its aggregated call count. A report of at least 1,000 calls adds an intensive-polling factor. | Identify applications repeatedly checking key state and prioritize intensive activity. |
| **Blocked application connections** | Connection attempts refused by RADAR-13 application rules, with the direction, protocol, remote address and ports Windows supplies. | See when a restricted application tries to communicate and inspect its destination. |
| **Interrupted existing connections** | A connection that an application restriction cut after it had already been established. | Keep the effect of a newly applied network restriction visible. |
| **Rapid inbound port sweep** | One remote address reaches at least 15 distinct protocol/local-port pairs within 60 seconds in Windows-refused inbound packets. | Reveal concentrated probing of services on this computer. |
| **Cumulative inbound probing** | A sequential detector accumulates distinct refused first contacts from one remote address. With the current refused-packet input, four distinct protocol/local-port pairs cross its threshold. The finding includes the time span. | Bring probing spread across a longer interval into view. |
| **Inbound network scope** | Local-network scan findings receive the Suspicious level; public-internet scan findings receive the Info level. | Prioritize nearby sources while retaining public-internet scan history. |
| **Inbound drop summaries** | Minute summaries of Windows-refused inbound packets, including packets with the shape of late replies and the count of suppressed scan alerts. | See incoming network activity in a compact history. |
| **Remote Windows sessions** | Remote-protocol sessions such as RDP: appearance, state changes, client address, user/client change flags and session end. Sessions present at service startup carry a separate marker. | Track remote access activity and distinguish an existing session from a later change. |
| **Process lifecycle** | Process start and exit, the executable path, session and available exit code, plus an inventory of processes already running when observation starts. | Connect sensitive activity with the process instance that performed it. |
| **Process creation context** | The declared parent and the actual creating process when Windows reports them, including when they differ. | Preserve the creation chain behind a new process. |

<details>
<summary>Keyboard hook types and input API details</summary>

Keyboard-hook classification covers `WH_KEYBOARD_LL`, `WH_KEYBOARD`, `WH_GETMESSAGE` and `WH_JOURNALRECORD`, plus `WH_CBT`, `WH_MSGFILTER`, `WH_SYSMSGFILTER` and `WH_DEBUG` when their module is outside the Windows directory. Other `SetWindowsHookEx` calls remain contextual records.

Raw Input classification uses `RegisterRawInputDevices`, the keyboard device class, `RIDEV_INPUTSINK`, `RIDEV_EXINPUTSINK` and `RIDEV_REMOVE`. Background key-state polling is reported by the Windows provider as aggregated activity.

</details>

## Windows security

Seven security areas bring operating-system changes and related activity into the same journal. Records retain the source, object, available before/after values, executable context, account SID and Windows event identifiers. Related actions update one incident; an escalation receives a new notification while the original records remain available in History.

| Area | What RADAR-13 detects | Why it matters |
|---|---|---|
| **OS protection** | Changes to Defender active mode, real-time and behavior monitoring, Tamper Protection, broad exclusions and ASR blocking-rule configuration; Windows Firewall profiles, Secure Boot, VBS, memory integrity, Credential Guard and the LSA protection configuration. Security-log clearing and reported audit-policy changes are recorded separately. | Reveal weakened safeguards and changes to the evidence available for investigation. |
| **Startup and persistence** | Added, changed or removed Run/RunOnce values, Startup-folder entries, service registrations, scheduled tasks and permanent WMI subscriptions. Suspicious combinations include a recent executable in a user-writable location with elevated or SYSTEM startup context. | Connect a new startup mechanism with the executable and privileges it uses. |
| **Accounts and remote access** | Membership changes in administrative groups and successful Windows network or remote-interactive logons. Recent account creation, recent administrative membership and preceding failed authentication attempts increase attention. | Surface new privileged access and remote authentication with unusual context. |
| **Drivers** | Registered-driver inventory changes, including stopped drivers, and separate driver-load events from an existing Sysmon installation. Whole-image Authenticode SHA-256 is compared with a bundled subset of 542 exact hash indicators from Microsoft's vulnerable-driver policy. | Identify a matching registered image, together with its path and available signature information; Sysmon identifies actual driver loads. |
| **Credential access** | Newly sampled handles with sensitive rights to the verified system LSASS process; relevant process-access telemetry from an existing Sysmon installation. Records distinguish the rights, target and established actor. | Bring credential-access opportunities into view using process metadata. |
| **Execution chains** | Selected shell, script and administrative-tool launches linked to browser, document, PDF or mail applications. Download-and-execute arguments, encoded arguments and executable context contribute to the combined finding. Existing Sysmon process-image tampering events are also retained. | Highlight execution sequences that connect a user-facing application with a later payload launch. |
| **Files and recovery** | Commands that disable recovery or delete shadow copies, backup catalogs or system-state backups; bursts of distinct writes, renames, extension changes and deletions in watched Documents/Desktop folders, including public folders. A destructive multi-directory burst near recovery interference raises the incident level. | Connect preparation against recovery with concentrated changes to user files. |

The **Windows** tab in **Protection status** shows the latest OS inspection, checks requiring attention, uncertain checks and the inspection time. An inspection becomes out of date after 90 seconds, even while the service heartbeat remains current. LSA is labelled as a configuration check; Defender exclusion results distinguish broad exclusions from an absence of broad exclusions.

<details>
<summary>Collection scope and incident details</summary>

- OS safeguards are inspected every 30 seconds. Startup, service, task, WMI and registered-driver snapshots refresh every 60 seconds. Initial snapshots establish a baseline; incomplete snapshots retain earlier entries until a complete comparison is available.
- Windows event channels are read from their current tail when observation starts. Availability depends on the channel and Windows audit configuration. Sysmon supplies additional events when it is already installed and configured.
- LSASS handles are sampled every five seconds. The source is labelled as sampled because a short-lived handle can fall between samples. The collector uses handle and process metadata.
- Directory notifications cover bounded, accessible Documents/Desktop roots of active profiles and public folders. File findings retain operation counts and an explicit unknown actor when the notification does not identify one. Missing folders, queue overflow and failed sources appear in monitoring health.
- Recovery-command matching covers `vssadmin delete shadows /all`, `wmic shadowcopy delete`, `wbadmin delete systemstatebackup` / `delete catalog`, and `bcdedit` recovery-disabling settings. Command findings describe the requested operation. Security records store classified argument attributes and event metadata.
- An encoded argument, an unsigned file or one ordinary startup registration alone does not establish an attack. Findings retain the contributing factors. File bursts on their own receive Attention; related recovery interference can raise a destructive pattern to Suspicious.
- These detectors observe and notify. Network restrictions continue to use the existing application rules and Windows Filtering Platform.

</details>

## Behavioral patterns

Each pattern connects events from application history. Its record carries the matching sequence and timing for investigation.

| Signal | What RADAR-13 shows | Why it matters |
|---|---|---|
| **Browser-to-shell clipboard transfer** | A shell or script host reads another application's clipboard data within 120 seconds of a browser write. | Surface the copy-and-run sequence used in ClickFix-style lures. |
| **Suspected clipboard replacement** | Either a suspected read-then-rewrite, or a write within 1.5 seconds of another application's write when at least two matching episodes have occurred within one hour. | Bring potential substitution of copied information, such as payment details, into view. |
| **Repeated clipboard reading** | At least five separate reads of another application's clipboard data within ten minutes. | Highlight sustained access across repeated clipboard-read occasions. |
| **Network attempt after sensitive activity** | A restricted application's first observed outbound attempt, or its first after at least ten minutes of network silence, follows clipboard or keyboard activity. | Connect sensitive input access with a later attempt to communicate. |

<details>
<summary>Browser and shell names used for clipboard correlation</summary>

Browser executable names: `chrome.exe`, `msedge.exe`, `firefox.exe`, `brave.exe`, `opera.exe`, `vivaldi.exe`, `yandex.exe` and `browser.exe`.

Shell and script-host executable names: `powershell.exe`, `pwsh.exe`, `cmd.exe`, `mshta.exe`, `wscript.exe`, `cscript.exe`, `bash.exe`, `wt.exe` and `windowsterminal.exe`.

</details>

## Identity and monitoring integrity

| Signal | What RADAR-13 shows | Why it matters |
|---|---|---|
| **Explainable attention levels** | Clipboard, input and blocked-network findings receive a 0–100 attention score with contributing factors: Info below 30, Attention at 30–59 and Suspicious from 60. | Prioritize findings and inspect the factors behind their level. |
| **Executable fingerprints** | SHA-256 and MD5 alongside the executable name, full path and available file version. SHA-256 binds content-specific rules. | Identify the exact file behind an event and compare it with an earlier decision. |
| **Signature and publisher** | Trusted, unsigned, untrusted or unknown Authenticode status, plus the signer when available. | See the publisher identity and the result of Windows signature validation. |
| **Execution location** | Windows, Program Files, ProgramData, user profile, temporary, other or unclassified location. Location contributes to attention scoring. | Put sensitive activity in the context of where the executable runs. |
| **Recent executable files** | Attention factors for files created or modified within one day or within seven days, measured from the later timestamp. | Bring new and recently changed executable files into the investigation. |
| **Window and session context** | No-visible-window context for clipboard or keyboard activity; session 0 is identified separately. | See whether sensitive activity belongs to a visible application or a background session. |
| **Run-as account and hosted services** | The process account, hosted service names and available application package identity. | Identify which account and Windows component are responsible for an action. |
| **Application groups** | System components, installed applications, services, portable applications, drivers and other applications, shared across application lists, rules and activity filters. | Focus on a relevant class of applications without losing its identity. |
| **Driver inventory** | Registered driver image, available hashes and signature, and SCM running/stopped state, refreshed every 60 seconds. | Inspect background system components alongside ordinary applications. |
| **Pinned content or signer mismatch** | A content-specific or signer-specific rule stops matching when its SHA-256 or trusted signer differs, or cannot be established. | Keep a saved decision attached to the identity it covered. |
| **Changed-file network exception** | When a process starts or is first seen, changed or unavailable content can invalidate its pinned network exception and restore the underlying block. A history record explains the change. | Review network access when the executable behind an earlier allowance changes. |
| **Sensor failures and interruptions** | Source state changes, stopped or unavailable sources, failed or overdue self-tests, event loss and coverage gaps. | Know when monitoring was interrupted or events were lost. |
| **Event-source configuration and decoding** | ETW session, schema and decoding problems; WFP subscription problems and disabled port-scan event reporting. | See the Windows event-delivery conditions behind the monitoring status. |
| **Service run continuity** | Service starts, stops and an unclean end of the preceding run, with observation coverage intervals. | Reconstruct when monitoring was active across restarts. |
| **Journal record integrity** | Record-hash mismatch, malformed records, sequence gaps, predecessor mismatch and segment consistency issues. | Locate changes or damage in the recorded event history. |
| **Journal anchors and history continuity** | Missing tail, divergent checkpoint/anchor or pruning-anchor issues when verified against the available anchors. | Identify history that differs from a recorded checkpoint. |
| **Timeline anomalies** | Backward wall-clock changes and backward monotonic time within the same service run. | Preserve context when timestamps move backwards. |
| **Filter-store diagnostics — service log** | Missing or extra persistent RADAR-13 filters found when the service applies its requested filter set, together with the repair diagnostic. | Investigate differences between the requested network restrictions and the filter store. |

## Decisions and settings

| Record | What RADAR-13 shows | Why it matters |
|---|---|---|
| **Application-rule history** | Rule creation, revocation and expiry, with the rule identity, scope and acting account where recorded. | Follow how an application's saved decisions changed. |
| **Protection-mode changes** | The preceding and new mode, with the account that requested the change. | Place monitoring and rule decisions in their policy context. |
| **Windows event-reporting changes** | An administrator's change to WFP port-scan event reporting, the before/after setting values and the acting account. | Follow changes that affect incoming-event coverage. |
| **Journal retention** | Removed segment and record ranges, removed bytes and the first retained record. | Trace automatic history retention and the point where the retained journal begins. |
| **Notification exceptions** | A 24-hour sound and Windows-alert exception for one established executable and security action, matched by SHA-256 and path; managed under Notifications. | Reduce repeat alerts while retaining the recorded events. |

<details>
<summary><strong>Windows event sources</strong></summary>

| Source | Activity |
|---|---|
| Win32k ETW · clipboard | Clipboard read/write calls and their normalized context. |
| Win32k ETW · input | Windows hooks, Raw Input registrations and background key-state polling. |
| Kernel Process ETW | Process creation and exit; declared parent and actual creator context. |
| Terminal Services snapshots | Remote-session state, client-address and user/client-change context. |
| Windows Filtering Platform · application rules | Connection attempts refused by RADAR-13 filters and interrupted existing connections. |
| Windows Filtering Platform · inbound drops | Windows-refused incoming packets, scan findings and minute summaries. |
| Local journal | Record integrity, checkpoints, retained-history anchors and continuity. |
| Windows protection inspection | Defender, firewall and platform-protection status and changes. |
| Startup snapshots | Run/RunOnce, Startup folders, services, scheduled tasks and permanent WMI registrations. |
| Windows security and operational logs | Administrative access, remote logons, log clearing, Defender changes and registration events. |
| Existing Sysmon log | Additional process creation, driver loading, process access and process-image tampering metadata. |
| Process-handle samples | Sensitive grants to the verified system LSASS process, sampled every five seconds. |
| Directory change notifications | Bounded file-operation bursts in watched document and desktop roots. |
| Asynchronous execution metadata | Selected new script and administrative processes, their creation context and classified arguments. |

Executable metadata, process accounts, hosted services and driver inventory enrich the event history through Windows file, security and service-management APIs.

</details>

### Developer reference

[Observation model](../crates/r13-model/src/observation.rs) · [OS security model](../crates/r13-model/src/security.rs) · [Security detectors](../crates/r13-service/src/runtime/defense/) · [Security incident scoring](../crates/r13-analytics/src/security.rs) · [Attention factors](../crates/r13-analytics/src/risk.rs) · [Behavioral correlations](../crates/r13-analytics/src/dossier.rs) · [Port-scan detection](../crates/r13-analytics/src/scan.rs) · [Journal records](../crates/r13-model/src/journal.rs) · [Journal and health monitoring](../crates/r13-journal/src/)

[Back to RADAR-13](../README.md)
