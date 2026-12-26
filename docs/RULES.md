# Rules

Generated from `crates/norn-core/rules/builtin.yaml` by `tools/gen_rules_md.py`. This page lists the rule texts as they ship.

87 built-in rules. Every rule carries its own test cases (`tests.match` / `tests.no_match`), checked by `cargo test` and by `norn-trace rules`.

## Format

```yaml
- id: MY-RULE                 # unique; a rule in --rules DIR with the same id replaces the built-in one
  severity: blocker           # blocker | warning | context | noise
  effect: limited             # none | limited | blocks | unknown: what it does to the device while it is
                               #   open (default: unknown)
  action: "yes"               # "yes" | "no" | check first: whether somebody has to do something while it is
                               #   open; without it: check first, for context and noise no
  action_reason: "..."       # why, in one sentence
  rank: 0                     # optional: higher = listed first within the severity
  subject: '(?i)Process:\s*(\S+)' # optional: capture group 1 names the affected thing in the title
  correlate:                  # optional: attach events in a time window around each hit
    regex: '(?i)...'           #   events matching this, any source
    before: 5                  #   minutes before (default 5)
    after: 15                  #   minutes after (default 15)
    found: "{n} of {m} ..."   #   sentence if there are such events, `none:` if not
  follows:                    # optional: mark as probable consequence of earlier rules
    rules: [OTHER-RULE]        #   if one of them hit up to `within` minutes earlier
    within: 180                #   minutes (default 180)
  contradicted_by: { within: 5, not: '...' } # optional, needs resolved_by with regex and key: a hit up to
                               #   so many minutes after such a success is listed as contradicting evidence
  resolved_by:                # optional: a later success moves the hit to context
    app: true                  #   the app flow shows success afterwards
    regex: '...'               #   success event, any source
    key: '...'                 #   capture group 1 must be equal in hit and success
    same_file: '...'           #   a later line of the same file reports success
                               # correlate, follows, resolved_by, needs and restart compare times: where the zone
                               #   of one is not known and the order cannot be told, the finding says so
                               # with several devices in the input, all of them and matters_with stay on the device of the hit
  needs:                      # optional: the severity holds only near a hit of these rules
    rules: [OTHER-RULE]
    within: 60                 #   minutes before or after; otherwise context
    without: "..."           #   sentence for that case
  needs_sources: [system-log] # optional: ids of data/areas.yaml the conclusion needs; missing, damaged or
                               #   cut off, the finding is rated one level lower
  matters_with: [OTHER-RULE]  # optional: noise unless one of these failed with the same code
  matters_with_text: "..."   #   what these rules stand for
  confidence: probable        # confirmed | probable | possible: how well a hit supports the cause
  repeat: { count: 5, days: 7 } # for the detectors of series: from how many on; days is not used for
                               #   remediations, they count runs in a row
  installation: exit-code     # optional: reports a failed installation: action | exit-code | toolkit |
                               #   agent | detection, how exactly it says why; per attempt the most exact finding is the main one, the others
                               #   stand under it
  restart: true               # optional: say whether Windows was restarted afterwards
  network: true               # optional: name the proxy settings found in the package
  code_context: windows-update # optional: code table of the component, shown after the general text
  reason: "..."              # required for context and noise: why it is not a problem
  title: "..."
  match:
    regex: '(?i)...'           # on the first 4 KB of the record
    not: '...'                 # optional exclusion
    source: '^(appworkload)$'  # optional: logical source (rotation suffix removed)
    component: '...'           # optional: CMTrace component (ETL: provider name)
    level: warning             # optional minimum level
    context: user              # optional: system | user | elevated | not-elevated: who ran it; lines of an
                               #   app attempt or remediation run that names no account are no hits, but a gap
  # or instead of match: detector: <built-in detector>
  # or instead of match: entries of several components that count only together. Such a rule is a
  # warning or context with confidence possible; what stands close together in time is no cause.
  # With several devices in the input the groups have to be of the same one.
  together:
    at_least: 2                # different groups that have to stand together (default 2)
    within: 60                 # minutes from the first to the last of them (default 60, at most 1440)
    user:                      # optional: all of it is about the same user. An entry that names its user is
                               #   about this one, any other about the only user signed in at that time;
                               #   without either it does not count, and the finding says so
      name: a signed-in user   #   what is there, for the sentence
      source: '^evtx:system'   #   the event log that says who came and went
      provider: Microsoft-Windows-Winlogon
      begin: [7001]            #   event IDs; a start of Windows ends it, too
      end: [7002]
      field: UserSid           #   the field that names the user by SID
    only_while: []             # optional: a list of the same form; an entry does not count while the thing is
                               #   known to be missing (nobody signed in rules an entry out by itself)
    passing:                   # optional: nothing but these codes, each time over within one window, is context;
                               #   so is a finding that has too few groups left without those
      codes: [0x80072EE7]
      text: "..."             #   the sentence for it
    linked_by:                 # needed with a supporting group: what ties it to the others, besides `names`
      same_codes: [[0x80072EE7, 0xCAA82EE7]] # lists of codes for the same error
      times: 3                 #   or a sequence: so many times in the same order
      minutes: 5               #   within so many minutes
    groups:                    # one line per group in the finding
      - name: "..."
        rules: [OTHER-RULE]    #   the hits of these rules, unless resolved, noise or unsure; and/or:
        match: { regex: '...', source: '...' } # the same fields as `match` above
        codes: [0x80070005]    #   optional, with match: only entries with one of these codes
        before_sign_in: 2      #   optional: an entry up to so many minutes before a sign-in is about this user;
                               #   not known if somebody else is signed in or signs in, too
        supporting: true       #   optional: about the device; counts only with a link to the other groups and
                               #   never makes a finding of its own, with one other group it is context
        names: '(...)'         #   optional, supporting: the name in capture group 1 is such a link
        tests: { match: ['...'], no_match: ['...'], source: 'evtx:system' }
  observation: "..."         # optional: what the lines show, without how it is read (that is `cause`)
  operation: 'id=(\d+)'       # optional, with hypotheses: capture group 1 names the operation of a line that
                               #   belongs to no attempt of an app; it must be equal in hit and entry
  hypotheses:                 # optional, needs `observation`: possible reasons. An entry of the same operation
                               #   (attempt of an app and user, run in an MSI log, or `operation`) confirms one or
                               #   rules it out; an entry that is only close in time never does
    - text: "..."             #   one sentence
      refs: [https://...]      #   required: where it is documented
      confirmed_by: { regex: '...', source: '...' } # the fields of `match` except context; at least one
      ruled_out_by: { regex: '...' }  #   of the two. Both for the same operation: a contradiction, no cause
      before: 60               #   minutes before a hit in which the entry can stand (default 60)
      after: 60                #   minutes after it (default 60)
      tests: { confirms: ['...'], rules_out: ['...'], neither: ['...'], source: msi }
  cause: "..."
  fix: "..."                 # one text, or a list of steps:
  # fix:                        # what the package answers is shown instead of the step. At least one step
  #                             #   has to be without fixes, only_with and answered_by
  #   - step: "..."             #   what to do
  #     effort: low             #   low | medium | high
  #     risk: none              #   none | low | medium | high: what it can break
  #     workaround: true        #   optional: goes around the cause; stands behind what removes it
  #     general: true           #   optional: fits many failures; only an addition once a better step is there
  #     assumption: true        #   optional: looks for the cause, also where the finding itself is confirmed
  #     fixes: "..."            #   optional: text of the hypothesis it removes; only where that one is confirmed
  #     only_with: [winhttp-direct, user-proxy-set] # optional: only where the package has all of these facts
  #     answered_by: { fact: winhttp-proxy, within: 1440 } # optional: minutes between the last entry of the
  #                             #   finding and the fact (default 1440), not for restart-since and system-log
  #     answered_by:            #   or an entry of the same operation, as for hypotheses
  #       regex: '...'          #   also: not, source, component
  #       says: "..."           #   what such an entry tells
  #       before: 60            #   minutes before and after an entry of the finding (default 60)
  #       after: 60
  #       tests: { answers: ['...'], neither: ['...'], source: msi }
  # facts: winhttp-proxy, winhttp-direct (it has none), user-proxy, user-proxy-set (there is one),
  #   free-disk-space, restart-since (Windows was started after the last entry), system-log (covers it)
  refs: [https://...]
  tests: { match: ['...'], no_match: ['...'], source: appworkload, component: '...', context: user }
```

Built-in detectors: `soft_reboot_without_reboot`, `reboot_during_install`, `detection_after_success`, `time_jump`, `dsreg_not_joined`, `dsreg_no_prt`, `dsreg_no_mdm`, `remediation_failed`, `remediation_script_error`, `remediation_failed_before`, `script_stderr`, `script_stderr_exit_0`, `app_repeated_install`, `app_repeated_not_detected`, `app_repeated_failure`, `remediation_repeated_set_back`, `remediation_repeated_unknown`, `msi_newer_version`.

## Built-in rules

### AUTOPILOT-TPM — blocker

**Autopilot: securing hardware failed (0x800705B4)**

- Effect: blocks. Action needed: yes. The deployment stops here until the TPM meets the requirements or another mode is used.
- Match: `(?i)(Securing your hardware \(Failed: 0x800705b4\)|0x800705B4[^\n]{0,80}(TPM|attestation|self-?deploy)|(TPM|attestation)[^\n]{0,80}0x800705B4)`
- Cause: According to Microsoft, the device does not meet the requirements for self-deploying mode (physical TPM 2.0, supported Windows version).
- Fix: Check TPM version and state (tpm.msc); virtual TPMs and TPM 1.2 do not work with self-deploying mode.
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-enrollment-errors>

### DETECTION-AFTER-SUCCESS — blocker

**Installer reports success, but detection does not find the app**

- Effect: limited. Action needed: yes. Intune does not find the app after its installation and keeps counting it as failed until the detection rule fits.
- Failed installation: detection
- Detector: `detection_after_success`
- Observation: The exit code counts as success, and the detection afterwards does not find the app
- Cause: The exit code was treated as success, but the subsequent detection reports 'NotDetected'. Intune then shows 0x87D1041C.
- Hypothesis: A detection rule for a file or folder did not find what it asks for under its path
  - Confirmed by: `(?i)Checked under path: .*applicationDetected: False`, source `^(appworkload|intunemanagementextension)$`
  - Documented: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/app-management/develop-deliver-working-win32-app-via-intune>
- Fix: Check the detection rule against the actual installation result (version, path, 32/64-bit, user context).
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/app-management/app-install-error-codes>

### DISK-FULL — blocker

**Not enough disk space**

- Effect: blocks. Action needed: yes. Without free space no download and no installation can succeed.
- Match: `(?i)(0x80070070|-2147024784|ERROR_DISK_FULL|not enough (disk )?space|insufficient (disk )?space)`
- Cause: ERROR_DISK_FULL: not enough space on the disk for download, extraction or installation.
- Steps:
  - Free space on the system drive: the content cache of the agent (IMECache) and the unpacking need about twice the size of the package. (effort medium; risk low)
  - Check how much space is free on the system drive. (effort low; risk none; looks for the cause; answered by `free-disk-space` within 120 minutes)
  - Find out how much space the installer needs. (effort low; risk none; looks for the cause; answered by an entry `(?i)Out of disk space -- Volume:[^\n]*required space:`, source `^(msi|evtx:application)$`)
- Ref: <https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499->

### DOWNLOAD-ERROR — blocker

**Download of app content failed**

- Effect: blocks. Action needed: yes. The content of the app does not reach the device, so it cannot be installed.
- Match: `(?i)("NewValue":"ErrorDownloadingContent"|download (failed|error)|failed to download)`
- Not: `(?i)Adding new state transition`
- Source: `(?i)^(appworkload|intunemanagementextension|appactionprocessor)$`
- Observation: The agent reports that the content of the app was not downloaded
- Cause: The content (.intunewin) did not reach the device, so nothing was installed. The state alone does not say why.
- Hypothesis: The request to the server timed out
  - Confirmed by: `(?i)\b0x80072EE2\b|-2147012894\b`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/wininet/wininet-errors>
- Hypothesis: The name of the server could not be resolved
  - Confirmed by: `(?i)\b0x80072EE7\b|-2147012889\b`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/wininet/wininet-errors>
- Hypothesis: The connection to the server failed
  - Confirmed by: `(?i)\b0x80072EFD\b|-2147012867\b`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/wininet/wininet-errors>
- Hypothesis: The disk is full
  - Confirmed by: `(?i)\b0x80070070\b|-2147024784\b`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499->
- Steps:
  - Free space on the system drive, then let the installation run again: the content cache and the unpacking need about twice the size of the package. (effort medium; risk low; only where confirmed: The disk is full)
  - Find out whether the service behind this entry uses WinHTTP or the proxy settings of the user: WinHTTP has no proxy, while one is set for the user. If the network lets nobody out without it, the service needs it as well. (effort low; risk none; only with `winhttp-direct`, `user-proxy-set`)
  - Check which proxy WinHTTP has on the device (netsh winhttp show proxy). (effort low; risk none; looks for the cause; answered by `winhttp-proxy` within 1440 minutes)
  - Check which proxy or proxy script the user has set. (effort low; risk none; looks for the cause; answered by `user-proxy` within 1440 minutes)
  - Check from the device that the content servers of Intune can be reached, without SSL inspection on the way. (effort medium; risk none)
  - Check how much space is free on the system drive. (effort low; risk none; looks for the cause; answered by `free-disk-space` within 120 minutes)
  - Read the Delivery Optimization entries of that time. (effort medium; risk none; general troubleshooting)
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/intune-endpoints>

### DOWNLOAD-HASH-MISMATCH — blocker

**Download hash validation failed**

- Effect: blocks. Action needed: yes. The content that arrives is not the published one, so the app is not installed.
- Match: `(?i)(hash (validation|verification|check) (fail|did not pass|mismatch)|hash mismatch|hash doesn.?t match|failed to verify (the )?hash)`
- Source: `(?i)^(appworkload|intunemanagementextension|appactionprocessor)$`
- Cause: The downloaded content does not match the expected hash: corrupted or modified download (proxy, SSL inspection, cache).
- Fix: Exempt the Intune content endpoints from proxy/SSL inspection; clear the IME content cache and sync again.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/intune-endpoints>

### ENROLL-AUTO-MDM-FAILED — blocker

**Automatic MDM enrollment failed (0x8018002B)**

- Effect: blocks. Action needed: yes. The device is not managed until the sign-in name or the MDM user scope is corrected.
- Match: `(?i)(0x8018002B|-2145910741|Auto MDM Enroll: Failed)`
- Cause: According to Microsoft: the UPN contains an unverified or non-routable domain (e.g. .local), or the MDM user scope is set to 'None'.
- Fix: Set the users' UPN suffix to a verified domain; check the MDM user scope in Entra ID (Mobility (MDM and WIP)).
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-enrollment-errors>

### ENROLL-DEVICE-NOT-SUPPORTED — blocker

**Enrollment rejected: platform/version not supported (0x80180014)**

- Effect: blocks. Action needed: yes. The device cannot enroll as long as the restriction applies to it.
- Match: `(?i)(0x80180014|-2145910764|80180014)`
- Cause: MENROLL_E_DEVICENOTSUPPORTED. According to Intune troubleshooting, this usually means Windows (MDM) enrollment is not allowed in the tenant's enrollment restrictions.
- Fix: Intune admin center: Devices > Enrollment restrictions > Device platform restriction > Platform settings: allow Windows (MDM).
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-enrollment-errors>
- Ref: <https://learn.microsoft.com/en-us/windows/win32/mdmreg/mdm-registration-constants>

### ENROLL-MDM-BLOCKED — blocker

**MDM is blocked on the device (0x80180026)**

- Effect: blocks. Action needed: yes. The device cannot enroll as long as MDM is blocked on it.
- Match: `(?i)(0x80180026|-2145910746)`
- Cause: MENROLL_E_DEVICE_MANAGEMENT_BLOCKED: MDM was blocked, possibly by Group Policy.
- Fix: Check the GPO 'Disable MDM Enrollment' or comparable settings.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/mdmreg/mdm-registration-constants>

### ENROLL-USER-LICENSE — blocker

**User license blocks enrollment (0x80180018)**

- Effect: blocks. Action needed: yes. The user cannot enroll a device without a valid license.
- Match: `(?i)(0x80180018|-2145910760)`
- Cause: MENROLL_E_USERLICENSE: 'The license of user is in bad state blocking enrollment.'
- Fix: Check the user's Intune license in Entra ID and assign one if missing.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/mdmreg/mdm-registration-constants>

### ESP-POLICY-PROVIDERS-TIMEOUT — blocker

**ESP device preparation: policy providers did not report in time**

- Effect: blocks. Action needed: yes. The setup of the device stopped here, and what kept the provider from reporting has to be removed first.
- Match: `(?i)(PolicyProvidersInstallation_TimedOut|Timed out waiting for all policy providers)`
- Cause: During ESP device preparation Windows waits until every policy provider (typically the Intune Management Extension/Sidecar, which installs itself as an MSI) has reported its list of policies. One of them did not report within the time limit (errorCode 2147943860 = 0x800705B4, timeout). This is not an installer timeout: usually the IME could not be installed or started. If the finding title names an earlier root cause (e.g. HOTPATCH-MSI-C0000099 or MSI-EVENTLOG-ERROR), that one came first.
- Fix: Fix the earlier MSI/IME failure first (see the named root cause; Application log MsiInstaller events, IntuneManagementExtension.log), then reset/retry the device. Check that the IME can be installed (no MSI blocker, network to the Intune endpoints).
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/understand-troubleshoot-esp>
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/apps/intune-management-extension>

### ESP-TIMEOUT — blocker

**Enrollment Status Page: timeout**

- Effect: blocks. Action needed: yes. The setup of the device stopped before all apps and policies were there.
- Match: `(?i)((enrollment status page|\bESP\b)[^\n]{0,80}(timed? ?out|time-?out (reached|expired|occurred)|exceeded)|EspTimeout)`
- Not: `(?i)(ESPTimeOutValue|Retrieving the ESP Timeout|ESP Timeout (value|successfully))`
- Cause: The ESP reached its time limit before all tracked apps/policies had finished.
- Fix: In the timeline, find the app or policy that ran last; check the ESP timeout and the list of blocking apps.
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-enrollment-errors>

### ETL-AUTOPILOT-ERROR — blocker

**Autopilot (ETL): error in the ModernDeployment flow**

- Effect: blocks. Action needed: yes. The setup with Autopilot reported this error next to a failed enrollment or provisioning.
- Match: `(?i)\b(hresult|hr|result|error\w*)=0x[8C][0-9A-F]{7}`
- Not: `(?i)(0x8007000D[^\n]{0,40}File=[^\n]{0,200}\\json(helpers|reader)\.cpp|FallbackError|ActivityError|0x8007029C)`
- Source: `^etl:`
- Cause: The Autopilot/ModernDeployment provider reports an error (e.g. profile download, ZTD registration, self-deploying/TPM attestation).
- Fix: Look up the code; check Autopilot profile assignment and hardware hash in Intune, TPM state and network reachability (ztd.dds.microsoft.com, login.microsoftonline.com).
- Ref: <https://learn.microsoft.com/en-us/autopilot/troubleshooting-faq>
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-enrollment-errors>

### HOTPATCH-MSI-C0000099 — blocker

**Hotpatch: Windows Installer fails with 0xC0000099 (known issue KB5132043)**

- Effect: blocks. Action needed: yes. Programs that use the 32-bit Windows Installer fail on this device until the workaround or the fix is in place.
- Match: `(?is)Hotpatching failed.{0,600}?NtStatus:\s*0xc0000099`
- Cause: The hotpatch loader could not patch a process (Hotpatch-Loader event 153, NtStatus 0xC0000099 STATUS_ALLOTTED_SPACE_EXCEEDED). Microsoft lists this as a known issue of the November 2026 hotpatch KB5132043 (Windows 11 24H2/25H2/26H2): applications that load the 32-bit msi.dll fail to install or start. The evidence lists Windows Installer and MDM MSI failures (1719, 1603, MDM 1924, EnterpriseDesktopAppManagement LastError/Status) from 2 minutes before to 15 minutes after the hotpatch error.
- Steps:
  - Look for the permanent fix of KB5132043 on the Windows release health dashboard and install it, if there is one. (effort low; risk low)
  - Microsoft's workaround for KB5132043: set HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\HotPatchTableSize to 0x2000 and restart the device, then retry the installation. (effort medium; risk medium; workaround)
- Ref: <https://support.microsoft.com/en-us/servicing/os/hotpatch/windows-11/2026/november-kb5132043-windows-11-24h2-25h2-26h2-security-update>
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/windows-autopatch/manage/windows-autopatch-hotpatch-updates>

### INSTALL-NOT-DETECTED — blocker

**App not detected after installation (0x87D1041C)**

- Effect: limited. Action needed: yes. Intune does not find the app after its installation and keeps counting it as failed until the detection rule fits.
- Match: `(?i)(0x87D1041C|-2016345060)`
- Failed installation: detection
- Observation: The agent reports 0x87D1041C for the app
- Cause: Intune: 'The application was not detected after installation completed successfully.' The installer reported success, but the detection rule does not find the app.
- Fix: Check the detection rule against the actual result (path, version, registry key, 32/64-bit path WOW6432Node, user vs. system context).
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/app-management/app-install-error-codes>

### INSTALL-TIMEOUT — blocker

**Installer exceeded the time limit**

- Effect: blocks. Action needed: yes. The installer was stopped before it was done, so the app is not installed.
- Match: `(?i)(\binstall(er|ation)?\b[^\n\]\[:]{0,60}\b(timed out|time-?out (reached|expired|occurred))|\binstaller process (has )?timed out|^\[Win32App\][^\n]{0,60}process (has )?timed out)`
- Not: `(?i)(timeout milliseconds|PolicyProvidersInstallation_TimedOut|waiting for all policy providers|falling back|fallback|retrying)`
- Cause: The installer ran longer than the allowed installation time (default 60 minutes) and was terminated.
- Fix: Check whether the installer is waiting for input (missing silent parameters, dialog in SYSTEM context); adjust the app's 'Installation time required (mins)'.
- Ref: <https://learn.microsoft.com/en-us/intune/app-management/deployment/troubleshoot-win32>

### MSI-EVENTLOG-ERROR — blocker

**Windows Installer reports a failed installation (Application log)**

- Effect: blocks. Action needed: yes. The product is not installed, and no later success is recorded.
- Match: `(?i)(\[EventID 11\d{3}\] MsiInstaller( \([^)]*\))?: [^\n]*(Error \d{4}|Installation failed|Removal failed|Configuration failed)|\[EventID 1033\] MsiInstaller( \([^)]*\))?: Data=[^;]*; Data=[^;]*; Data=[^;]*; Data=\d+;)`
- Not: `(?i)\[EventID 1033\] MsiInstaller( \([^)]*\))?: Data=[^;]*; Data=[^;]*; Data=[^;]*; Data=(0|3010|1641);`
- Source: `^evtx:application`
- Observation: The Windows Installer wrote an event about a failed installation
- Cause: MsiInstaller logged a failed installation: event 11xxx carries the Windows Installer error message number (e.g. Error 1719: Windows Installer service could not be accessed), event 1033 the installation status (e.g. 1603 fatal error). The product name is in the message.
- Hypothesis: The account that ran the installer has no rights to install for all users
  - Confirmed by: `\b(Error|Fehler) 1925\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Hypothesis: The installer may not write to a folder or a file it needs
  - Confirmed by: `\b(Error|Fehler) (1303|1321)\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages> <https://learn.microsoft.com/en-us/troubleshoot/windows-server/application-management/msi-installation-error-1603>
- Hypothesis: The disk is full
  - Confirmed by: `(?i)\b(Error|Fehler) 1307\b|\bError 1601\.? ?Out of disk space`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Hypothesis: A script, a program or a DLL inside the package failed
  - Confirmed by: `\b(Error|Fehler) (1720|1721|1722|1723)\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Hypothesis: A file of the installation source is missing
  - Confirmed by: `\b(Error|Fehler) (1308|1311|1706)\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Hypothesis: Another installation was in progress
  - Confirmed by: `(?i)\b(Error|Fehler) 1500\b|success or error status: 1618\b|MainEngineThread is returning 1618\b|\[EventID 1033\] MsiInstaller( \([^)]*\))?: Data=[^;]*; Data=[^;]*; Data=[^;]*; Data=1618;`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages> <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>
- Hypothesis: The Windows Installer service could not be reached
  - Confirmed by: `\b(Error|Fehler) 1719\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Fix: Look up the code in the explanation; read the verbose MSI log of the product (MDM: %windir%\system32\config\systemprofile\AppData\Local\mdm\<ProductCode>.log, IME: %ProgramData%\Microsoft\IntuneManagementExtension\Logs). Error 1719 right after a Hotpatch-Loader error points to HOTPATCH-MSI-C0000099.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### MSI-NEWER-VERSION — blocker

**Installation stopped: a newer version is already installed**

- Effect: none. Action needed: check first. A newer version is on the device already, so nothing has to be repaired there; check only whether the older one should still be assigned.
- Failed installation: action
- Detector: `msi_newer_version`
- Cause: The Windows Installer package stopped because it found a newer version of the product. Without the message of the installer this follows from the name of the failed action only, and the vendor chooses that name.
- Fix: Compare the installed version (Apps & features, or the uninstall key in the registry) with the one in the assignment. If the newer one is wanted, update or retire the assigned app and let its detection rule accept newer versions; otherwise remove the newer one first.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/preventing-an-old-package-from-installing-over-a-newer-version>

### MSI-RETURN-VALUE-3 — blocker

**MSI action failed (Return value 3)**

- Effect: blocks. Action needed: yes. A step of the installer failed and the installation was rolled back.
- Match: `(?:Return value|Rückgabewert) 3\b`
- Failed installation: action
- Observation: An action of the Windows Installer ended with return value 3
- Cause: A Windows Installer action failed; the installation is rolled back. The assessment names the action that failed first in each installation and quotes the message of the installer right before it, if there is one; else the lines before it show why. The 3 is the result of the action (failed), not an error code.
- Hypothesis: The account that ran the installer has no rights to install for all users
  - Confirmed by: `\b(Error|Fehler) 1925\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Hypothesis: The installer may not write to a folder or a file it needs
  - Confirmed by: `\b(Error|Fehler) (1303|1321)\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages> <https://learn.microsoft.com/en-us/troubleshoot/windows-server/application-management/msi-installation-error-1603>
- Hypothesis: The disk is full
  - Confirmed by: `(?i)\b(Error|Fehler) 1307\b|\bError 1601\.? ?Out of disk space`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Hypothesis: A script, a program or a DLL inside the package failed
  - Confirmed by: `\b(Error|Fehler) (1720|1721|1722|1723)\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Hypothesis: A file of the installation source is missing
  - Confirmed by: `\b(Error|Fehler) (1308|1311|1706)\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Hypothesis: Another installation was in progress
  - Confirmed by: `(?i)\b(Error|Fehler) 1500\b|success or error status: 1618\b|MainEngineThread is returning 1618\b|\[EventID 1033\] MsiInstaller( \([^)]*\))?: Data=[^;]*; Data=[^;]*; Data=[^;]*; Data=1618;`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages> <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>
- Hypothesis: The Windows Installer service could not be reached
  - Confirmed by: `\b(Error|Fehler) 1719\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Steps:
  - Free space on the system drive, then let the installation run again: the content cache and the unpacking need about twice the size of the package. (effort medium; risk low; only where confirmed: The disk is full)
  - In the MSI log, read the 20 lines before the first line with 'Return value 3' (often a custom action, a missing file or a permissions problem). (effort medium; risk none)
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### PSADT-EXIT-60001 — blocker

**PSAppDeployToolkit: error in the deploy script (60001)**

- Effect: blocks. Action needed: yes. The deployment script stopped with an error, so the app is not installed.
- Match: `(?i)(exit code \[60001\]|lpExitCode[: ]+60001\b|lpExitCode: 60001 of app)`
- Failed installation: toolkit
- Cause: PSADT exit code 60001: 'An error occurred in Invoke-AppDeployToolkit.ps1. Check your script syntax use.' The deploy script aborted with an exception.
- Fix: Open the app's PSADT log (…_PSAppDeployToolkit_Install.log in the IME log folder or C:\Windows\Logs\Software) and read the last error message before the abort.
- Ref: <https://psappdeploytoolkit.com/docs/reference/exit-codes>

### PSADT-EXIT-FAILED — blocker

**PSAppDeployToolkit reports a failed run**

- Effect: blocks. Action needed: yes. The deployment package ended with an error, so the app is not installed.
- Match: `(?i)\b(installation|uninstallation|repair|deployment|install|uninstall)\s+(failed|completed)(\s+in\s+\[[\d.,]+\]\s+seconds)?\s+with exit code \[(-?[1-9]\d*)\]`
- Not: `(?i)exit code \[(3010|1641|60001)\]`
- Failed installation: toolkit
- Observation: The log of the package ends with an exit code that is an error
- Cause: The PSADT package exited with an error code.
- Hypothesis: The account that ran the installer has no rights to install for all users
  - Confirmed by: `\b(Error|Fehler) 1925\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Hypothesis: The installer may not write to a folder or a file it needs
  - Confirmed by: `\b(Error|Fehler) (1303|1321)\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages> <https://learn.microsoft.com/en-us/troubleshoot/windows-server/application-management/msi-installation-error-1603>
- Hypothesis: The disk is full
  - Confirmed by: `(?i)\b(Error|Fehler) 1307\b|\bError 1601\.? ?Out of disk space`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Hypothesis: A script, a program or a DLL inside the package failed
  - Confirmed by: `\b(Error|Fehler) (1720|1721|1722|1723)\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Hypothesis: A file of the installation source is missing
  - Confirmed by: `\b(Error|Fehler) (1308|1311|1706)\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Hypothesis: Another installation was in progress
  - Confirmed by: `(?i)\b(Error|Fehler) 1500\b|success or error status: 1618\b|MainEngineThread is returning 1618\b|\[EventID 1033\] MsiInstaller( \([^)]*\))?: Data=[^;]*; Data=[^;]*; Data=[^;]*; Data=1618;`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages> <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>
- Hypothesis: The Windows Installer service could not be reached
  - Confirmed by: `\b(Error|Fehler) 1719\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Fix: In the PSADT log, read the lines before 'exit code'; look up the code (norn-trace codes <code>).
- Ref: <https://psappdeploytoolkit.com/docs/reference/exit-codes>

### REBOOT-DURING-INSTALL — blocker

**Restart or service restart in the middle of an installation**

- Effect: blocks. Action needed: check first. The agent tries again on its own; this needs you only if the app is still missing afterwards.
- Detector: `reboot_during_install`
- Cause: A system boot or IME restart occurred between the start of an installer and its result. The installation result was lost; the IME will retry later.
- Fix: Check what triggered the restart (event 1074) and whether an installer restarts the device itself (exit 1641); reconcile maintenance windows/restart policies.
- Ref: <https://learn.microsoft.com/en-us/intune/app-management/deployment/troubleshoot-win32>

### SCRIPT-SIGNATURE-POLICY — blocker

**Script blocked by signature or execution policy**

- Effect: blocks. Action needed: yes. The script does not run at all until it is signed or the policy allows it.
- Match: `(?i)(is not digitally signed|running scripts is disabled|execution of scripts is disabled|PSSecurityException|UnauthorizedAccess.*about_Execution_Policies)`
- Not: `(?i)SOFTWARE RESTRICTION POLICY`
- Source: `(?i)^(agentexecutor|healthscripts|intunemanagementextension|appworkload|psadt)$`
- Cause: PowerShell refuses to run the script because of signature checking or execution policy.
- Fix: Check the 'Enforce script signature check' option or sign the script; reconcile the GPO execution policy (AllSigned) with IME scripts.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/apps/intune-management-extension>

### SCRIPT-TIMEOUT — blocker

**Script exceeded the time limit**

- Effect: blocks. Action needed: yes. The script was stopped before it was done, so it has no result.
- Match: `(?i)(script|powershell|agent ?executor)[^\n]{0,80}(timed out|time-?out (reached|expired|occurred)|timeout exceeded)`
- Not: `(?i)(timeout milliseconds|\.timeout\b|TimeoutFilePath)`
- Source: `(?i)(agentexecutor|healthscripts|intunemanagementextension|appworkload|sensor)`
- Cause: A PowerShell script (platform script, remediation or detection script) ran too long and was aborted.
- Fix: Check the script for blocking waits (prompts, network calls without a timeout); run it locally in the same context and time it.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/apps/intune-management-extension>

### WIN32-EXIT-1603 — blocker

**Installation aborted with exit code 1603 (fatal error)**

- Effect: blocks. Action needed: yes. The app is not installed; until the cause in the installer log is removed, the next attempt will most likely fail the same way.
- Match: `(?i)(lpExitCode[: ]+1603\b|error status: 1603\b|exit code \[1603\]|lpExitCode: 1603 of app)`
- Failed installation: exit-code
- Observation: The installer ended with exit code 1603
- Cause: Windows Installer reports ERROR_INSTALL_FAILURE: a fatal error occurred during installation. The code alone does not say why.
- Hypothesis: The account that ran the installer has no rights to install for all users
  - Confirmed by: `\b(Error|Fehler) 1925\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Hypothesis: The installer may not write to a folder or a file it needs
  - Confirmed by: `\b(Error|Fehler) (1303|1321)\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages> <https://learn.microsoft.com/en-us/troubleshoot/windows-server/application-management/msi-installation-error-1603>
- Hypothesis: The disk is full
  - Confirmed by: `(?i)\b(Error|Fehler) 1307\b|\bError 1601\.? ?Out of disk space`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Hypothesis: A script, a program or a DLL inside the package failed
  - Confirmed by: `\b(Error|Fehler) (1720|1721|1722|1723)\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Hypothesis: A file of the installation source is missing
  - Confirmed by: `\b(Error|Fehler) (1308|1311|1706)\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Hypothesis: Another installation was in progress
  - Confirmed by: `(?i)\b(Error|Fehler) 1500\b|success or error status: 1618\b|MainEngineThread is returning 1618\b|\[EventID 1033\] MsiInstaller( \([^)]*\))?: Data=[^;]*; Data=[^;]*; Data=[^;]*; Data=1618;`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages> <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>
- Hypothesis: The Windows Installer service could not be reached
  - Confirmed by: `\b(Error|Fehler) 1719\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Steps:
  - Free space on the system drive, then let the installation run again: the content cache and the unpacking need about twice the size of the package. (effort medium; risk low; only where confirmed: The disk is full)
  - Find the first line with 'Return value 3' in the log of the installer (msiexec /l*v); the action just before it is usually the cause. (effort medium; risk none)
  - Run the install command by hand as SYSTEM (psexec -s). (effort medium; risk low; general troubleshooting)
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### WIN32-EXIT-1638 — blocker

**Another version of the product is already installed (1638)**

- Effect: limited. Action needed: check first. A version of the product is on the device already; find out which one is wanted before you remove anything.
- Match: `(?i)(lpExitCode[: ]+1638\b|error status: 1638\b|exit code \[1638\])`
- Failed installation: exit-code
- Cause: ERROR_PRODUCT_VERSION: another version of this product is already installed; a side-by-side or downgrade installation is not possible.
- Fix: Uninstall the old version first (supersedence with 'Uninstall previous version' or an uninstall step in the package) and verify that the detection rule targets the new version.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### WIN32-EXIT-UNMAPPED — blocker

**Unmapped exit code: Intune treats the installation as failed**

- Effect: blocks. Action needed: yes. Intune counts the installation as failed until the cause is removed or the exit code is listed in the app.
- Match: `(?i)Admin did NOT set mapping for lpExitCode: ?(-?\d+)`
- Failed installation: agent
- Observation: The installer ended with an exit code for which the app has no return code
- Cause: The installer exited with a code that is not listed in the app's return codes. The IME then sets the status to 'Error' (Setting enforcementState as: Error … without mapping).
- Hypothesis: The account that ran the installer has no rights to install for all users
  - Confirmed by: `\b(Error|Fehler) 1925\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Hypothesis: The installer may not write to a folder or a file it needs
  - Confirmed by: `\b(Error|Fehler) (1303|1321)\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages> <https://learn.microsoft.com/en-us/troubleshoot/windows-server/application-management/msi-installation-error-1603>
- Hypothesis: The disk is full
  - Confirmed by: `(?i)\b(Error|Fehler) 1307\b|\bError 1601\.? ?Out of disk space`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Hypothesis: A script, a program or a DLL inside the package failed
  - Confirmed by: `\b(Error|Fehler) (1720|1721|1722|1723)\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Hypothesis: A file of the installation source is missing
  - Confirmed by: `\b(Error|Fehler) (1308|1311|1706)\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Hypothesis: Another installation was in progress
  - Confirmed by: `(?i)\b(Error|Fehler) 1500\b|success or error status: 1618\b|MainEngineThread is returning 1618\b|\[EventID 1033\] MsiInstaller( \([^)]*\))?: Data=[^;]*; Data=[^;]*; Data=[^;]*; Data=1618;`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages> <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>
- Hypothesis: The Windows Installer service could not be reached
  - Confirmed by: `\b(Error|Fehler) 1719\b`, source `^(msi|evtx:application)$`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Fix: Look up the exit code (norn-trace codes <code>). If it is a legitimate vendor success code, add it under Return codes in Intune; otherwise look for the cause in the installer log (MSI/PSADT).
- Ref: <https://learn.microsoft.com/en-us/intune/app-management/deployment/troubleshoot-win32>

### ACCESS-DENIED — warning

**Access denied (0x80070005)**

- Effect: unknown. Action needed: check first. The code alone does not show what was refused; the line says which operation it was.
- Match: `(?i)(0x80070005|-2147024891|access (is )?denied|UnauthorizedAccessException)`
- Not: `(?i)pending delete until reboot`
- Source: `(?i)^(appworkload|intunemanagementextension|agentexecutor|appactionprocessor|healthscripts|psadt|msi|registry)$`
- Cause: ERROR_ACCESS_DENIED: the executing context (SYSTEM or user) has no permissions on the resource.
- Fix: Check the app's install behavior (System/User) or the script's 'Run this script using the logged on credentials' setting; review AppLocker/WDAC events in the timeline.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499->

### APP-REPEATED-INSTALL-FAILURE — warning

**App installation fails again and again with the same error**

- Effect: blocks. Action needed: yes. The app is not installed, and one more attempt will not change that.
- Detector: `app_repeated_failure`
- Cause: Every installation of the series ended with the same error. Another attempt alone will not change that.
- Fix: Look up the exit code in the documentation of the installer and read its log. Until the reason is found, consider taking the assignment back: every attempt downloads and starts the installer again.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/apps/apps-win32-troubleshoot>

### APP-REPEATED-INSTALL-NOT-DETECTED — warning

**App is installed again and again and never detected afterwards**

- Effect: limited. Action needed: yes. Intune installs the app again and again until the detection rule fits.
- Detector: `app_repeated_not_detected`
- Cause: Every installation ended with success, and the detection right after it did not find the app. Intune therefore installs it again. Usually the detection rule does not fit what the installer does.
- Fix: Compare the detection rule with the result of the installation on the device: path, version, registry view (32/64-bit), user or system context.
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/app-management/app-install-error-codes>

### DETECTION-ERROR — warning

**Detection failed (state could not be determined)**

- Effect: limited. Action needed: check first. The state of the app is not known; the next check often gives a result.
- Match: `(?i)Detection for policy with id: [0-9a-f-]{36} resulted in action status: Failed`
- Cause: The app's detection did not complete; the state remains 'NotComputed'. For WinGet apps the Store/WinGet source is often unreachable.
- Fix: Check the related WinGet or detection script lines in the timeline; for WinGet, verify that the Store source is reachable.
- Ref: <https://learn.microsoft.com/en-us/intune/app-management/deployment/troubleshoot-win32>

### DOWNLOAD-TIMEOUT — warning

**Network timeout during download**

- Effect: limited. Action needed: check first. The agent tries again on its own; this needs you only if it goes on with a working connection.
- Match: `(?i)(0x80072EE2|-2147012894|ERROR_INTERNET_TIMEOUT|download[^\n]{0,60}(timed out|timeout reached))`
- Source: `(?i)^(appworkload|intunemanagementextension|appactionprocessor|psadt|etl:windowsupdate|etl:updatesessionorchestration)`
- Cause: The connection to the download server timed out (WinINet 12002).
- Steps:
  - Find out whether the service behind this entry uses WinHTTP or the proxy settings of the user: WinHTTP has no proxy, while one is set for the user. If the network lets nobody out without it, the service needs it as well. (effort low; risk none; only with `winhttp-direct`, `user-proxy-set`)
  - Check which proxy WinHTTP has on the device (netsh winhttp show proxy). (effort low; risk none; looks for the cause; answered by `winhttp-proxy` within 1440 minutes)
  - Check which proxy or proxy script the user has set. (effort low; risk none; looks for the cause; answered by `user-proxy` within 1440 minutes)
  - Check from the device that the content servers of Intune can be reached, without SSL inspection on the way. (effort medium; risk none)
  - For large packages look at the bandwidth, Delivery Optimization and the download time windows. (effort medium; risk none; general troubleshooting)
- Ref: <https://learn.microsoft.com/en-us/windows/win32/wininet/wininet-errors>

### DSREG-NO-MDM — warning

**No MDM URL in dsregcmd**

- Effect: limited. Action needed: check first. It is a fault only if this user or device is meant to be managed.
- Detector: `dsreg_no_mdm`
- Cause: dsregcmd /status shows no MdmUrl: the tenant does not provide an MDM enrollment URL for this user/device (MDM user scope, license).
- Fix: Entra ID > Mobility (MDM and WIP) > Microsoft Intune: check the MDM user scope.
- Ref: <https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd>

### DSREG-NO-PRT — warning

**No Primary Refresh Token (PRT) for the user**

- Effect: limited. Action needed: yes. Without the token single sign-on does not work for the user until the next good sign-in.
- Detector: `dsreg_no_prt`
- Cause: dsregcmd /status reports AzureAdPrt : NO. Single sign-on and user-targeted Intune assignments may fail.
- Fix: Have the user sign out and back in; run dsregcmd /status again as the user and read the diagnostic data in the SSO section.
- Ref: <https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd>

### DSREG-NOT-JOINED — warning

**Device is neither Entra joined nor Entra hybrid joined**

- Effect: limited. Action needed: check first. It is a fault only if this device is meant to be joined.
- Detector: `dsreg_not_joined`
- Cause: dsregcmd /status reports AzureAdJoined : NO. Without an Entra join, device-based Conditional Access and automatic MDM enrollment do not work.
- Fix: Check the join status and the events under Microsoft-Windows-User Device Registration.
- Ref: <https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd>

### ENROLL-ALREADY-ENROLLED — warning

**Device is already enrolled (0x8018000A / 0x8007064C)**

- Effect: limited. Action needed: check first. On a device that is managed as intended this needs nothing; otherwise the old enrollment is in the way.
- Match: `(?i)(0x8018000A|-2145910774|0x8007064C|-2147023284)`
- Cause: Another user has already enrolled the device or joined it to Entra ID, or an old enrollment is still present.
- Fix: Remove the existing account under Settings > Accounts > Access work or school, then enroll again.
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-enrollment-errors>

### ETL-CSP-COMMAND-FAILED — warning

**MDM (ETL): CSP command failed (ConfigManager2)**

- Effect: limited. Action needed: check first. One setting may not have reached the device; the line says which one and whether this Windows supports it.
- Match: `(?i)\bResult=0x[8C][0-9A-F]{7}`
- Not: `(?i)(ICSPNode_Get|ICSPNode_Move|CmdType=Get\b)`
- Source: `^etl:`
- Cause: ConfigManager2 processes the OMA-URI/CSP commands from Intune; a command ended with an error (e.g. 0x86000011 node not found, 0x80070005 access denied, 0x82B00006 not supported).
- Fix: Compare the URI in the event with the profile in Intune (typo? does the Windows edition/version support the CSP?); look up the code.
- Ref: <https://learn.microsoft.com/en-us/windows/client-management/mdm/configuration-service-provider-reference>
- Ref: <https://learn.microsoft.com/en-us/windows/client-management/oma-dm-protocol-support>

### ETL-MDM-ERROR — warning

**MDM (ETL): DeviceManagement provider reports an error**

- Effect: unknown. Action needed: check first. The code and the policy in the line decide whether something is missing on the device.
- Match: `(?i)\b(hresult|hr|result|error\w*|status)=0x[8C][0-9A-F]{7}`
- Not: `\[EventID 224\]`
- Source: `^etl:`
- Cause: The MDM client (OMA-DM, CSP processing, Win32/MSI deployment via EnterpriseDesktopAppManagement) reports an error with a code.
- Fix: Look up the code; find the affected policy/CSP in the message and compare it with the device's configuration status in Intune.
- Ref: <https://learn.microsoft.com/en-us/windows/client-management/mdm-diagnose-faq>
- Ref: <https://learn.microsoft.com/en-us/windows/win32/mdmreg/mdm-registration-constants>

### ETL-USO-ERROR — warning

**Update Orchestrator (USO): an update action failed**

- Effect: limited. Action needed: check first. The orchestrator tries again on its own; the findings of Windows Update show whether an update is missing.
- Match: `(?i)\bstate=\w*Failed\b[^\n]*\b(hr|hresult)=0x[8C][0-9A-F]{7}`
- Source: `^etl:`
- Cause: The Update Session Orchestrator (UsoSvc) finished an action on an update with an error; the state names the step.
- Fix: Look up the code; the same update and time appear in the Windows Update ETL. Nothing to do if a later attempt succeeded.
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/how-windows-update-works>
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>

### ETL-WU-DOWNLOAD-FAILED — warning

**Windows Update (ETL): download failed**

- Effect: limited. Action needed: yes. The update did not reach the device, and no later success is recorded.
- Match: `(?i)(download\w*[^\n]{0,160}\bfail(ed|ure)?\b[^\n]{0,160}0x[8C][0-9A-F]{7}|Update\.Orchestrator[^\n]{0,120}· Download\w*\b[^\n]{0,400}\b(hr|hresult|wilActivity\.hresult)=0x[8C][0-9A-F]{7})`
- Not: `(\*FAILED\* \[0x|ResetPendingBlocks|0x8024001[Ee])`
- Source: `^etl:`
- Observation: The trace of Windows Update has an error code for the download of an update
- Cause: An update download ended with an error. The explanation of the code says what it stands for.
- Hypothesis: The connection to the update source failed or timed out
  - Confirmed by: `(?i)\b0x(80072EE2|80072EFD|80072EFE|8024402C)\b`
  - Documented: <https://learn.microsoft.com/en-us/troubleshoot/windows-client/installing-updates-features-roles/common-windows-update-errors> <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>
- Hypothesis: The disk is full
  - Confirmed by: `(?i)\b0x80070070\b|-2147024784\b`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499->
- Steps:
  - Free space on the system drive, then let Windows Update download again. (effort medium; risk low; only where confirmed: The disk is full)
  - Find out whether the service behind this entry uses WinHTTP or the proxy settings of the user: WinHTTP has no proxy, while one is set for the user. If the network lets nobody out without it, the service needs it as well. (effort low; risk none; only with `winhttp-direct`, `user-proxy-set`)
  - Check which proxy WinHTTP has on the device (netsh winhttp show proxy). (effort low; risk none; looks for the cause; answered by `winhttp-proxy` within 1440 minutes)
  - Check which proxy or proxy script the user has set. (effort low; risk none; looks for the cause; answered by `user-proxy` within 1440 minutes)
  - Check how much space is free on the system drive. (effort low; risk none; looks for the cause; answered by `free-disk-space` within 120 minutes)
  - Look up the code in the explanation. (effort low; risk none)
  - Check that Delivery Optimization and BITS reach their servers. (effort medium; risk none)
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/do/waas-delivery-optimization-faq>

### ETL-WU-INSTALL-FAILED — warning

**Windows Update (ETL): update installation failed**

- Effect: limited. Action needed: yes. The update is missing on the device, and no later success is recorded.
- Match: `(?i)((install(ation)?|commit)[^\n]{0,160}\bfail(ed|ure|s)?\b[^\n]{0,160}0x[8C][0-9A-F]{7}|Update\.Orchestrator[^\n]{0,120}· (InstallResult|DriverInstallResult|Commit|Install)\b[^\n]{0,400}\b(hr|hresult|wilActivity\.hresult|extendedErrorResult|installResult)=0x[8C][0-9A-F]{7})`
- Not: `\*FAILED\* \[0x`
- Source: `^etl:`
- Observation: The trace of Windows Update has an error code for the installation of an update
- Cause: The Windows Update Agent or the Update Orchestrator reports an error while installing or committing an update. The explanation of the code says what it stands for.
- Hypothesis: Another installation was in progress, or a mandatory restart was pending
  - Confirmed by: `(?i)\b0x80240016\b`
  - Documented: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>
- Hypothesis: The update could not be downloaded
  - Confirmed by: `(?i)\b0x80240034\b`
  - Documented: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>
- Hypothesis: The connection to the update source failed or timed out
  - Confirmed by: `(?i)\b0x(80072EE2|80072EFD|80072EFE|8024402C)\b`
  - Documented: <https://learn.microsoft.com/en-us/troubleshoot/windows-client/installing-updates-features-roles/common-windows-update-errors> <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>
- Hypothesis: The component store of Windows is damaged
  - Confirmed by: `(?i)\b0x(800F081F|800F0831|80070570|80073701|8007371B)\b`
  - Documented: <https://learn.microsoft.com/en-us/troubleshoot/windows-client/installing-updates-features-roles/common-windows-update-errors>
- Hypothesis: The disk is full
  - Confirmed by: `(?i)\b0x80070070\b|-2147024784\b`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499->
- Fix: Look up the code in the explanation; find the affected update in the timeline (ETL Windows Update / USO). For servicing errors (0x800F....) run DISM /Online /Cleanup-Image /RestoreHealth and check CBS.log; review update rings and restart deadlines in Intune.
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/windows-client/installing-updates-features-roles/common-windows-update-errors>

### ETL-WU-SCAN-FAILED — warning

**Windows Update (ETL): update scan failed**

- Effect: limited. Action needed: yes. As long as the scan fails, the device does not learn about new updates.
- Match: `(?i)(\b(scan|search(ing)?|sync(hroniz\w+)?)\b[^\n]{0,120}\bfail(ed|ure)?\b[^\n]{0,120}0x[8C][0-9A-F]{7}|Exit code = 0x[8C][0-9A-F]{7}|Update\.Orchestrator[^\n]{0,120}· Scan\w*\b[^\n]{0,400}\b(hr|hresult|wilActivity\.hresult)=0x[8C][0-9A-F]{7})`
- Not: `\*FAILED\* \[0x`
- Source: `^etl:`
- Cause: The update scan (WSUS/Windows Update for Business/Store) ended with an error. Common causes: proxy/firewall (0x8024402C, 0x80072EE2), service endpoint unreachable, corrupted database (0x8024A000).
- Steps:
  - Find out whether the service behind this entry uses WinHTTP or the proxy settings of the user: WinHTTP has no proxy, while one is set for the user. If the network lets nobody out without it, the service needs it as well. (effort low; risk none; only with `winhttp-direct`, `user-proxy-set`)
  - Check which proxy WinHTTP has on the device (netsh winhttp show proxy). (effort low; risk none; looks for the cause; answered by `winhttp-proxy` within 1440 minutes)
  - Check which proxy or proxy script the user has set. (effort low; risk none; looks for the cause; answered by `user-proxy` within 1440 minutes)
  - Look up the code in the explanation, then check that the device reaches its update service. (effort medium; risk none)
  - Compare the policies for the source of updates (WSUS or Windows Update for Business). (effort medium; risk none)
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-troubleshooting>

### FILE-NOT-FOUND — warning

**File not found (0x80070002)**

- Effect: unknown. Action needed: check first. The code alone does not show whether anything is missing; the line says which operation it was.
- Match: `(?i)(0x80070002|-2147024894)`
- Not: `(?i)(Failed to load dependency|FileNotFoundException: Could not load file or assembly|ETW provider)`
- Source: `(?i)^(appworkload|intunemanagementextension|agentexecutor|appactionprocessor|healthscripts|psadt|registry)$`
- Cause: ERROR_FILE_NOT_FOUND: the operation named in the line looked for a file, registry value or command that does not exist. The code alone does not say that the Intune package is incomplete.
- Fix: Read in the line which operation failed. Only when the install command itself could not be started: compare the command with the package contents and the relative path in the IMECache.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499->

### MDM-SYNC-NETWORK — warning

**MDM sync: no connection to the Intune service**

- Effect: limited. Action needed: check first. Without a connection the device gets no policies; if it was only offline or asleep, nothing has to be done.
- Match: `(?i)Enterprise-Diagnostics-Provider/Sync[^\n]*HRESULT=0x80072[0-9a-f]{3}`
- Source: `^evtx:microsoft-windows-devicemanagement-enterprise-diagnostics-provider`
- Cause: The device did not reach the MDM service: no network, sleep, VPN or proxy at that time. During this time it got no policies and apps.
- Steps:
  - Find out whether the service behind this entry uses WinHTTP or the proxy settings of the user: WinHTTP has no proxy, while one is set for the user. If the network lets nobody out without it, the service needs it as well. (effort low; risk none; only with `winhttp-direct`, `user-proxy-set`)
  - Check which proxy WinHTTP has on the device (netsh winhttp show proxy). (effort low; risk none; looks for the cause; answered by `winhttp-proxy` within 1440 minutes)
  - Check which proxy or proxy script the user has set. (effort low; risk none; looks for the cause; answered by `user-proxy` within 1440 minutes)
  - Check the connection to the Intune endpoints from the device, if no later sync succeeds. (effort medium; risk none)
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/intune-endpoints>

### MSI-FILE-NOT-FOUND — warning

**A step inside an installer did not find a file or command (0x80070002)**

- Effect: unknown. Action needed: check first. It matters only if the same installation failed; the end of its log tells.
- Match: `(?i)(0x80070002|-2147024894)`
- Not: `(?i)(Failed to load dependency|FileNotFoundException: Could not load file or assembly)`
- Source: `^msi$`
- Cause: A custom action of the vendor's installer called something that does not exist on this device (often the clean-up of an older version). This says nothing about the contents of the Intune package.
- Fix: Look at the end of the same MSI log: status 0 means the installer went on without it. If the installation failed, the custom action named in the lines before is the starting point.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499->

### PMPC-INSTALL-FAILED — warning

**Patch My PC installation failed**

- Effect: limited. Action needed: yes. The installation failed, and the target version was not found again.
- Detector: `pmpc_install_failed`
- Cause: The Patch My PC ScriptRunner started the installer and it ended with an error. In the period of the logs no later installation of the app succeeded and the target version was not found again.
- Steps:
  - Look up the exit code in the vendor's documentation (EXE setups use their own codes) and read the install log in PatchMyPCInstallLogs if there is one. (effort medium; risk none; looks for the cause)
  - Check whether the previous version is still present. (effort low; risk none; looks for the cause)
  - Repeat the installation as SYSTEM. (effort medium; risk low; general troubleshooting)
- Ref: <https://docs.patchmypc.com/get-help/log-reference-guide>

### REBOOT-PENDING-3010 — warning

**Restart pending after 3010**

- Effect: limited. Action needed: yes. The installation takes effect only after a restart, and none is recorded.
- Detector: `soft_reboot_without_reboot`
- Cause: An installation ended with 3010 (restart required) in the log of the agent, the deployment toolkit or the Windows Installer, but no subsequent restart is visible in the available sources. Dependent apps and detection may fail until the device restarts.
- Steps:
  - Restart the device. (effort low; risk low)
  - Check the restart grace period of the app in Intune. (effort low; risk none; general troubleshooting)
  - Collect the System event log as well (6005, 6006, 1074). (effort low; risk none; answered by `system-log`)
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### REMEDIATION-FAILED — warning

**Remediation did not fix the issue**

- Effect: limited. Action needed: yes. The remediation ran and the problem it is meant to solve is still there.
- Detector: `remediation_failed`
- Cause: In the last run with a result the remediation script ended with an error, or the detection script after it still reports 'not compliant'. The count is the number of such runs in the logs.
- Fix: Compare the output of the detection before and after the remediation (section Remediations): it names what is still wrong. Test both scripts together locally in the same context (System/User).
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/remediations>

### REMEDIATION-REPEATED-EFFECT-UNKNOWN — warning

**Remediation runs again and again, its effect is not in the logs**

- Effect: unknown. Action needed: check first. The logs do not show whether the remediation has any effect.
- Detector: `remediation_repeated_unknown`
- Cause: The remediation ended with exit code 0 and the next run found the device not compliant again, several times in a row. The logs do not show enough detections right after it: whether the remediation had no effect or something set the state back later cannot be told.
- Fix: Run the detection, the remediation and the detection again by hand in the same context (System/User) and compare the output. A script that is meant to run every time (not compliant on purpose) needs nothing.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/remediations>

### REMEDIATION-REPEATED-NONCOMPLIANCE — warning

**Remediation succeeds, but is needed again on the next run**

- Effect: limited. Action needed: check first. Something sets the state back between the runs, unless the script is meant to run every time.
- Detector: `remediation_repeated_set_back`
- Cause: The remediation ended with exit code 0 and the detection right after it was compliant, yet the next run found the device not compliant again, several times in a row. Either something sets the state back between the runs (a policy, another script, an application, the sign-in), or the detection checks something that does not last. The package does not prove which one.
- Fix: Compare the output of the detection of two runs that follow each other: what has changed in between? Look for a policy or an app that writes the same setting. A script that is meant to run every time (not compliant on purpose) needs nothing.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/remediations>

### REMEDIATION-SCRIPT-ERROR — warning

**Remediation script did not run properly**

- Effect: limited. Action needed: yes. The script does not work as written, so its result says nothing about the device.
- Detector: `remediation_script_error`
- Cause: In the last run with a result a script of the remediation has a syntax error, its exit code could not be read, or the run ended with an error and no result. The compliance state in Intune then says nothing about the device: exit 1 of a script that cannot be parsed counts as 'not compliant'.
- Fix: Open the script named in the evidence line and correct the error; for an unreadable result check whether the script cache (IMECache\HealthScripts) was removed during the run.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/remediations>

### RESTART-PENDING — warning

**The device waits for a restart**

- Effect: limited. Action needed: yes. What waits for the restart is not in effect before it.
- Detector: `restart_pending`
- Cause: Windows servicing, Windows Update or an installer left a mark that is removed by the next restart. Until then an update or a component is installed only in part, and further installations can fail or be put off.
- Steps:
  - Restart the device (Restart, not Shut down: with fast startup a shutdown does not count). (effort low; risk low)
  - If the mark is still there after a restart, look at CBS.log and the update history. (effort medium; risk none; general troubleshooting)
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/how-windows-update-works>

### SCRIPT-STDERR — warning

**Script wrote errors and did not end with exit code 0**

- Effect: limited. Action needed: yes. The script reported an error and did not end with exit code 0, so it may not have done its work.
- Detector: `script_stderr`
- Cause: AgentExecutor.log shows error output of the script and an exit code other than 0 (or none). The error text can be the reason for the exit code; a detection script that only reports 'not compliant' also ends with exit 1. Where a remediation rule names the same script, the error output is evidence there and no finding of its own.
- Fix: Read the error text in the evidence line; test the script locally in the same context (SYSTEM/user, 32/64-bit).
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/apps/intune-management-extension>

### SIGN-IN-USER — warning

**Possible sign-in problem of the user**

- Effect: unknown. Action needed: check first. Several components had trouble with the sign-in of the same user; whether the user is affected, the entries do not show.
- Together: at least 2 of these groups within 60 minutes for the same user
  - Web Account Manager (token broker): match `^\[EventID 109[78]\] Microsoft-Windows-AAD\b`; source `^(evtx|etl):`; codes 0xCAA20003, 0xCAA20004, 0xCAA82EE2, 0xCAA82EE7, 0xCAA82EFD, 0xCAA82EFE, 0xCAA82F8F, 0xCAA90006, 0xCAA90014
  - MDM sync: token of the user: match `(?i)^(\[EventID 212\] \S+-Enterprise-Diagnostics-Provider\b[^\n]*\bHRESULT1=0x[8C][0-9A-F]{7}\b|\[EventID 224\] \S+-Enterprise-Diagnostics-Provider\b[^\n]*\bHexInt2=0x0+;[^\n]*\bHRESULT=0x[8C][0-9A-F]{7}\b)`; source `^(evtx|etl):`
  - Primary Refresh Token: rules DSREG-NO-PRT; match `^\[EventID (1081|1084|1086|1088|1160)\] Microsoft-Windows-AAD\b`; source `^(evtx|etl):`
  - Proxy (supporting, only with a link): match `(?i)(0x80072F8[67]\b|\b407\b[^\n]{0,40}\bproxy authentication required\b)`
  - DNS (supporting, only with a link): match `(?i)(^\[EventID 1014\] Microsoft-Windows-DNS-Client\b|0x80072EE7\b)`
  - Certificates (supporting, only with a link): match `(?i)(^\[EventID (36876|3688[1-4])\] Schannel\b|0x80072F(05|06|0D|8F)\b)`
  - Network (supporting, only with a link): rules MDM-SYNC-NETWORK, NETWORK-TIMEOUT
  - Entries without a network connection do not count
- Cause: Not established: several components of Windows failed to get a token for the same user within an hour. Each entry alone is often harmless, and that they stand together does not show that one led to the other. Some entries name no user and count for the one who was signed in: a failed attempt of somebody else at the lock screen looks the same.
- Fix: Ask the user whether apps ask for the sign-in again and again or cannot sign in. Run dsregcmd /status as this user and read the section SSO State; look up the user and the times in the sign-in logs of Entra ID. If the user is not affected, there is nothing to do.
- Ref: <https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-primary-refresh-token>
- Ref: <https://learn.microsoft.com/en-us/entra/identity/devices/concept-primary-refresh-token>
- Ref: <https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-hybrid-join-windows-current>
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/microsoftteams/teams-sign-in/resolve-sign-in-errors>
- Ref: <https://learn.microsoft.com/en-us/windows/win32/winhttp/error-messages>
- Ref: <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786445(v=ws.11)>

### TIME-JUMP — warning

**Time jump in a log source**

- Effect: none. Action needed: check first. The order of the entries is uncertain here; whether the clock of the device is wrong has to be looked up.
- Detector: `time_jump`
- Cause: Consecutive entries of a source jump back in time by more than 90 minutes (clock correction, wrong time zone, BIOS clock), or entries lie in the future. Sequences around this point are unreliable. Backward jumps of up to 90 minutes (e.g. end of daylight saving time) are not reported.
- Fix: Check the device's time synchronization (w32time) and time zone.
- Ref: <https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-service-top>

### WIN32-EXIT-1618 — warning

**Another installation was in progress (1618)**

- Effect: limited. Action needed: check first. Intune tries again on its own; this needs you only if the next attempts end the same way.
- Match: `(?i)(lpExitCode[: ]+1618\b|error status: 1618\b|exit code \[1618\])`
- Failed installation: exit-code
- Cause: ERROR_INSTALL_ALREADY_RUNNING: another Windows Installer installation was active (e.g. Windows Update, another app or a user setup).
- Fix: Usually resolves itself on the next attempt (by default Intune treats 1618 as 'Retry'). If it recurs, check dependencies/ordering and look for hung msiexec processes.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### WINGET-ERROR — warning

**WinGet reports an error code**

- Effect: unknown. Action needed: check first. The meaning depends on the code; look it up before you change anything.
- Match: `(?i)(APPINSTALLER_CLI_ERROR_[A-Z_]+|0x8A15[0-9A-F]{4})`
- Cause: WinGet (App Installer) returned its own error code; see the code explanation for its meaning.
- Fix: Read the code explanation; check the WinGet logs (%TEMP%\winget, DiagOutputDir).
- Ref: <https://github.com/microsoft/winget-cli/blob/master/doc/windows/package-manager/winget/returnCodes.md>

### WU-EVENT-INSTALL-FAILED — warning

**Windows Update: installation of an update failed (System log)**

- Effect: limited. Action needed: yes. The update is missing on the device, and no later success is recorded.
- Match: `\[EventID 20\] Microsoft-Windows-WindowsUpdateClient`
- Not: `(?i)errorCode=0x80073d02`
- Source: `^evtx:system`
- Observation: Windows Update wrote event 20: an update was not installed
- Cause: Windows Update recorded that an update was not installed; the code says at which point. The title of the update stands in each line.
- Hypothesis: Another installation was in progress, or a mandatory restart was pending
  - Confirmed by: `(?i)\b0x80240016\b`
  - Documented: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>
- Hypothesis: The update could not be downloaded
  - Confirmed by: `(?i)\b0x80240034\b`
  - Documented: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>
- Hypothesis: The connection to the update source failed or timed out
  - Confirmed by: `(?i)\b0x(80072EE2|80072EFD|80072EFE|8024402C)\b`
  - Documented: <https://learn.microsoft.com/en-us/troubleshoot/windows-client/installing-updates-features-roles/common-windows-update-errors> <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>
- Hypothesis: The component store of Windows is damaged
  - Confirmed by: `(?i)\b0x(800F081F|800F0831|80070570|80073701|8007371B)\b`
  - Documented: <https://learn.microsoft.com/en-us/troubleshoot/windows-client/installing-updates-features-roles/common-windows-update-errors>
- Hypothesis: The disk is full
  - Confirmed by: `(?i)\b0x80070070\b|-2147024784\b`
  - Documented: <https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499->
- Fix: Compare with the update history of the device; if the same update fails again, look up the code and read the Windows Update ETL of that time.
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>

### APP-REPEATED-INSTALL — context

**App is installed again and again**

- Severity reason: Installed several times in a short time. That is no error by itself, but worth a look: normally one installation is enough.
- Effect: limited. Action needed: check first. The app gets installed, but once should be enough; the attempts show what removes it or why it is not found.
- Detector: `app_repeated_install`
- Cause: The installer ran several times within a few days for the same revision and the same session. Usual reasons: the app is removed or replaced in between (an updater, a second assignment, a user), the detection does not always find it, or somebody starts it again in the Company Portal. The package does not prove which one.
- Fix: Look at the attempts of the app (section Apps): what does the detection before each installation say? Then compare the detection rule with the installed version and check for other assignments of the same product.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/apps/apps-win32-troubleshoot>

### CODE-87D13B9F — context

**Code 0x87D13B9F reported**

- Severity reason: Microsoft documents this code only for iOS/iPadOS (VPP update available); no meaning is documented for Windows apps.
- Effect: unknown. Action needed: no. The code has no documented meaning for Windows and asks for nothing by itself.
- Match: `(?i)(0x87D13B9F|-2016330849)`
- Cause: According to Microsoft's table of app installation errors: 'The VPP App has an update available' (iOS/iPadOS).
- Fix: On Windows devices, check the affected app's sequence in the timeline; the code alone does not explain a Windows error.
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/app-management/app-install-error-codes>

### ETL-AUTOPILOT-INTERNAL — context

**Autopilot (ETL): internal call returned an error**

- Severity reason: Trace of internal calls (FallbackError, ActivityError) or the TPM check for an optional key type (0x8007029C). They appear on devices that were set up long ago as well and do not show that Autopilot failed; a failed enrollment or provisioning has findings of its own.
- Effect: none. Action needed: no. Such calls fail on healthy devices, too; a failed enrollment has a finding of its own.
- Match: `(?i)((FallbackError|ActivityError)[^\n]*(hresult|hr|result|error\w*)=0x[8C][0-9A-F]{7}|\b(hresult|hr|result|error\w*)=0x8007029C)`
- Source: `^etl:`
- Cause: Internal error path of the setup experience or of the TPM check.
- Fix: Nothing, unless this report has a finding about a failed enrollment, a failed ESP or the TPM.
- Ref: <https://learn.microsoft.com/en-us/autopilot/troubleshooting-faq>

### ETL-CSP-READ — context

**MDM (ETL): a setting that was read does not exist**

- Severity reason: Before it writes, the MDM client asks whether a setting exists; "not found" is the usual answer for one that is not configured. Only a failed write or command has a finding of its own.
- Effect: none. Action needed: no. The question whether a setting exists changes nothing on the device.
- Match: `(?i)(ICSPNode_Get|CmdType=Get\b)[^\n]*\bResult=0x[8C][0-9A-F]{7}`
- Source: `^etl:`
- Cause: Read access of the MDM client to a CSP node.
- Fix: No action needed.
- Ref: <https://learn.microsoft.com/en-us/windows/client-management/mdm/configuration-service-provider-reference>

### ETL-EVENTS-LOST — context

**ETL: events lost during recording**

- Severity reason: Lost ETW events leave gaps in the timeline but are not a device error themselves.
- Effect: none. Action needed: no. This is a gap in the recording and no fault of the device.
- Match: `lost during recording: [1-9]`
- Source: `^etl:`
- Cause: The ETW session could not write all events to its buffers (buffers full, file size limit reached).
- Fix: Read sequences with caution; missing steps may have been lost.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/etw/logging-mode-constants>

### ETL-MDM-USER-TOKEN — context

**MDM (ETL): no Entra user token for the sync**

- Severity reason: The MDM client asked for the token of the signed-in user and got none. Without a signed-in user (0x80070520) this is normal; the device token is separate. It is a hint only when it goes on while a user works.
- Effect: none. Action needed: no. Without a signed-in user there is no token, and the device syncs without it.
- Match: `\[EventID 224\][^\n]*HRESULT=0x[8C][0-9A-F]{7}`
- Source: `^etl:`
- Cause: No user token at that moment: nobody signed in (0x80070520) or the sign-in needs the user (0xCAA10001).
- Fix: Only if user-targeted policies are missing: have the user lock and unlock the device or sign in again, then sync.
- Ref: <https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd>

### ETL-USO-INTERNAL — context

**Update Orchestrator (USO): internal call returned an error**

- Severity reason: FallbackError and ActivityError are the trace of internal calls, also of ones that were handled (0x80240024 means no updates were found). Such a line matters only if an update action failed with the same code; norn-trace compares them.
- Effect: none. Action needed: no. The call matters only next to a failed update action, which has a finding of its own.
- Match: `(?i)(FallbackError|ActivityError|Error\w*|Fail\w*)\b[^\n]{0,400}\b(wilResult\.hresult|hr|hresult|LastResult)=0x[8C][0-9A-F]{7}`
- Not: `(?i)\bstate=\w*Failed\b`
- Source: `^etl:`
- Cause: Internal error path of the Update Orchestrator.
- Fix: Nothing, unless a failed update action with the same code is named above.
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/how-windows-update-works>

### ETL-WU-FAILED-CALL — context

**Windows Update (ETL): internal call failed**

- Severity reason: The Windows Update Agent logs every internal call that returns an error, also the ones it expects and handles itself. Such a line matters only if a scan, download or installation failed with the same code; norn-trace compares them.
- Effect: none. Action needed: no. The call matters only next to a failed scan, download or installation, which has a finding of its own.
- Match: `\*FAILED\* \[0x[8C][0-9A-F]{7}\]`
- Not: `0x8024001E`
- Source: `^etl:`
- Cause: Internal error path of the Windows Update Agent (WindowsUpdate.log line '*FAILED* [code]').
- Fix: Nothing, unless a failed scan, download or installation with the same code is named above.
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-logs>

### ETL-WU-SERVICE-STOP — context

**Windows Update (ETL): call ended because the service or Windows was stopping**

- Severity reason: 0x8024001E means that the service or the device was shutting down while the call ran. Windows Update takes the work up again after the start; it is no fault of the download.
- Effect: none. Action needed: no. Windows Update goes on with the work after the next start.
- Match: `(?i)0x8024001E`
- Source: `^etl:`
- Cause: WU_E_SERVICE_STOP: the operation did not complete because the service or system was being shut down.
- Fix: Nothing to do as long as the same update is not reported as failed elsewhere in this report.
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>

### IME-WEB-ERROR — context

**IME: web request to the Intune service failed**

- Severity reason: Individual IME web errors are common and are retried; only clusters are noteworthy.
- Effect: unknown. Action needed: no. The agent repeats such requests on its own; an app that does not arrive has a finding of its own.
- Match: `(?i)(Web Exception occurs when sending network request|Non-retriable web exception)`
- Cause: The Intune Management Extension received an error from the service or could not reach it.
- Steps:
  - Find out whether the service behind this entry uses WinHTTP or the proxy settings of the user: WinHTTP has no proxy, while one is set for the user. If the network lets nobody out without it, the service needs it as well. (effort low; risk none; only with `winhttp-direct`, `user-proxy-set`)
  - Check which proxy WinHTTP has on the device (netsh winhttp show proxy). (effort low; risk none; looks for the cause; answered by `winhttp-proxy` within 1440 minutes)
  - Check which proxy or proxy script the user has set. (effort low; risk none; looks for the cause; answered by `user-proxy` within 1440 minutes)
  - If it recurs, check from the device that the Intune endpoints can be reached. (effort medium; risk none)
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/intune-endpoints>

### NETWORK-TIMEOUT — context

**A service did not answer in time (0x80072EE2)**

- Severity reason: A service of Windows got no answer in time and tries again on its own. It matters when it goes on, or when other findings show the same connection problem.
- Effect: unknown. Action needed: no. The service tries again on its own; the line alone does not show that anything is missing.
- Match: `(?i)(0x80072EE2|-2147012894|ERROR_INTERNET_TIMEOUT)`
- Not: `(?i)Enterprise-Diagnostics-Provider/Sync`
- Source: `^(evtx:|plain|text|defender|mp)`
- Cause: The component named in the title waited for a server and got no answer in time (12002). The line says which service it was; it is not a download of an app.
- Steps:
  - Find out whether the service behind this entry uses WinHTTP or the proxy settings of the user: WinHTTP has no proxy, while one is set for the user. If the network lets nobody out without it, the service needs it as well. (effort low; risk none; only with `winhttp-direct`, `user-proxy-set`)
  - Check which proxy WinHTTP has on the device (netsh winhttp show proxy). (effort low; risk none; looks for the cause; answered by `winhttp-proxy` within 1440 minutes)
  - Check which proxy or proxy script the user has set. (effort low; risk none; looks for the cause; answered by `user-proxy` within 1440 minutes)
  - See whether the times fall together with other network errors (no connection, VPN, sleep). (effort low; risk none)
  - If it recurs with a connection, check the path to the service named in the evidence. (effort medium; risk none)
- Ref: <https://learn.microsoft.com/en-us/windows/win32/wininet/wininet-errors>

### PMPC-INSTALL-FAILED-RESOLVED — context

**Earlier Patch My PC installation failed, app found or installed again later**

- Severity reason: The installation failed once; the app was installed or found again later, so it is no current problem.
- Effect: none. Action needed: no. The app was installed or found again later.
- Detector: `pmpc_install_failed_resolved`
- Cause: The Patch My PC ScriptRunner ended an installation with an error; a later check or installation of the same app was successful.
- Fix: Nothing to do now. If the app was reported missing in that period, compare the times with this run and with the checks after it.
- Ref: <https://docs.patchmypc.com/get-help/log-reference-guide>

### PSADT-STEP-TIMEOUT — context

**A step of a deployment script timed out**

- Severity reason: One step inside a deployment script took too long; this is not the time limit of the installer. The exit code of the package tells whether it mattered.
- Effect: none. Action needed: no. One step took too long; whether it mattered shows in the exit code of the package, which has a finding of its own.
- Match: `(?i)\b(timed out|time-?out (reached|expired|occurred))\b`
- Not: `(?i)(\binstall(er|ation)?\b[^\n\]\[:]{0,60}\b(timed out|time-?out (reached|expired|occurred))|installer process (has )?timed out)`
- Source: `^psadt$`
- Cause: A call inside the PSADT script did not answer in time. Many scripts have another way for this case.
- Fix: Only if the package failed: read the lines behind this one in the same log for what the script did instead.
- Ref: <https://psappdeploytoolkit.com/docs/reference/exit-codes>

### REMEDIATION-FAILED-BEFORE — context

**Remediation failed in earlier runs**

- Severity reason: Earlier runs only; the last run with a result has another state.
- Effect: none. Action needed: no. Only earlier runs failed; the last one has another result.
- Detector: `remediation_failed_before`
- Cause: One or more earlier runs ended with a failed remediation, a script error or a timeout. The section Remediations shows the state of the last run and the history.
- Fix: No action needed when the last run is compliant and the failure does not come back; otherwise compare the output of the failed runs.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/remediations>

### REQUIREMENT-NOT-MET — context

**Requirement rule not met: app will not be installed**

- Severity reason: Intended behavior when the requirement is set deliberately; explains the 'Not applicable' status.
- Effect: limited. Action needed: no. The app is not installed because its own requirement rule leaves this device out.
- Match: `(?i)(result of requirementMet: False|applicability state: NotApplicable|applicability: NotApplicable)`
- Cause: A requirement rule (script, registry, file, OS, architecture) is not met on this device.
- Fix: If the app is expected on this device, check its requirement rules against the device.
- Ref: <https://learn.microsoft.com/en-us/intune/app-management/deployment/troubleshoot-win32>

### RESTART-FILE-RENAMES — context

**Files are renamed or deleted at the next start (weak sign of a pending restart)**

- Severity reason: PendingFileRenameOperations alone is a weak sign: browsers, virus scanners and installers leave entries there without the need of a restart.
- Effect: none. Action needed: no. Such entries are common and go away with the next restart.
- Detector: `restart_file_renames`
- Cause: A program asked Windows to replace or delete files that were in use.
- Fix: Nothing to do on its own. If an installation or an app does not work as expected, restart the device first.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw>

### SCRIPT-32BIT — context

**Script runs as a 32-bit process on 64-bit Windows**

- Severity reason: Not an error, but a common cause of 'registry value not found' or wrong paths.
- Effect: none. Action needed: no. This is a setting and no error.
- Match: `(?i)(runAs32BitOn64\s*=\s*True|RunAs32Bit:\s*1\b)`
- Cause: The script runs in 32-bit PowerShell: access to HKLM\SOFTWARE is redirected to WOW6432Node and access to System32 to SysWOW64.
- Fix: Set 'Run script as 32-bit process on 64-bit clients' to 'No' in the script or detection settings, or address paths via Sysnative/registry views.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/apps/intune-management-extension>

### SCRIPT-STDERR-EXIT-0 — context

**Script wrote to the error stream and ended with exit code 0**

- Severity reason: Error output alone is no failure: the script ended with exit code 0.
- Effect: unknown. Action needed: check first. The agent takes exit code 0 as success; the error text shows whether the script did its work.
- Detector: `script_stderr_exit_0`
- Cause: The script produced error output (stderr), but its exit code is 0. The IME takes the exit code as the result.
- Fix: Read the error text in the evidence line: check that the script really reached its result and does not report 0 after an exception.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/apps/intune-management-extension>

### WIN32-EXIT-1641 — context

**Installer initiated a restart (1641)**

- Severity reason: The installer initiated a restart itself; expected behavior if intended.
- Effect: none. Action needed: no. The installation succeeded and started the restart itself.
- Match: `(?i)(lpExitCode[: ]+1641\b|error status: 1641\b|exit code \[1641\])`
- Cause: ERROR_SUCCESS_REBOOT_INITIATED: the installer initiated a restart.
- Fix: If unexpected: add REBOOT=ReallySuppress or /norestart to the install command and control restart behavior through Intune.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### WIN32-EXIT-3010 — context

**Installation succeeded, restart required (3010)**

- Severity reason: Success with a pending restart; only a problem if the restart never happens (see REBOOT-PENDING-3010).
- Effect: none. Action needed: no. The installation succeeded; at most the next restart is missing.
- Match: `(?i)(lpExitCode[: ]+3010\b|error status: 3010\b|exit code \[3010\])`
- Cause: ERROR_SUCCESS_REBOOT_REQUIRED: the installation succeeded but only takes effect after a restart.
- Steps:
  - Restart the device if the restart is still pending. (effort low; risk low; answered by `restart-since`)
  - To change the behaviour, check the restart settings of the app in Intune (Device restart behavior; return code 3010 = Soft reboot); otherwise nothing has to be done. (effort low; risk low; general troubleshooting)
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### WU-ERROR — context

**Windows Update reports an error code**

- Severity reason: A code of Windows Update in a log line. It matters only if a scan, download or installation failed with the same code; norn-trace compares them.
- Effect: none. Action needed: no. The code matters only next to a failed scan, download or installation, which has a finding of its own.
- Match: `(?i)\b0x8024[0-9A-F]{4}\b`
- Not: `(?i)(0x8024001E|\*FAILED\* \[0x|\[EventID 20\] Microsoft-Windows-WindowsUpdateClient)`
- Cause: Windows Update Agent code; its text stands below.
- Fix: Nothing, unless a failed scan, download or installation with the same code is named above.
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>

### WU-EVENT-APP-IN-USE — context

**Windows Update: Store app in use, update postponed**

- Severity reason: A Store app could not be updated because it was open (0x80073D02). Windows tries again later.
- Effect: none. Action needed: no. Windows tries again on its own when the app is closed.
- Match: `(?i)\[EventID 20\] Microsoft-Windows-WindowsUpdateClient[^\n]*errorCode=0x80073d02`
- Source: `^evtx:system`
- Cause: ERROR_PACKAGES_IN_USE: files of the app were in use.
- Fix: Nothing to do. If an app never gets updated, close it or restart the device.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/appxpkg/troubleshooting>

### NOISE-AUTOPILOT-JSON — noise

**Autopilot (ETL): optional JSON value missing (WIL trace)**

- Severity reason: The Autopilot service logs every optional JSON value it does not find as a WIL failure (0x8007000D ERROR_INVALID_DATA from jsonhelpers.cpp/jsonreader.cpp); hundreds of these lines appear on healthy devices.
- Effect: none. Action needed: no. Known harmless message of the Autopilot service.
- Match: `(?i)0x8007000D[^\n]{0,40}File=[^\n]{0,200}\\json(helpers|reader)\.cpp`
- Source: `^etl:`
- Cause: Internal WIL trace of the Autopilot JSON helpers.
- Fix: No action needed.

### NOISE-COMGMT — noise

**Co-management not available**

- Severity reason: Without a ConfigMgr client (Intune-only device), co-management is not available, as expected.
- Effect: none. Action needed: no. Known harmless message on a device without ConfigMgr.
- Match: `co-mgt features is not available`
- Cause: The IME checks whether a ConfigMgr client (co-management) is present.
- Fix: No action needed unless the device is supposed to be co-managed.

### NOISE-IME-ETW-PERMISSION — noise

**IME: no permissions on its trace provider to remove**

- Severity reason: Nothing to do: at its start the IME clears the permissions of its own trace provider; on a new device there are none yet.
- Effect: none. Action needed: no. Known harmless message at the start of the agent.
- Match: `Unable to remove all permissions from ETW provider`
- Cause: Start of the IME telemetry.
- Fix: No action needed.

### NOISE-NGEN-DEPENDENCY — noise

**.NET precompilation: optional assembly not found**

- Severity reason: Nothing to do: while precompiling .NET assemblies, ngen names every optional reference it cannot load. The program is installed and compiles the part at run time.
- Effect: none. Action needed: no. Known harmless message of the .NET precompilation.
- Match: `(?i)(Failed to load dependency \S+ of assembly|FileNotFoundException: Could not load file or assembly)`
- Source: `^msi$`
- Cause: Output of the .NET native image generator (ngen) inside an installer.
- Fix: No action needed.

### NOISE-PROCESS-HANDLE — noise

**IME: process handle invalid (no impact)**

- Severity reason: The IME itself states that this does not affect the flow.
- Effect: none. Action needed: no. Known harmless message of the agent.
- Match: `The process Handle is not valid and it does not impact the scenario`
- Cause: IME notice when the Agent Executor process exits.
- Fix: No action needed.

### NOISE-STATE-TRANSITION — noise

**IME state machine: transition definition**

- Severity reason: On startup the IME builds its state machine and logs every possible error transition; this is not an error that occurred.
- Effect: none. Action needed: no. Known harmless message at the start of the agent.
- Match: `^Adding new state transition - From:`
- Cause: Logged while the state machine is being built.
- Fix: No action needed.

### NOISE-TIME-PARSE — noise

**IME: empty timestamp could not be parsed**

- Severity reason: IME parser notice about an empty timestamp field; also occurs in runs with a successful installation.
- Effect: none. Action needed: no. Known harmless message about an empty field.
- Match: `\[Win32App\] Failed to parse (downloadStartTimeUTC|appResultCreatedTimeUTC) with`
- Cause: An optional time field in the app report is empty.
- Fix: No action needed.

### NOISE-WU-RESET-BLOCKS — noise

**Windows Update (ETL): no leftover blocks to clear**

- Severity reason: Nothing to do: before a download Windows Update clears the leftover blocks of an earlier one; the folder of a new download does not exist yet.
- Effect: none. Action needed: no. Known harmless message before a download.
- Match: `(?i)ResetPendingBlocks[^\n]*0x80070002`
- Source: `^etl:`
- Cause: Housekeeping of the download folder.
- Fix: No action needed.

## Order of the sources

From `crates/norn-core/data/source-order.yaml`. Where several sources answer a question, the report follows the first one of this order. The order decides only for the same thing, the same user and the same moment; further apart, the newer result counts. A source without a time never stands against an entry with one. No rule and no finding changes because of it.

### Is the app installed?

Same moment: the same attempt of an app, or 5 minutes.

1. **Detection by the agent** (state). It looks for the app itself, by the rules of its assignment, and Intune offers the app again when it is not found. An exit code only says how an installer ended.
   - Ref: <https://learn.microsoft.com/en-us/intune/app-management/deployment/add-win32>
2. **Exit code the agent got** (change). The result Intune goes by, read with the return codes of the assignment.
   - Ref: <https://learn.microsoft.com/en-us/intune/app-management/deployment/add-win32>
3. **Exit code in the log of the package** (change). What the deployment toolkit wrote before it ended. The agent may get another code, and only that one counts for Intune.
   - Assumption: That the agent stands above the toolkit is an assumption.
4. **Windows Installer in the Application log** (change). Windows Installer writes the result of every product itself, with a time. It is read for apps the MDM client installs, which are known by their product code.
   - Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/event-logging>
5. **Log of the Windows Installer** (change, followed only where no other source answers). A package can run several installers, so the result of one of them is not the one of the app.
   - Assumption: Which installer of a package is the app itself the log does not say.
   - Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>
6. **State stored in the registry** (state). The last result that was reported. It carries no time: it can be older than everything in the logs.
   - Assumption: The meaning of the values of the Intune agent (Win32Apps) is not documented.
   - Ref: <https://learn.microsoft.com/en-us/windows/client-management/mdm/enterprisedesktopappmanagement-csp>

### Did the update install?

Same moment: the same attempt of an app, or 10 minutes.

1. **Windows servicing in the Setup log** (change). Servicing changes the packages of Windows itself and writes the state a package has afterwards; Windows Update only hands it the work.
   - Assumption: The order of servicing and Windows Update is an assumption, no documentation of these events was found.
2. **Windows Update in the System log** (change). One entry per update with its result (19 installed, 20 failed), as the update history shows it.
   - Assumption: The meaning of the event IDs is read from their texts, no documentation of them was found.
3. **Trace of Windows Update** (change). It logs single steps of the installation for diagnosis. A step that failed can be repeated, and one that succeeded is not the end.
   - Assumption: That a step says less than the entry in the System log is an assumption.
   - Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-logs>

### Is the user signed in to Entra ID?

Same moment: the same attempt of an app, or 5 minutes.

1. **dsregcmd /status, run as the user** (state). It asks Windows for the Primary Refresh Token of the user who runs it. Run as SYSTEM it says nothing about a user and is not read here.
   - Ref: <https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd>
2. **Token request of the MDM client (event 224)** (state). The MDM client asked for a token of the user and got none at that moment. It names no user, and a request that succeeds is not logged.
   - Assumption: The meaning of the entry is read from its code, no documentation of the event was found.
3. **User session of the Intune agent** (state). The agent works for a user with an Entra ID account who has a session. Whether the token of this user is still valid it does not say.
   - Assumption: The line of the agent is not documented.

### Is a restart still due?

Same moment: the same attempt of an app, or 0 minutes.

1. **Signs of Windows in system.json** (state). What Windows servicing, Windows Update and others had set when the package was made. It is the latest look at the device, and such a sign goes away with the restart.
   - Assumption: That these signs stand above the logs is an assumption.
2. **Start of Windows in the System log** (change). A start after the request did what was asked for. It is named only where something asked for a restart.
   - Assumption: That a start satisfies every request before it is an assumption.
3. **Windows asks for a restart (event logs)** (change). Windows Update (21, 22) or servicing (4) needs a restart to finish an update.
   - Assumption: The meaning of the event IDs is read from their texts, no documentation of them was found.
4. **Exit code 3010 of an installation** (change). The installer asked for a restart to finish. Windows itself keeps no sign of it.
   - Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>
5. **No sign of Windows in system.json** (state, followed only where no other source answers). No sign is no proof: an installer that ends with 3010 need not leave one, and norn-collect writes "not set" also where it could not read one.
   - Assumption: How often a sign is missing although a restart is due was not measured.
