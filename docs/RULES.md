# Rules

Generated from `crates/norn-core/rules/builtin.yaml` by `tools/gen_rules_md.py`. This page lists the rule texts as they ship.

59 built-in rules. Every rule carries its own test cases (`tests.match` / `tests.no_match`), checked by `cargo test` and by `norn-trace rules`.

## Format

```yaml
- id: MY-RULE                 # unique; a rule in --rules DIR with the same id replaces the built-in one
  severity: blocker           # blocker | warning | context | noise
  rank: 0                     # optional: higher = listed first within the severity
  subject: '(?i)Process:\s*(\S+)' # optional: capture group 1 names the affected thing in the title
  correlate:                  # optional: attach events in a time window around each hit
    regex: '(?i)...'           #   events matching this, any source
    before: 5                  #   minutes before (default 5)
    after: 15                  #   minutes after (default 15)
  follows:                    # optional: mark as probable consequence of earlier rules
    rules: [OTHER-RULE]        #   if one of them hit up to `within` minutes earlier
    within: 180                #   minutes (default 180)
  reason: "..."              # required for context and noise: why it is not a problem
  title: "..."
  match:
    regex: '(?i)...'           # on the first 4 KB of the record
    not: '...'                 # optional exclusion
    source: '^(appworkload)$'  # optional: logical source (rotation suffix removed)
    component: '...'           # optional: CMTrace component (ETL: provider name)
    level: warning             # optional minimum level
  # or instead of match: detector: <built-in detector>
  cause: "..."
  fix: "..."
  refs: [https://...]
  tests: { match: ['...'], no_match: ['...'], source: appworkload, component: '...' }
```

Built-in detectors: `soft_reboot_without_reboot`, `reboot_during_install`, `detection_after_success`, `time_jump`, `dsreg_not_joined`, `dsreg_no_prt`, `dsreg_no_mdm`.

## Built-in rules

### AUTOPILOT-TPM — blocker

**Autopilot: securing hardware failed (0x800705B4)**

- Match: `(?i)(Securing your hardware \(Failed: 0x800705b4\)|0x800705B4[^\n]{0,80}(TPM|attestation|self-?deploy)|(TPM|attestation)[^\n]{0,80}0x800705B4)`
- Cause: According to Microsoft, the device does not meet the requirements for self-deploying mode (physical TPM 2.0, supported Windows version).
- Fix: Check TPM version and state (tpm.msc); virtual TPMs and TPM 1.2 do not work with self-deploying mode.
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-enrollment-errors>

### DETECTION-AFTER-SUCCESS — blocker

**Installer reports success, but detection does not find the app**

- Detector: `detection_after_success`
- Cause: The exit code was treated as success, but the subsequent detection reports 'NotDetected'. Intune then shows 0x87D1041C.
- Fix: Check the detection rule against the actual installation result (version, path, 32/64-bit, user context).
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/app-management/app-install-error-codes>

### DISK-FULL — blocker

**Not enough disk space**

- Match: `(?i)(0x80070070|-2147024784|ERROR_DISK_FULL|not enough (disk )?space|insufficient (disk )?space)`
- Cause: ERROR_DISK_FULL: not enough space on the disk for download, extraction or installation.
- Fix: Check free space on C: (IMECache and content staging need about twice the package size).
- Ref: <https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499->

### DOWNLOAD-ERROR — blocker

**Download of app content failed**

- Match: `(?i)("NewValue":"ErrorDownloadingContent"|download (failed|error)|failed to download)`
- Not: `(?i)Adding new state transition`
- Source: `(?i)^(appworkload|intunemanagementextension|appactionprocessor)$`
- Cause: The content (.intunewin) could not be downloaded; network, proxy, Delivery Optimization or CDN reachability.
- Fix: Check reachability of the Intune CDN endpoints and proxy/SSL inspection; review Delivery Optimization events and free disk space.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/intune-endpoints>

### DOWNLOAD-HASH-MISMATCH — blocker

**Download hash validation failed**

- Match: `(?i)(hash (validation|verification|check) (fail|did not pass|mismatch)|hash mismatch|hash doesn.?t match|failed to verify (the )?hash)`
- Source: `(?i)^(appworkload|intunemanagementextension|appactionprocessor)$`
- Cause: The downloaded content does not match the expected hash: corrupted or modified download (proxy, SSL inspection, cache).
- Fix: Exempt the Intune content endpoints from proxy/SSL inspection; clear the IME content cache and sync again.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/intune-endpoints>

### ENROLL-AUTO-MDM-FAILED — blocker

**Automatic MDM enrollment failed (0x8018002B)**

- Match: `(?i)(0x8018002B|-2145910741|Auto MDM Enroll: Failed)`
- Cause: According to Microsoft: the UPN contains an unverified or non-routable domain (e.g. .local), or the MDM user scope is set to 'None'.
- Fix: Set the users' UPN suffix to a verified domain; check the MDM user scope in Entra ID (Mobility (MDM and WIP)).
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-enrollment-errors>

### ENROLL-DEVICE-NOT-SUPPORTED — blocker

**Enrollment rejected: platform/version not supported (0x80180014)**

- Match: `(?i)(0x80180014|-2145910764|80180014)`
- Cause: MENROLL_E_DEVICENOTSUPPORTED. According to Intune troubleshooting, this usually means Windows (MDM) enrollment is not allowed in the tenant's enrollment restrictions.
- Fix: Intune admin center: Devices > Enrollment restrictions > Device platform restriction > Platform settings: allow Windows (MDM).
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-enrollment-errors>
- Ref: <https://learn.microsoft.com/en-us/windows/win32/mdmreg/mdm-registration-constants>

### ENROLL-MDM-BLOCKED — blocker

**MDM is blocked on the device (0x80180026)**

- Match: `(?i)(0x80180026|-2145910746)`
- Cause: MENROLL_E_DEVICE_MANAGEMENT_BLOCKED: MDM was blocked, possibly by Group Policy.
- Fix: Check the GPO 'Disable MDM Enrollment' or comparable settings.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/mdmreg/mdm-registration-constants>

### ENROLL-USER-LICENSE — blocker

**User license blocks enrollment (0x80180018)**

- Match: `(?i)(0x80180018|-2145910760)`
- Cause: MENROLL_E_USERLICENSE: 'The license of user is in bad state blocking enrollment.'
- Fix: Check the user's Intune license in Entra ID and assign one if missing.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/mdmreg/mdm-registration-constants>

### ESP-POLICY-PROVIDERS-TIMEOUT — blocker

**ESP device preparation: policy providers did not report in time**

- Match: `(?i)(PolicyProvidersInstallation_TimedOut|Timed out waiting for all policy providers)`
- Cause: During ESP device preparation Windows waits until every policy provider (typically the Intune Management Extension/Sidecar, which installs itself as an MSI) has reported its list of policies. One of them did not report within the time limit (errorCode 2147943860 = 0x800705B4, timeout). This is not an installer timeout: usually the IME could not be installed or started. If the finding title names an earlier root cause (e.g. HOTPATCH-MSI-C0000099 or MSI-EVENTLOG-ERROR), that one came first.
- Fix: Fix the earlier MSI/IME failure first (see the named root cause; Application log MsiInstaller events, IntuneManagementExtension.log), then reset/retry the device. Check that the IME can be installed (no MSI blocker, network to the Intune endpoints).
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/understand-troubleshoot-esp>
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/apps/intune-management-extension>

### ESP-TIMEOUT — blocker

**Enrollment Status Page: timeout**

- Match: `(?i)((enrollment status page|\bESP\b)[^\n]{0,80}(timed? ?out|time-?out (reached|expired|occurred)|exceeded)|EspTimeout)`
- Not: `(?i)(ESPTimeOutValue|Retrieving the ESP Timeout|ESP Timeout (value|successfully))`
- Cause: The ESP reached its time limit before all tracked apps/policies had finished.
- Fix: In the timeline, find the app or policy that ran last; check the ESP timeout and the list of blocking apps.
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-enrollment-errors>

### ETL-AUTOPILOT-ERROR — blocker

**Autopilot (ETL): error in the ModernDeployment flow**

- Match: `(?i)\b(hresult|hr|result|error\w*)=0x[8C][0-9A-F]{7}`
- Not: `(?i)0x8007000D[^\n]{0,40}File=[^\n]{0,200}\\json(helpers|reader)\.cpp`
- Source: `^etl:`
- Cause: The Autopilot/ModernDeployment provider reports an error (e.g. profile download, ZTD registration, self-deploying/TPM attestation).
- Fix: Look up the code; check Autopilot profile assignment and hardware hash in Intune, TPM state and network reachability (ztd.dds.microsoft.com, login.microsoftonline.com).
- Ref: <https://learn.microsoft.com/en-us/autopilot/troubleshooting-faq>
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-enrollment-errors>

### ETL-WU-INSTALL-FAILED — blocker

**Windows Update (ETL): update installation failed**

- Match: `(?i)((install(ation)?|commit)[^\n]{0,160}\bfail(ed|ure|s)?\b[^\n]{0,160}0x[8C][0-9A-F]{7}|Update\.Orchestrator[^\n]{0,120}· (InstallResult|DriverInstallResult|Commit|Install)\b[^\n]{0,400}\b(hr|hresult|wilActivity\.hresult|extendedErrorResult|installResult)=0x[8C][0-9A-F]{7})`
- Not: `\*FAILED\* \[0x`
- Source: `^etl:`
- Cause: The Windows Update Agent or Update Orchestrator reports an error while installing or committing an update. The code explanation names the cause (e.g. 0x80070643 installation error, 0x800F0922 system reserved partition/network, 0x80240034 download failed).
- Fix: Look up the code in the explanation; find the affected update in the timeline (ETL Windows Update / USO). For servicing errors (0x800F....) run DISM /Online /Cleanup-Image /RestoreHealth and check CBS.log; review update rings and restart deadlines in Intune.
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/windows-client/installing-updates-features-roles/common-windows-update-errors>

### HOTPATCH-MSI-C0000099 — blocker

**Hotpatch: Windows Installer fails with 0xC0000099 (known issue KB5132043)**

- Match: `(?is)Hotpatching failed.{0,600}?NtStatus:\s*0xc0000099`
- Cause: The hotpatch loader could not patch a process (Hotpatch-Loader event 153, NtStatus 0xC0000099 STATUS_ALLOTTED_SPACE_EXCEEDED). Microsoft lists this as a known issue of the November 2026 hotpatch KB5132043 (Windows 11 24H2/25H2/26H2): applications that load the 32-bit msi.dll fail to install or start. The evidence lists Windows Installer and MDM MSI failures (1719, 1603, MDM 1924, EnterpriseDesktopAppManagement LastError/Status) from 2 minutes before to 15 minutes after the hotpatch error.
- Fix: Microsoft workaround for KB5132043: set HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\HotPatchTableSize to 0x2000 and restart the device, then retry the installation. Check the Windows release health dashboard for the permanent fix.
- Ref: <https://support.microsoft.com/en-us/servicing/os/hotpatch/windows-11/2026/november-kb5132043-windows-11-24h2-25h2-26h2-security-update>
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/windows-autopatch/manage/windows-autopatch-hotpatch-updates>

### INSTALL-NOT-DETECTED — blocker

**App not detected after installation (0x87D1041C)**

- Match: `(?i)(0x87D1041C|-2016345060)`
- Cause: Intune: 'The application was not detected after installation completed successfully.' The installer reported success, but the detection rule does not find the app.
- Fix: Check the detection rule against the actual result (path, version, registry key, 32/64-bit path WOW6432Node, user vs. system context).
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/app-management/app-install-error-codes>

### INSTALL-TIMEOUT — blocker

**Installer exceeded the time limit**

- Match: `(?i)(install(er|ation)?[^\n]{0,60}(timed out|time-?out (reached|expired|occurred))|process (has )?timed out)`
- Not: `(?i)(timeout milliseconds|PolicyProvidersInstallation_TimedOut|waiting for all policy providers)`
- Cause: The installer ran longer than the allowed installation time (default 60 minutes) and was terminated.
- Fix: Check whether the installer is waiting for input (missing silent parameters, dialog in SYSTEM context); adjust the app's 'Installation time required (mins)'.
- Ref: <https://learn.microsoft.com/en-us/intune/app-management/deployment/troubleshoot-win32>

### MSI-EVENTLOG-ERROR — blocker

**Windows Installer reports a failed installation (Application log)**

- Match: `(?i)(\[EventID 11\d{3}\] MsiInstaller( \([^)]*\))?: [^\n]*(Error \d{4}|Installation failed|Removal failed|Configuration failed)|\[EventID 1033\] MsiInstaller( \([^)]*\))?: Data=[^;]*; Data=[^;]*; Data=[^;]*; Data=\d+;)`
- Not: `(?i)\[EventID 1033\] MsiInstaller( \([^)]*\))?: Data=[^;]*; Data=[^;]*; Data=[^;]*; Data=(0|3010|1641);`
- Source: `^evtx:application`
- Cause: MsiInstaller logged a failed installation: event 11xxx carries the Windows Installer error message number (e.g. Error 1719: Windows Installer service could not be accessed), event 1033 the installation status (e.g. 1603 fatal error). The product name is in the message.
- Fix: Look up the code in the explanation; read the verbose MSI log of the product (MDM: %windir%\system32\config\systemprofile\AppData\Local\mdm\<ProductCode>.log, IME: %ProgramData%\Microsoft\IntuneManagementExtension\Logs). Error 1719 right after a Hotpatch-Loader error points to HOTPATCH-MSI-C0000099.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/windows-installer-error-messages>
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### MSI-RETURN-VALUE-3 — blocker

**MSI action failed (Return value 3)**

- Match: `Return value 3\.?`
- Cause: A Windows Installer action failed; the installation is rolled back. The action on the same line or the lines before it show the cause.
- Fix: In the MSI log, read the first line with 'Return value 3' and the 20 lines before it (often a custom action, a missing file or a permissions problem).
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### PSADT-EXIT-60001 — blocker

**PSAppDeployToolkit: error in the deploy script (60001)**

- Match: `(?i)(exit code \[60001\]|lpExitCode[: ]+60001\b|lpExitCode: 60001 of app)`
- Cause: PSADT exit code 60001: 'An error occurred in Invoke-AppDeployToolkit.ps1. Check your script syntax use.' The deploy script aborted with an exception.
- Fix: Open the app's PSADT log (…_PSAppDeployToolkit_Install.log in the IME log folder or C:\Windows\Logs\Software) and read the last error message before the abort.
- Ref: <https://psappdeploytoolkit.com/docs/reference/exit-codes>

### PSADT-EXIT-FAILED — blocker

**PSAppDeployToolkit reports a failed run**

- Match: `(?i)\b(installation|uninstallation|repair|deployment|install|uninstall)\s+(failed|completed)(\s+in\s+\[[\d.,]+\]\s+seconds)?\s+with exit code \[(-?[1-9]\d*)\]`
- Not: `(?i)exit code \[(3010|1641|60001)\]`
- Cause: The PSADT package exited with an error code.
- Fix: In the PSADT log, read the lines before 'exit code'; look up the code (norn-trace codes <code>).
- Ref: <https://psappdeploytoolkit.com/docs/reference/exit-codes>

### REBOOT-DURING-INSTALL — blocker

**Restart or service restart in the middle of an installation**

- Detector: `reboot_during_install`
- Cause: A system boot or IME restart occurred between the start of an installer and its result. The installation result was lost; the IME will retry later.
- Fix: Check what triggered the restart (event 1074) and whether an installer restarts the device itself (exit 1641); reconcile maintenance windows/restart policies.
- Ref: <https://learn.microsoft.com/en-us/intune/app-management/deployment/troubleshoot-win32>

### SCRIPT-SIGNATURE-POLICY — blocker

**Script blocked by signature or execution policy**

- Match: `(?i)(is not digitally signed|running scripts is disabled|execution of scripts is disabled|PSSecurityException|UnauthorizedAccess.*about_Execution_Policies)`
- Not: `(?i)SOFTWARE RESTRICTION POLICY`
- Source: `(?i)^(agentexecutor|healthscripts|intunemanagementextension|appworkload|psadt)$`
- Cause: PowerShell refuses to run the script because of signature checking or execution policy.
- Fix: Check the 'Enforce script signature check' option or sign the script; reconcile the GPO execution policy (AllSigned) with IME scripts.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/apps/intune-management-extension>

### SCRIPT-TIMEOUT — blocker

**Script exceeded the time limit**

- Match: `(?i)(script|powershell|agent ?executor)[^\n]{0,80}(timed out|time-?out (reached|expired|occurred)|timeout exceeded)`
- Not: `(?i)(timeout milliseconds|\.timeout\b|TimeoutFilePath)`
- Source: `(?i)(agentexecutor|healthscripts|intunemanagementextension|appworkload|sensor)`
- Cause: A PowerShell script (platform script, remediation or detection script) ran too long and was aborted.
- Fix: Check the script for blocking waits (prompts, network calls without a timeout); run it locally in the same context and time it.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/apps/intune-management-extension>

### WIN32-EXIT-1603 — blocker

**Installation aborted with exit code 1603 (fatal error)**

- Match: `(?i)(lpExitCode[: ]+1603\b|error status: 1603\b|exit code \[1603\]|lpExitCode: 1603 of app)`
- Cause: Windows Installer reports ERROR_INSTALL_FAILURE: a fatal error occurred during installation. Common causes: missing prerequisite, a running process locking files, missing permissions in SYSTEM context, a failed custom action.
- Fix: Check the installer's MSI log (msiexec /l*v) and find the first line with 'Return value 3'; the action just before it is usually the cause. Test the install command locally as SYSTEM (psexec -s).
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### WIN32-EXIT-1638 — blocker

**Another version of the product is already installed (1638)**

- Match: `(?i)(lpExitCode[: ]+1638\b|error status: 1638\b|exit code \[1638\])`
- Cause: ERROR_PRODUCT_VERSION: another version of this product is already installed; a side-by-side or downgrade installation is not possible.
- Fix: Uninstall the old version first (supersedence with 'Uninstall previous version' or an uninstall step in the package) and verify that the detection rule targets the new version.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### WIN32-EXIT-UNMAPPED — blocker

**Unmapped exit code: Intune treats the installation as failed**

- Match: `(?i)Admin did NOT set mapping for lpExitCode: ?(-?\d+)`
- Cause: The installer exited with a code that is not listed in the app's return codes. The IME then sets the status to 'Error' (Setting enforcementState as: Error … without mapping).
- Fix: Look up the exit code (norn-trace codes <code>). If it is a legitimate vendor success code, add it under Return codes in Intune; otherwise look for the cause in the installer log (MSI/PSADT).
- Ref: <https://learn.microsoft.com/en-us/intune/app-management/deployment/troubleshoot-win32>

### ACCESS-DENIED — warning

**Access denied (0x80070005)**

- Match: `(?i)(0x80070005|-2147024891|access (is )?denied|UnauthorizedAccessException)`
- Not: `(?i)pending delete until reboot`
- Source: `(?i)^(appworkload|intunemanagementextension|agentexecutor|appactionprocessor|healthscripts|psadt|msi|registry)$`
- Cause: ERROR_ACCESS_DENIED: the executing context (SYSTEM or user) has no permissions on the resource.
- Fix: Check the app's install behavior (System/User) or the script's 'Run this script using the logged on credentials' setting; review AppLocker/WDAC events in the timeline.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499->

### DETECTION-ERROR — warning

**Detection failed (state could not be determined)**

- Match: `(?i)Detection for policy with id: [0-9a-f-]{36} resulted in action status: Failed`
- Cause: The app's detection did not complete; the state remains 'NotComputed'. For WinGet apps the Store/WinGet source is often unreachable.
- Fix: Check the related WinGet or detection script lines in the timeline; for WinGet, verify that the Store source is reachable.
- Ref: <https://learn.microsoft.com/en-us/intune/app-management/deployment/troubleshoot-win32>

### DOWNLOAD-TIMEOUT — warning

**Network timeout during download**

- Match: `(?i)(0x80072EE2|-2147012894|ERROR_INTERNET_TIMEOUT|download[^\n]{0,60}(timed out|timeout reached))`
- Cause: The connection to the download server timed out (WinINet 12002).
- Fix: Check network path, proxy and bandwidth; for large packages review Delivery Optimization and download time windows.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/wininet/wininet-errors>

### DSREG-NO-MDM — warning

**No MDM URL in dsregcmd**

- Detector: `dsreg_no_mdm`
- Cause: dsregcmd /status shows no MdmUrl: the tenant does not provide an MDM enrollment URL for this user/device (MDM user scope, license).
- Fix: Entra ID > Mobility (MDM and WIP) > Microsoft Intune: check the MDM user scope.
- Ref: <https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd>

### DSREG-NO-PRT — warning

**No Primary Refresh Token (PRT) for the user**

- Detector: `dsreg_no_prt`
- Cause: dsregcmd /status reports AzureAdPrt : NO. Single sign-on and user-targeted Intune assignments may fail.
- Fix: Have the user sign out and back in; run dsregcmd /status again as the user and read the diagnostic data in the SSO section.
- Ref: <https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd>

### DSREG-NOT-JOINED — warning

**Device is neither Entra joined nor Entra hybrid joined**

- Detector: `dsreg_not_joined`
- Cause: dsregcmd /status reports AzureAdJoined : NO. Without an Entra join, device-based Conditional Access and automatic MDM enrollment do not work.
- Fix: Check the join status and the events under Microsoft-Windows-User Device Registration.
- Ref: <https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd>

### ENROLL-ALREADY-ENROLLED — warning

**Device is already enrolled (0x8018000A / 0x8007064C)**

- Match: `(?i)(0x8018000A|-2145910774|0x8007064C|-2147023284)`
- Cause: Another user has already enrolled the device or joined it to Entra ID, or an old enrollment is still present.
- Fix: Remove the existing account under Settings > Accounts > Access work or school, then enroll again.
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-enrollment-errors>

### ETL-CSP-COMMAND-FAILED — warning

**MDM (ETL): CSP command failed (ConfigManager2)**

- Match: `(?i)\bResult=0x[8C][0-9A-F]{7}`
- Source: `^etl:`
- Cause: ConfigManager2 processes the OMA-URI/CSP commands from Intune; a command ended with an error (e.g. 0x86000011 node not found, 0x80070005 access denied, 0x82B00006 not supported).
- Fix: Compare the URI in the event with the profile in Intune (typo? does the Windows edition/version support the CSP?); look up the code.
- Ref: <https://learn.microsoft.com/en-us/windows/client-management/mdm/configuration-service-provider-reference>
- Ref: <https://learn.microsoft.com/en-us/windows/client-management/oma-dm-protocol-support>

### ETL-MDM-ERROR — warning

**MDM (ETL): DeviceManagement provider reports an error**

- Match: `(?i)\b(hresult|hr|result|error\w*|status)=0x[8C][0-9A-F]{7}`
- Source: `^etl:`
- Cause: The MDM client (OMA-DM, CSP processing, Win32/MSI deployment via EnterpriseDesktopAppManagement) reports an error with a code.
- Fix: Look up the code; find the affected policy/CSP in the message and compare it with the device's configuration status in Intune.
- Ref: <https://learn.microsoft.com/en-us/windows/client-management/mdm-diagnose-faq>
- Ref: <https://learn.microsoft.com/en-us/windows/win32/mdmreg/mdm-registration-constants>

### ETL-USO-ERROR — warning

**Update Orchestrator (USO) reports an error**

- Match: `(?i)(FallbackError|Error\w*|Fail\w*)\b[^\n]{0,400}\b(wilResult\.hresult|hr|hresult|LastResult)=0x[8C][0-9A-F]{7}`
- Source: `^etl:`
- Cause: The Update Session Orchestrator (UsoSvc) or the update UI reports an error; it drives scan, download, installation and restart for Windows Update for Business.
- Fix: Look up the code; compare the timestamp in the timeline with Windows Update ETL and restarts; review update ring policies (active hours, deadlines).
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/how-windows-update-works>
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>

### ETL-WU-DOWNLOAD-FAILED — warning

**Windows Update (ETL): download failed**

- Match: `(?i)(download\w*[^\n]{0,160}\bfail(ed|ure)?\b[^\n]{0,160}0x[8C][0-9A-F]{7}|Update\.Orchestrator[^\n]{0,120}· Download\w*\b[^\n]{0,400}\b(hr|hresult|wilActivity\.hresult)=0x[8C][0-9A-F]{7})`
- Not: `\*FAILED\* \[0x`
- Source: `^etl:`
- Cause: An update download ended with an error (BITS/Delivery Optimization, network, disk space, proxy).
- Fix: Look up the code; check Delivery Optimization and BITS reachability, free disk space and proxy settings.
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/do/waas-delivery-optimization-faq>

### ETL-WU-SCAN-FAILED — warning

**Windows Update (ETL): update scan failed**

- Match: `(?i)(\b(scan|search(ing)?|sync(hroniz\w+)?)\b[^\n]{0,120}\bfail(ed|ure)?\b[^\n]{0,120}0x[8C][0-9A-F]{7}|Exit code = 0x[8C][0-9A-F]{7}|Update\.Orchestrator[^\n]{0,120}· Scan\w*\b[^\n]{0,400}\b(hr|hresult|wilActivity\.hresult)=0x[8C][0-9A-F]{7})`
- Not: `\*FAILED\* \[0x`
- Source: `^etl:`
- Cause: The update scan (WSUS/Windows Update for Business/Store) ended with an error. Common causes: proxy/firewall (0x8024402C, 0x80072EE2), service endpoint unreachable, corrupted database (0x8024A000).
- Fix: Check network and proxy reachability of the update endpoints (netsh winhttp show proxy in the bundle), compare update source policies (WSUS vs. WUfB), look up the code in the explanation.
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-troubleshooting>

### FILE-NOT-FOUND — warning

**File not found (0x80070002)**

- Match: `(?i)(0x80070002|-2147024894)`
- Source: `(?i)^(appworkload|intunemanagementextension|agentexecutor|appactionprocessor|healthscripts|psadt|msi|registry)$`
- Cause: ERROR_FILE_NOT_FOUND: a specified file does not exist. For Win32 apps often a wrong install command, a file missing from the .intunewin package or a wrong working directory.
- Fix: Compare the install command with the package contents; check the relative path in the IMECache.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499->

### REBOOT-PENDING-3010 — warning

**Restart pending after 3010**

- Detector: `soft_reboot_without_reboot`
- Cause: An installation ended with 3010 (restart required), but no subsequent restart is visible in the available sources. Dependent apps and detection may fail until the device restarts.
- Fix: Restart the device or check the restart grace period in Intune; also collect the System event log (6005/6006/1074) if it is missing.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### REMEDIATION-FAILED — warning

**Remediation did not fix the issue**

- Match: `(?i)(the post detection script result for [0-9a-f-]{36} is False|remediation script exit code is [1-9]\d*)`
- Source: `(?i)(healthscripts|intunemanagementextension)`
- Cause: After the remediation script ran, the detection script still reports 'not compliant', or the remediation script exited with an error.
- Fix: Test the remediation and detection scripts together locally; check that the remediation takes effect in the right context (System/User).
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/remediations>

### SCRIPT-STDERR — warning

**Script wrote to the error stream**

- Match: `(?i)error from script =\s*\S`
- Source: `(?i)agentexecutor`
- Cause: The PowerShell script produced error output (stderr). This is not necessarily an abort, but it reveals exceptions in the script.
- Fix: Read the error text in the evidence line; test the script locally in the same context (SYSTEM/user, 32/64-bit).
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/apps/intune-management-extension>

### TIME-JUMP — warning

**Time jump in a log source**

- Detector: `time_jump`
- Cause: Consecutive entries of a source jump back in time by more than 90 minutes (clock correction, wrong time zone, BIOS clock), or entries lie in the future. Sequences around this point are unreliable. Backward jumps of up to 90 minutes (e.g. end of daylight saving time) are not reported.
- Fix: Check the device's time synchronization (w32time) and time zone.
- Ref: <https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-service-top>

### WIN32-EXIT-1618 — warning

**Another installation was in progress (1618)**

- Match: `(?i)(lpExitCode[: ]+1618\b|error status: 1618\b|exit code \[1618\])`
- Cause: ERROR_INSTALL_ALREADY_RUNNING: another Windows Installer installation was active (e.g. Windows Update, another app or a user setup).
- Fix: Usually resolves itself on the next attempt (by default Intune treats 1618 as 'Retry'). If it recurs, check dependencies/ordering and look for hung msiexec processes.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### WINGET-ERROR — warning

**WinGet reports an error code**

- Match: `(?i)(APPINSTALLER_CLI_ERROR_[A-Z_]+|0x8A15[0-9A-F]{4})`
- Cause: WinGet (App Installer) returned its own error code; see the code explanation for its meaning.
- Fix: Read the code explanation; check the WinGet logs (%TEMP%\winget, DiagOutputDir).
- Ref: <https://github.com/microsoft/winget-cli/blob/master/doc/windows/package-manager/winget/returnCodes.md>

### CODE-87D13B9F — context

**Code 0x87D13B9F reported**

- Severity reason: Microsoft documents this code only for iOS/iPadOS (VPP update available); no meaning is documented for Windows apps.
- Match: `(?i)(0x87D13B9F|-2016330849)`
- Cause: According to Microsoft's table of app installation errors: 'The VPP App has an update available' (iOS/iPadOS).
- Fix: On Windows devices, check the affected app's sequence in the timeline; the code alone does not explain a Windows error.
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/app-management/app-install-error-codes>

### ETL-EVENTS-LOST — context

**ETL: events lost during recording**

- Severity reason: Lost ETW events leave gaps in the timeline but are not a device error themselves.
- Match: `lost during recording: [1-9]`
- Source: `^etl:`
- Cause: The ETW session could not write all events to its buffers (buffers full, file size limit reached).
- Fix: Read sequences with caution; missing steps may have been lost.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/etw/logging-mode-constants>

### ETL-WU-FAILED-CALL — context

**Windows Update (ETL): internal call failed**

- Severity reason: The Windows Update Agent logs many internal *FAILED* calls that it handles itself (e.g. 0x80070032 for non-applicable rules); only clusters or a link to a scan/install failure are relevant.
- Match: `\*FAILED\* \[0x[8C][0-9A-F]{7}\]`
- Source: `^etl:`
- Cause: Internal error path of the Windows Update Agent (WindowsUpdate.log line '*FAILED* [code]'); see the code explanation for its meaning.
- Fix: Only follow up if the same code appears with a failed scan, download or installation.
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-logs>

### IME-WEB-ERROR — context

**IME: web request to the Intune service failed**

- Severity reason: Individual IME web errors are common and are retried; only clusters are noteworthy.
- Match: `(?i)(Web Exception occurs when sending network request|Non-retriable web exception)`
- Cause: The Intune Management Extension received an error from the service or could not reach it.
- Fix: If it recurs, check network/proxy and reachability of the Intune endpoints.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/intune-endpoints>

### REQUIREMENT-NOT-MET — context

**Requirement rule not met: app will not be installed**

- Severity reason: Intended behavior when the requirement is set deliberately; explains the 'Not applicable' status.
- Match: `(?i)(result of requirementMet: False|applicability state: NotApplicable|applicability: NotApplicable)`
- Cause: A requirement rule (script, registry, file, OS, architecture) is not met on this device.
- Fix: If the app is expected on this device, check its requirement rules against the device.
- Ref: <https://learn.microsoft.com/en-us/intune/app-management/deployment/troubleshoot-win32>

### SCRIPT-32BIT — context

**Script runs as a 32-bit process on 64-bit Windows**

- Severity reason: Not an error, but a common cause of 'registry value not found' or wrong paths.
- Match: `(?i)(runAs32BitOn64\s*=\s*True|RunAs32Bit:\s*1\b)`
- Cause: The script runs in 32-bit PowerShell: access to HKLM\SOFTWARE is redirected to WOW6432Node and access to System32 to SysWOW64.
- Fix: Set 'Run script as 32-bit process on 64-bit clients' to 'No' in the script or detection settings, or address paths via Sysnative/registry views.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/apps/intune-management-extension>

### WIN32-EXIT-1641 — context

**Installer initiated a restart (1641)**

- Severity reason: The installer initiated a restart itself; expected behavior if intended.
- Match: `(?i)(lpExitCode[: ]+1641\b|error status: 1641\b|exit code \[1641\])`
- Cause: ERROR_SUCCESS_REBOOT_INITIATED: the installer initiated a restart.
- Fix: If unexpected: add REBOOT=ReallySuppress or /norestart to the install command and control restart behavior through Intune.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### WIN32-EXIT-3010 — context

**Installation succeeded, restart required (3010)**

- Severity reason: Success with a pending restart; only a problem if the restart never happens (see REBOOT-PENDING-3010).
- Match: `(?i)(lpExitCode[: ]+3010\b|error status: 3010\b|exit code \[3010\])`
- Cause: ERROR_SUCCESS_REBOOT_REQUIRED: the installation succeeded but only takes effect after a restart.
- Fix: Check the app's restart settings in Intune (Device restart behavior; return code 3010 = Soft reboot).
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### WU-ERROR — context

**Windows Update reports an error code**

- Severity reason: Windows Update errors affect app installations only indirectly (e.g. 1618 due to concurrent installations).
- Match: `(?i)\b0x8024[0-9A-F]{4}\b`
- Cause: Windows Update Agent error; see the code explanation for its meaning.
- Fix: Look up the code; if it recurs, check the Windows Update logs (Get-WindowsUpdateLog).
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>

### NOISE-AUTOPILOT-JSON — noise

**Autopilot (ETL): optional JSON value missing (WIL trace)**

- Severity reason: The Autopilot service logs every optional JSON value it does not find as a WIL failure (0x8007000D ERROR_INVALID_DATA from jsonhelpers.cpp/jsonreader.cpp); hundreds of these lines appear on healthy devices.
- Match: `(?i)0x8007000D[^\n]{0,40}File=[^\n]{0,200}\\json(helpers|reader)\.cpp`
- Source: `^etl:`
- Cause: Internal WIL trace of the Autopilot JSON helpers.
- Fix: No action needed.

### NOISE-COMGMT — noise

**Co-management not available**

- Severity reason: Without a ConfigMgr client (Intune-only device), co-management is not available, as expected.
- Match: `co-mgt features is not available`
- Cause: The IME checks whether a ConfigMgr client (co-management) is present.
- Fix: No action needed unless the device is supposed to be co-managed.

### NOISE-PROCESS-HANDLE — noise

**IME: process handle invalid (no impact)**

- Severity reason: The IME itself states that this does not affect the flow.
- Match: `The process Handle is not valid and it does not impact the scenario`
- Cause: IME notice when the Agent Executor process exits.
- Fix: No action needed.

### NOISE-STATE-TRANSITION — noise

**IME state machine: transition definition**

- Severity reason: On startup the IME builds its state machine and logs every possible error transition; this is not an error that occurred.
- Match: `^Adding new state transition - From:`
- Cause: Logged while the state machine is being built.
- Fix: No action needed.

### NOISE-TIME-PARSE — noise

**IME: empty timestamp could not be parsed**

- Severity reason: IME parser notice about an empty timestamp field; also occurs in runs with a successful installation.
- Match: `\[Win32App\] Failed to parse (downloadStartTimeUTC|appResultCreatedTimeUTC) with`
- Cause: An optional time field in the app report is empty.
- Fix: No action needed.
