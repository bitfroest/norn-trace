# Rules

Generated from `crates/norn-core/rules/builtin.yaml` by `tools/gen_rules_md.py`. Rule texts are German (the reports are German); this page lists them as they ship.

55 built-in rules. Every rule carries its own test cases (`tests.match` / `tests.no_match`), checked by `cargo test` and by `norn-trace rules`.

## Format

```yaml
- id: MY-RULE                 # unique; a rule in --rules DIR with the same id replaces the built-in one
  severity: blocker           # blocker | warning | context | noise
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

**Autopilot: Hardware-Absicherung fehlgeschlagen (0x800705B4)**

- Match: `(?i)(Securing your hardware \(Failed: 0x800705b4\)|0x800705B4[^\n]{0,80}(TPM|attestation|self-?deploy)|(TPM|attestation)[^\n]{0,80}0x800705B4)`
- Cause: Laut Microsoft erfüllt das Gerät die Voraussetzungen für den Self-Deploying-Modus nicht (physisches TPM 2.0, unterstützte Windows-Version).
- Fix: TPM-Version und -Zustand prüfen (tpm.msc); virtuelle TPMs und TPM 1.2 funktionieren mit Self-Deploying nicht.
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-enrollment-errors>

### DETECTION-AFTER-SUCCESS — blocker

**Installer meldet Erfolg, Erkennung findet die App nicht**

- Detector: `detection_after_success`
- Cause: Der Exit-Code wurde als Erfolg gewertet, die anschliessende Erkennung meldet «NotDetected». Intune zeigt dann 0x87D1041C.
- Fix: Erkennungsregel gegen das reale Installationsergebnis prüfen (Version, Pfad, 32/64-Bit, Benutzerkontext).
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/app-management/app-install-error-codes>

### DISK-FULL — blocker

**Zu wenig Speicherplatz**

- Match: `(?i)(0x80070070|-2147024784|ERROR_DISK_FULL|not enough (disk )?space|insufficient (disk )?space)`
- Cause: ERROR_DISK_FULL: Auf dem Datenträger ist nicht genug Platz für Download, Entpacken oder Installation.
- Fix: Freien Platz auf C: prüfen (IMECache und Content-Staging brauchen etwa das Doppelte der Paketgrösse).
- Ref: <https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499->

### DOWNLOAD-ERROR — blocker

**Download des App-Inhalts fehlgeschlagen**

- Match: `(?i)("NewValue":"ErrorDownloadingContent"|download (failed|error)|failed to download)`
- Not: `(?i)Adding new state transition`
- Source: `(?i)^(appworkload|intunemanagementextension|appactionprocessor)$`
- Cause: Der Inhalt (.intunewin) konnte nicht heruntergeladen werden; Netzwerk, Proxy, Delivery Optimization oder CDN-Erreichbarkeit.
- Fix: Erreichbarkeit der Intune-CDN-Endpunkte und Proxy/SSL-Inspection prüfen; Delivery-Optimization-Ereignisse und freien Speicher kontrollieren.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/intune-endpoints>

### DOWNLOAD-HASH-MISMATCH — blocker

**Hash-Prüfung des Downloads fehlgeschlagen**

- Match: `(?i)(hash (validation|verification|check) (fail|did not pass|mismatch)|hash mismatch|hash doesn.?t match|failed to verify (the )?hash)`
- Source: `(?i)^(appworkload|intunemanagementextension|appactionprocessor)$`
- Cause: Der heruntergeladene Inhalt passt nicht zum erwarteten Hash: beschädigter oder veränderter Download (Proxy, SSL-Inspection, Cache).
- Fix: Proxy/SSL-Inspection für die Intune-Content-Endpunkte ausnehmen; IME-Content-Cache leeren und erneut synchronisieren.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/intune-endpoints>

### ENROLL-AUTO-MDM-FAILED — blocker

**Automatische MDM-Registrierung fehlgeschlagen (0x8018002B)**

- Match: `(?i)(0x8018002B|-2145910741|Auto MDM Enroll: Failed)`
- Cause: Laut Microsoft: Der UPN enthält eine nicht verifizierte oder nicht routbare Domäne (z. B. .local) oder der MDM-Benutzerbereich steht auf «Keine».
- Fix: UPN-Suffix der Benutzer auf eine verifizierte Domäne setzen; MDM-Benutzerbereich in Entra ID (Mobilität) prüfen.
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-enrollment-errors>

### ENROLL-DEVICE-NOT-SUPPORTED — blocker

**Registrierung abgelehnt: Plattform/Version nicht unterstützt (0x80180014)**

- Match: `(?i)(0x80180014|-2145910764|80180014)`
- Cause: MENROLL_E_DEVICENOTSUPPORTED. Laut Intune-Troubleshooting ist dann meist die Windows-(MDM-)Registrierung in den Registrierungsbeschränkungen des Mandanten nicht erlaubt.
- Fix: Intune Admin Center: Geräte > Registrierungsbeschränkungen > Gerätetyp-Einschränkung > Plattformeinstellungen: Windows (MDM) erlauben.
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-enrollment-errors>
- Ref: <https://learn.microsoft.com/en-us/windows/win32/mdmreg/mdm-registration-constants>

### ENROLL-MDM-BLOCKED — blocker

**MDM ist auf dem Gerät blockiert (0x80180026)**

- Match: `(?i)(0x80180026|-2145910746)`
- Cause: MENROLL_E_DEVICE_MANAGEMENT_BLOCKED: MDM wurde blockiert, möglicherweise durch Gruppenrichtlinie.
- Fix: GPO «Disable MDM Enrollment» bzw. vergleichbare Einstellungen prüfen.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/mdmreg/mdm-registration-constants>

### ENROLL-USER-LICENSE — blocker

**Lizenz des Benutzers blockiert die Registrierung (0x80180018)**

- Match: `(?i)(0x80180018|-2145910760)`
- Cause: MENROLL_E_USERLICENSE: «The license of user is in bad state blocking enrollment.»
- Fix: Intune-Lizenz des Benutzers in Entra ID prüfen und zuweisen.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/mdmreg/mdm-registration-constants>

### ESP-TIMEOUT — blocker

**Enrollment Status Page: Zeitüberschreitung**

- Match: `(?i)((enrollment status page|\bESP\b)[^\n]{0,80}(timed? ?out|time-?out (reached|expired|occurred)|exceeded)|EspTimeout)`
- Cause: Die ESP hat ihr Zeitlimit erreicht, bevor alle verfolgten Apps/Richtlinien fertig waren.
- Fix: In der Zeitachse die App bzw. Richtlinie suchen, die zuletzt lief; ESP-Zeitlimit und die Liste der blockierenden Apps prüfen.
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-enrollment-errors>

### ETL-AUTOPILOT-ERROR — blocker

**Autopilot (ETL): Fehler im ModernDeployment-Ablauf**

- Match: `(?i)\b(hresult|hr|result|error\w*)=0x[8C][0-9A-F]{7}`
- Source: `^etl:`
- Cause: Der Autopilot-/ModernDeployment-Provider meldet einen Fehler (z. B. Profil-Download, ZTD-Registrierung, Self-Deploying/TPM-Attestierung).
- Fix: Code nachschlagen; Autopilot-Profilzuweisung und Geräte-Hash in Intune, TPM-Status und Netzwerk-Erreichbarkeit (ztd.dds.microsoft.com, login.microsoftonline.com) prüfen.
- Ref: <https://learn.microsoft.com/en-us/autopilot/troubleshooting-faq>
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-enrollment-errors>

### ETL-WU-INSTALL-FAILED — blocker

**Windows Update (ETL): Installation eines Updates fehlgeschlagen**

- Match: `(?i)((install(ation)?|commit)[^\n]{0,160}\bfail(ed|ure|s)?\b[^\n]{0,160}0x[8C][0-9A-F]{7}|Update\.Orchestrator[^\n]{0,120}· (InstallResult|DriverInstallResult|Commit|Install)\b[^\n]{0,400}\b(hr|hresult|wilActivity\.hresult|extendedErrorResult|installResult)=0x[8C][0-9A-F]{7})`
- Not: `\*FAILED\* \[0x`
- Source: `^etl:`
- Cause: Der Windows-Update-Agent bzw. Update Orchestrator meldet einen Fehler beim Installieren oder Übernehmen (Commit) eines Updates. Die Code-Erklärung nennt die Ursache (z. B. 0x80070643 Installationsfehler, 0x800F0922 Systemreservierte Partition/Netz, 0x80240034 Download fehlgeschlagen).
- Fix: Code in der Erklärung nachschlagen; betroffenes Update in der Zeitachse (ETL Windows Update / USO) suchen. Bei Servicing-Fehlern (0x800F....) DISM /Online /Cleanup-Image /RestoreHealth und CBS.log prüfen; Update-Ring und Neustartfristen in Intune prüfen.
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/windows-client/installing-updates-features-roles/common-windows-update-errors>

### INSTALL-NOT-DETECTED — blocker

**App nach Installation nicht erkannt (0x87D1041C)**

- Match: `(?i)(0x87D1041C|-2016345060)`
- Cause: Intune: «The application was not detected after installation completed successfully.» Der Installer meldete Erfolg, die Erkennungsregel findet die App aber nicht.
- Fix: Erkennungsregel gegen das reale Ergebnis prüfen (Pfad, Version, Registry-Schlüssel, 32/64-Bit-Pfad WOW6432Node, Benutzer- vs. Systemkontext).
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/app-management/app-install-error-codes>

### INSTALL-TIMEOUT — blocker

**Installer überschritt die Zeitgrenze**

- Match: `(?i)(install(er|ation)?[^\n]{0,60}(timed out|time-?out (reached|expired|occurred))|process (has )?timed out)`
- Not: `(?i)timeout milliseconds`
- Cause: Der Installer lief länger als die erlaubte Installationszeit (Standard 60 Minuten) und wurde beendet.
- Fix: Prüfen, ob der Installer auf eine Eingabe wartet (fehlende Silent-Parameter, Dialog im SYSTEM-Kontext); maximale Installationszeit der App anpassen.
- Ref: <https://learn.microsoft.com/en-us/intune/app-management/deployment/troubleshoot-win32>

### MSI-RETURN-VALUE-3 — blocker

**MSI-Aktion fehlgeschlagen (Return value 3)**

- Match: `Return value 3\.?`
- Cause: Eine Windows-Installer-Aktion ist fehlgeschlagen; die Installation wird zurückgerollt. Die Aktion in derselben Zeile bzw. die Zeilen davor zeigen die Ursache.
- Fix: Im MSI-Log die erste Zeile mit «Return value 3» und die 20 Zeilen davor lesen (oft eine Custom Action, eine fehlende Datei oder ein Rechteproblem).
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### PSADT-EXIT-60001 — blocker

**PSAppDeployToolkit: Fehler im Deploy-Skript (60001)**

- Match: `(?i)(exit code \[60001\]|lpExitCode[: ]+60001\b|lpExitCode: 60001 of app)`
- Cause: PSADT-Exit-Code 60001: «An error occurred in Invoke-AppDeployToolkit.ps1. Check your script syntax use.» Das Deploy-Skript ist mit einer Ausnahme abgebrochen.
- Fix: PSADT-Log der App (…_PSAppDeployToolkit_Install.log im IME-Logordner oder C:\Windows\Logs\Software) öffnen und die letzte Fehlermeldung vor dem Abbruch lesen.
- Ref: <https://psappdeploytoolkit.com/docs/reference/exit-codes>

### PSADT-EXIT-FAILED — blocker

**PSAppDeployToolkit meldet fehlgeschlagene Ausführung**

- Match: `(?i)\b(installation|uninstallation|repair|deployment|install|uninstall)\s+(failed|completed)(\s+in\s+\[[\d.,]+\]\s+seconds)?\s+with exit code \[(-?[1-9]\d*)\]`
- Not: `(?i)exit code \[(3010|1641|60001)\]`
- Cause: Das PSADT-Paket hat mit einem Fehlercode geendet.
- Fix: Im PSADT-Log die Zeilen vor «exit code» lesen; Code nachschlagen (norn-trace codes <code>).
- Ref: <https://psappdeploytoolkit.com/docs/reference/exit-codes>

### REBOOT-DURING-INSTALL — blocker

**Neustart oder Dienst-Neustart mitten in einer Installation**

- Detector: `reboot_during_install`
- Cause: Zwischen dem Start eines Installers und seinem Ergebnis liegt ein Systemstart bzw. ein Neustart der IME. Das Ergebnis der Installation ging verloren; die IME versucht es später erneut.
- Fix: Prüfen, wer den Neustart ausgelöst hat (Ereignis 1074), und ob ein Installer selbst neu startet (Exit 1641); Wartungsfenster/Neustart-Richtlinien abgleichen.
- Ref: <https://learn.microsoft.com/en-us/intune/app-management/deployment/troubleshoot-win32>

### SCRIPT-SIGNATURE-POLICY — blocker

**Skript durch Signatur- oder Ausführungsrichtlinie blockiert**

- Match: `(?i)(is not digitally signed|running scripts is disabled|execution of scripts is disabled|PSSecurityException|UnauthorizedAccess.*about_Execution_Policies)`
- Not: `(?i)SOFTWARE RESTRICTION POLICY`
- Source: `(?i)^(agentexecutor|healthscripts|intunemanagementextension|appworkload|psadt)$`
- Cause: PowerShell verweigert die Ausführung wegen Signaturprüfung oder Ausführungsrichtlinie.
- Fix: Option «Skriptsignaturprüfung erzwingen» prüfen bzw. Skript signieren; GPO-Ausführungsrichtlinie (AllSigned) gegen IME-Skripte abgleichen.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/apps/intune-management-extension>

### SCRIPT-TIMEOUT — blocker

**Skript überschritt die Zeitgrenze**

- Match: `(?i)(script|powershell|agent ?executor)[^\n]{0,80}(timed out|time-?out (reached|expired|occurred)|timeout exceeded)`
- Not: `(?i)(timeout milliseconds|\.timeout\b|TimeoutFilePath)`
- Source: `(?i)(agentexecutor|healthscripts|intunemanagementextension|appworkload|sensor)`
- Cause: Ein PowerShell-Skript (Plattform-Skript, Remediation oder Erkennungsskript) lief zu lange und wurde abgebrochen.
- Fix: Skript auf Wartezustände prüfen (Eingabeaufforderungen, Netzwerkzugriffe ohne Timeout); lokal im selben Kontext mit Zeitmessung ausführen.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/apps/intune-management-extension>

### WIN32-EXIT-1603 — blocker

**Installation mit Exit-Code 1603 (schwerer Fehler) abgebrochen**

- Match: `(?i)(lpExitCode[: ]+1603\b|error status: 1603\b|exit code \[1603\]|lpExitCode: 1603 of app)`
- Cause: Windows Installer meldet ERROR_INSTALL_FAILURE: während der Installation trat ein schwerer Fehler auf. Häufig: fehlende Voraussetzung, laufender Prozess sperrt Dateien, fehlende Rechte im SYSTEM-Kontext, abgebrochene Custom Action.
- Fix: MSI-Log des Installers prüfen (msiexec /l*v), dort die erste Zeile mit «Return value 3» suchen; die Aktion davor ist meist die Ursache. Installationsbefehl lokal als SYSTEM testen (psexec -s).
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### WIN32-EXIT-1638 — blocker

**Andere Version des Produkts bereits installiert (1638)**

- Match: `(?i)(lpExitCode[: ]+1638\b|error status: 1638\b|exit code \[1638\])`
- Cause: ERROR_PRODUCT_VERSION: Eine andere Version dieses Produkts ist bereits installiert; ein Parallel- oder Downgrade-Install ist nicht möglich.
- Fix: Alte Version vorher deinstallieren (Supersedence mit «Deinstallieren» oder Uninstall im Paket) und die Erkennungsregel auf die Zielversion prüfen.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### WIN32-EXIT-UNMAPPED — blocker

**Exit-Code ohne Zuordnung: Intune wertet die Installation als fehlgeschlagen**

- Match: `(?i)Admin did NOT set mapping for lpExitCode: ?(-?\d+)`
- Cause: Der Installer endete mit einem Exit-Code, der in den Rückgabecodes der App nicht hinterlegt ist. Die IME setzt den Status dann auf «Fehler» (Setting enforcementState as: Error … without mapping).
- Fix: Exit-Code nachschlagen (norn-trace codes <code>). Ist er ein legitimer Erfolgscode des Herstellers, in Intune unter Rückgabecodes eintragen; sonst die Ursache im Installer-Log (MSI/PSADT) suchen.
- Ref: <https://learn.microsoft.com/en-us/intune/app-management/deployment/troubleshoot-win32>

### ACCESS-DENIED — warning

**Zugriff verweigert (0x80070005)**

- Match: `(?i)(0x80070005|-2147024891|access (is )?denied|UnauthorizedAccessException)`
- Not: `(?i)pending delete until reboot`
- Source: `(?i)^(appworkload|intunemanagementextension|agentexecutor|appactionprocessor|healthscripts|psadt|msi|registry)$`
- Cause: ERROR_ACCESS_DENIED: Der ausführende Kontext (SYSTEM oder Benutzer) hat keine Rechte auf die Ressource.
- Fix: Installationskontext (System/Benutzer) der App bzw. «Als angemeldeter Benutzer ausführen» des Skripts prüfen; AppLocker/WDAC-Ereignisse in der Zeitachse ansehen.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499->

### DETECTION-ERROR — warning

**Erkennung fehlgeschlagen (Status nicht ermittelbar)**

- Match: `(?i)Detection for policy with id: [0-9a-f-]{36} resulted in action status: Failed`
- Cause: Die Erkennung (Detection) der App lief nicht durch; der Zustand bleibt «NotComputed». Bei WinGet-Apps oft Store-/WinGet-Quelle nicht erreichbar.
- Fix: Zugehörige WinGet- bzw. Erkennungsskript-Zeilen in der Zeitachse prüfen; bei WinGet die Erreichbarkeit der Store-Quelle kontrollieren.
- Ref: <https://learn.microsoft.com/en-us/intune/app-management/deployment/troubleshoot-win32>

### DOWNLOAD-TIMEOUT — warning

**Netzwerk-Zeitüberschreitung beim Download**

- Match: `(?i)(0x80072EE2|-2147012894|ERROR_INTERNET_TIMEOUT|download[^\n]{0,60}(timed out|timeout reached))`
- Cause: Die Verbindung zum Download-Server lief in eine Zeitüberschreitung (WinINet 12002).
- Fix: Netzwerkpfad, Proxy und Bandbreite prüfen; bei grossen Paketen Delivery Optimization und Download-Zeitfenster kontrollieren.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/wininet/wininet-errors>

### DSREG-NO-MDM — warning

**Keine MDM-URL in dsregcmd**

- Detector: `dsreg_no_mdm`
- Cause: dsregcmd /status zeigt keine MdmUrl: Der Mandant liefert keine MDM-Registrierungs-URL für diesen Benutzer/dieses Gerät (MDM-Benutzerbereich, Lizenz).
- Fix: Entra ID > Mobilität (MDM und WIP) > Microsoft Intune: MDM-Benutzerbereich prüfen.
- Ref: <https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd>

### DSREG-NO-PRT — warning

**Kein Primary Refresh Token (PRT) für den Benutzer**

- Detector: `dsreg_no_prt`
- Cause: dsregcmd /status meldet AzureAdPrt : NO. Single Sign-on und benutzerbezogene Intune-Zuweisungen können scheitern.
- Fix: Benutzer ab- und anmelden lassen; dsregcmd /status als Benutzer erneut ausführen und Diagnosedaten im SSO-Abschnitt lesen.
- Ref: <https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd>

### DSREG-NOT-JOINED — warning

**Gerät ist weder Entra-joined noch Entra-hybrid-joined**

- Detector: `dsreg_not_joined`
- Cause: dsregcmd /status meldet AzureAdJoined : NO. Ohne Entra-Join funktionieren gerätebasierter bedingter Zugriff und automatische MDM-Registrierung nicht.
- Fix: Join-Status und Ereignisse unter Microsoft-Windows-User Device Registration prüfen.
- Ref: <https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd>

### ENROLL-ALREADY-ENROLLED — warning

**Gerät ist bereits registriert (0x8018000A / 0x8007064C)**

- Match: `(?i)(0x8018000A|-2145910774|0x8007064C|-2147023284)`
- Cause: Ein anderer Benutzer hat das Gerät bereits registriert bzw. mit Entra ID verbunden, oder eine alte Registrierung ist noch vorhanden.
- Fix: Unter Einstellungen > Konten > Auf Arbeits- oder Schulkonto zugreifen das vorhandene Konto entfernen; danach neu registrieren.
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-enrollment-errors>

### ETL-CSP-COMMAND-FAILED — warning

**MDM (ETL): CSP-Befehl fehlgeschlagen (ConfigManager2)**

- Match: `(?i)\bResult=0x[8C][0-9A-F]{7}`
- Source: `^etl:`
- Cause: ConfigManager2 verarbeitet die OMA-URI-/CSP-Befehle aus Intune; ein Befehl wurde mit Fehler beendet (z. B. 0x86000011 Knoten nicht gefunden, 0x80070005 Zugriff verweigert, 0x82B00006 nicht unterstützt).
- Fix: URI im Ereignis mit dem Profil in Intune abgleichen (Tippfehler, Windows-Edition/Version unterstützt den CSP?); Code nachschlagen.
- Ref: <https://learn.microsoft.com/en-us/windows/client-management/mdm/configuration-service-provider-reference>
- Ref: <https://learn.microsoft.com/en-us/windows/client-management/oma-dm-protocol-support>

### ETL-MDM-ERROR — warning

**MDM (ETL): DeviceManagement-Provider meldet Fehler**

- Match: `(?i)\b(hresult|hr|result|error\w*|status)=0x[8C][0-9A-F]{7}`
- Source: `^etl:`
- Cause: Der MDM-Client (OMA-DM, CSP-Verarbeitung, Win32/MSI-Verteilung über EnterpriseDesktopAppManagement) meldet einen Fehler mit Code.
- Fix: Code nachschlagen; betroffene Richtlinie/CSP in der Meldung suchen und in Intune den Konfigurationsstatus des Geräts vergleichen.
- Ref: <https://learn.microsoft.com/en-us/windows/client-management/mdm-diagnose-faq>
- Ref: <https://learn.microsoft.com/en-us/windows/win32/mdmreg/mdm-registration-constants>

### ETL-USO-ERROR — warning

**Update Orchestrator (USO) meldet Fehler**

- Match: `(?i)(FallbackError|Error\w*|Fail\w*)\b[^\n]{0,400}\b(wilResult\.hresult|hr|hresult|LastResult)=0x[8C][0-9A-F]{7}`
- Source: `^etl:`
- Cause: Der Update Session Orchestrator (UsoSvc) bzw. die Update-Oberfläche meldet einen Fehler; er steuert Suche, Download, Installation und Neustart für Windows Update for Business.
- Fix: Code nachschlagen; Zeitpunkt in der Zeitachse mit Windows-Update-ETL und Neustarts vergleichen; Update-Ring-Richtlinien (Aktiv-Stunden, Fristen) prüfen.
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/how-windows-update-works>
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>

### ETL-WU-DOWNLOAD-FAILED — warning

**Windows Update (ETL): Download fehlgeschlagen**

- Match: `(?i)(download\w*[^\n]{0,160}\bfail(ed|ure)?\b[^\n]{0,160}0x[8C][0-9A-F]{7}|Update\.Orchestrator[^\n]{0,120}· Download\w*\b[^\n]{0,400}\b(hr|hresult|wilActivity\.hresult)=0x[8C][0-9A-F]{7})`
- Not: `\*FAILED\* \[0x`
- Source: `^etl:`
- Cause: Ein Update-Download wurde mit Fehler beendet (BITS/Delivery Optimization, Netz, Speicherplatz, Proxy).
- Fix: Code nachschlagen; Delivery-Optimization- und BITS-Erreichbarkeit, freien Speicher und Proxy-Einstellungen prüfen.
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/do/waas-delivery-optimization-faq>

### ETL-WU-SCAN-FAILED — warning

**Windows Update (ETL): Suche nach Updates fehlgeschlagen**

- Match: `(?i)(\b(scan|search(ing)?|sync(hroniz\w+)?)\b[^\n]{0,120}\bfail(ed|ure)?\b[^\n]{0,120}0x[8C][0-9A-F]{7}|Exit code = 0x[8C][0-9A-F]{7}|Update\.Orchestrator[^\n]{0,120}· Scan\w*\b[^\n]{0,400}\b(hr|hresult|wilActivity\.hresult)=0x[8C][0-9A-F]{7})`
- Not: `\*FAILED\* \[0x`
- Source: `^etl:`
- Cause: Die Update-Suche (WSUS/Windows Update for Business/Store) wurde mit Fehler beendet. Häufig: Proxy/Firewall (0x8024402C, 0x80072EE2), Dienst-Endpunkt nicht erreichbar, beschädigte Datenbank (0x8024A000).
- Fix: Netzwerk- und Proxy-Erreichbarkeit der Update-Endpunkte prüfen (netsh winhttp show proxy im Paket), Richtlinien für Update-Quelle (WSUS vs. WUfB) vergleichen, Code in der Erklärung nachschlagen.
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-troubleshooting>

### FILE-NOT-FOUND — warning

**Datei nicht gefunden (0x80070002)**

- Match: `(?i)(0x80070002|-2147024894)`
- Source: `(?i)^(appworkload|intunemanagementextension|agentexecutor|appactionprocessor|healthscripts|psadt|msi|registry)$`
- Cause: ERROR_FILE_NOT_FOUND: Eine angegebene Datei existiert nicht. Bei Win32-Apps oft ein falscher Installationsbefehl, eine fehlende Datei im .intunewin-Paket oder ein falsches Arbeitsverzeichnis.
- Fix: Installationsbefehl und Paketinhalt vergleichen; relativen Pfad im IMECache prüfen.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499->

### REBOOT-PENDING-3010 — warning

**Neustart nach 3010 steht aus**

- Detector: `soft_reboot_without_reboot`
- Cause: Eine Installation endete mit 3010 (Neustart erforderlich), danach ist in den vorhandenen Quellen kein Neustart zu sehen. Abhängige Apps und die Erkennung können bis zum Neustart scheitern.
- Fix: Gerät neu starten bzw. Neustart-Karenzzeit in Intune prüfen; System-Ereignisprotokoll (6005/6006/1074) mitsammeln, falls es fehlt.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### REMEDIATION-FAILED — warning

**Remediation hat das Problem nicht behoben**

- Match: `(?i)(the post detection script result for [0-9a-f-]{36} is False|remediation script exit code is [1-9]\d*)`
- Source: `(?i)(healthscripts|intunemanagementextension)`
- Cause: Nach dem Korrekturskript meldet das Erkennungsskript weiterhin «nicht konform» bzw. das Korrekturskript endete mit Fehler.
- Fix: Korrektur- und Erkennungsskript gemeinsam lokal testen; prüfen, ob die Korrektur im richtigen Kontext (System/Benutzer) wirkt.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/remediations>

### SCRIPT-STDERR — warning

**Skript schrieb in den Fehlerkanal**

- Match: `(?i)error from script =\s*\S`
- Source: `(?i)agentexecutor`
- Cause: Das PowerShell-Skript hat Fehlerausgaben erzeugt (stderr). Das muss kein Abbruch sein, zeigt aber Ausnahmen im Skript.
- Fix: Fehlertext in der Belegzeile lesen; Skript lokal im gleichen Kontext (SYSTEM/Benutzer, 32/64 Bit) testen.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/apps/intune-management-extension>

### TIME-JUMP — warning

**Zeitsprung in einer Logquelle**

- Detector: `time_jump`
- Cause: Aufeinanderfolgende Einträge einer Quelle springen um mehr als 90 Minuten in der Zeit zurück (Uhrkorrektur, falsche Zeitzone, BIOS-Uhr), oder Einträge liegen in der Zukunft. Abfolgen um diesen Punkt sind unsicher. Rücksprünge bis 90 Minuten (z. B. Ende der Sommerzeit) werden nicht gemeldet.
- Fix: Zeitsynchronisation (w32time) und Zeitzone des Geräts prüfen.
- Ref: <https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-service-top>

### WIN32-EXIT-1618 — warning

**Andere Installation lief gerade (1618)**

- Match: `(?i)(lpExitCode[: ]+1618\b|error status: 1618\b|exit code \[1618\])`
- Cause: ERROR_INSTALL_ALREADY_RUNNING: Eine andere Windows-Installer-Installation war aktiv (z. B. Windows Update, eine andere App oder ein Benutzer-Setup).
- Fix: Meist erledigt sich das beim nächsten Versuch (Intune wertet 1618 standardmässig als «Wiederholen»). Häuft es sich, Abhängigkeiten/Reihenfolge prüfen und nach hängenden msiexec-Prozessen suchen.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### WINGET-ERROR — warning

**WinGet meldet einen Fehlercode**

- Match: `(?i)(APPINSTALLER_CLI_ERROR_[A-Z_]+|0x8A15[0-9A-F]{4})`
- Cause: WinGet (App Installer) hat einen eigenen Fehlercode zurückgegeben; Bedeutung siehe Code-Erklärung.
- Fix: Code in der Erklärung lesen; WinGet-Logs (%TEMP%\winget, DiagOutputDir) prüfen.
- Ref: <https://github.com/microsoft/winget-cli/blob/master/doc/windows/package-manager/winget/returnCodes.md>

### CODE-87D13B9F — context

**Code 0x87D13B9F gemeldet**

- Severity reason: Microsoft dokumentiert diesen Code nur für iOS/iPadOS (VPP-Update verfügbar); für Windows-Apps ist keine Bedeutung belegt.
- Match: `(?i)(0x87D13B9F|-2016330849)`
- Cause: Laut Microsoft-Tabelle der App-Installationsfehler: «The VPP App has an update available» (iOS/iPadOS).
- Fix: Bei Windows-Geräten den Ablauf der betroffenen App in der Zeitachse prüfen; der Code allein erklärt keinen Windows-Fehler.
- Ref: <https://learn.microsoft.com/en-us/troubleshoot/mem/intune/app-management/app-install-error-codes>

### ETL-EVENTS-LOST — context

**ETL: Ereignisse beim Aufzeichnen verloren**

- Severity reason: Verlorene ETW-Ereignisse machen die Zeitachse lückenhaft, sind aber selbst kein Gerätefehler.
- Match: `beim Aufzeichnen verloren: [1-9]`
- Source: `^etl:`
- Cause: Die ETW-Sitzung konnte nicht alle Ereignisse in ihre Puffer schreiben (Puffer voll, Datei-Grenze erreicht).
- Fix: Abläufe mit Vorsicht lesen; fehlende Schritte können verloren gegangen sein.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/etw/logging-mode-constants>

### ETL-WU-FAILED-CALL — context

**Windows Update (ETL): interner Aufruf fehlgeschlagen**

- Severity reason: Der Windows-Update-Agent protokolliert viele interne *FAILED*-Aufrufe, die er selbst abfängt (z. B. 0x80070032 bei nicht anwendbaren Regeln); erst Häufung oder Zusammenhang mit einem Installations-/Suchfehler ist relevant.
- Match: `\*FAILED\* \[0x[8C][0-9A-F]{7}\]`
- Source: `^etl:`
- Cause: Interner Fehlerpfad des Windows-Update-Agents (WindowsUpdate.log-Zeile «*FAILED* [Code]»); Bedeutung siehe Code-Erklärung.
- Fix: Nur weiterverfolgen, wenn derselbe Code bei einer fehlgeschlagenen Suche, einem Download oder einer Installation auftaucht.
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-logs>

### IME-WEB-ERROR — context

**IME: Webanfrage an den Intune-Dienst fehlgeschlagen**

- Severity reason: Einzelne Webfehler der IME sind häufig und werden wiederholt; erst Häufungen sind auffällig.
- Match: `(?i)(Web Exception occurs when sending network request|Non-retriable web exception)`
- Cause: Die Intune Management Extension erhielt einen Fehler vom Dienst oder erreichte ihn nicht.
- Fix: Bei Häufung Netzwerk/Proxy und Erreichbarkeit der Intune-Endpunkte prüfen.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/intune-endpoints>

### REQUIREMENT-NOT-MET — context

**Anforderungsregel nicht erfüllt: App wird nicht installiert**

- Severity reason: Gewolltes Verhalten, wenn die Anforderung bewusst gesetzt ist; erklärt den Status «Nicht anwendbar».
- Match: `(?i)(result of requirementMet: False|applicability state: NotApplicable|applicability: NotApplicable)`
- Cause: Eine Anforderungsregel (Skript, Registry, Datei, OS, Architektur) ist auf diesem Gerät nicht erfüllt.
- Fix: Anforderungsregeln der App gegen das Gerät prüfen, falls die App hier erwartet wird.
- Ref: <https://learn.microsoft.com/en-us/intune/app-management/deployment/troubleshoot-win32>

### SCRIPT-32BIT — context

**Skript läuft als 32-Bit-Prozess auf 64-Bit-Windows**

- Severity reason: Kein Fehler, aber häufige Ursache für «Registry-Wert nicht gefunden» oder falsche Pfade.
- Match: `(?i)(runAs32BitOn64\s*=\s*True|RunAs32Bit:\s*1\b)`
- Cause: Das Skript läuft im 32-Bit-PowerShell: Zugriffe auf HKLM\SOFTWARE werden nach WOW6432Node und auf System32 nach SysWOW64 umgeleitet.
- Fix: In der Skript- bzw. Erkennungseinstellung «Skript als 32-Bit-Prozess auf 64-Bit-Clients ausführen» auf «Nein» setzen oder Pfade mit Sysnative/Registry-Views ansprechen.
- Ref: <https://learn.microsoft.com/en-us/intune/intune-service/apps/intune-management-extension>

### WIN32-EXIT-1641 — context

**Installer hat einen Neustart ausgelöst (1641)**

- Severity reason: Der Installer hat selbst einen Neustart ausgelöst; erwartetes Verhalten, sofern so gewollt.
- Match: `(?i)(lpExitCode[: ]+1641\b|error status: 1641\b|exit code \[1641\])`
- Cause: ERROR_SUCCESS_REBOOT_INITIATED: Der Installer hat einen Neustart eingeleitet.
- Fix: Falls unerwartet: Installationsbefehl um REBOOT=ReallySuppress bzw. /norestart ergänzen und das Neustartverhalten über Intune steuern.
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### WIN32-EXIT-3010 — context

**Installation erfolgreich, Neustart erforderlich (3010)**

- Severity reason: Erfolg mit ausstehendem Neustart; erst problematisch, wenn der Neustart ausbleibt (siehe REBOOT-PENDING-3010).
- Match: `(?i)(lpExitCode[: ]+3010\b|error status: 3010\b|exit code \[3010\])`
- Cause: ERROR_SUCCESS_REBOOT_REQUIRED: Die Installation war erfolgreich, wird aber erst nach einem Neustart wirksam.
- Fix: Neustart-Verhalten der App in Intune prüfen (Geräteneustartverhalten, Rückgabecode 3010 = Soft-Reboot).
- Ref: <https://learn.microsoft.com/en-us/windows/win32/msi/error-codes>

### WU-ERROR — context

**Windows Update meldet Fehlercode**

- Severity reason: Windows-Update-Fehler beeinflussen App-Installationen nur indirekt (z. B. 1618 durch parallele Installationen).
- Match: `(?i)\b0x8024[0-9A-F]{4}\b`
- Cause: Windows-Update-Agent-Fehler; Bedeutung siehe Code-Erklärung.
- Fix: Code nachschlagen; bei Häufung Windows-Update-Logs (Get-WindowsUpdateLog) prüfen.
- Ref: <https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference>

### NOISE-COMGMT — noise

**Co-Management nicht verfügbar**

- Severity reason: Ohne ConfigMgr-Client (reines Intune-Gerät) ist Co-Management erwartungsgemäss nicht verfügbar.
- Match: `co-mgt features is not available`
- Cause: Die IME prüft, ob ein ConfigMgr-Client (Co-Management) vorhanden ist.
- Fix: Keine Aktion nötig, sofern das Gerät nicht co-managed sein soll.

### NOISE-PROCESS-HANDLE — noise

**IME: Prozess-Handle ungültig (ohne Auswirkung)**

- Severity reason: Die IME schreibt selbst, dass dies den Ablauf nicht beeinflusst.
- Match: `The process Handle is not valid and it does not impact the scenario`
- Cause: Hinweis der IME beim Beenden des Agent-Executor-Prozesses.
- Fix: Keine Aktion nötig.

### NOISE-STATE-TRANSITION — noise

**IME-Zustandsmaschine: Übergangsdefinition**

- Severity reason: Die IME baut beim Start ihre Zustandsmaschine auf und protokolliert dabei alle möglichen Fehlerübergänge; das ist kein aufgetretener Fehler.
- Match: `^Adding new state transition - From:`
- Cause: Protokollierung beim Aufbau der Zustandsmaschine.
- Fix: Keine Aktion nötig.

### NOISE-TIME-PARSE — noise

**IME: leerer Zeitstempel nicht lesbar**

- Severity reason: Parser-Hinweis der IME zu einem leeren Zeitstempelfeld; tritt auch in Läufen mit erfolgreicher Installation auf.
- Match: `\[Win32App\] Failed to parse (downloadStartTimeUTC|appResultCreatedTimeUTC) with`
- Cause: Ein optionales Zeitfeld der App-Meldung ist leer.
- Fix: Keine Aktion nötig.
