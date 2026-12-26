# norn-trace

English version: [README.md](README.md)

Offline-Log-Analyse für Microsoft Intune und Windows-Endpoint-Management.
Ein Intune-**«Collect diagnostics»**-ZIP (oder einen MDMDiagReport-Ordner oder
einzelne Logs) darauf ziehen und eine Befundseite erhalten: zuerst Blocker, dann
App- und Skript-Abläufe, eine zusammengeführte Zeitachse und eine ehrliche Liste
dessen, was gefehlt hat (Lücken).

Ab 0.4.0 sind Fenster und CLI auf Englisch.

- **Fenster** (Windows): ein ZIP auf das Fenster oder die exe ziehen, dann
  Befunde, Abläufe, Zeitachse, Quellen & Lücken und einen Log-Viewer im
  CMTrace-Stil durchsehen (virtuelles Scrollen für Millionen Zeilen,
  Fehlercode-Tooltips, Volltextsuche, Sprung vom Befund zur Belegzeile), dazu
  ein **Explorer**: der echte Ordnerbaum des Pakets (Archive aufgelöst,
  Befund-Badges, Lücken-Markierungen), ein Reader für jede Datei (ETL/EVTX als
  dekodierte Zeilen, Befunde hervorgehoben, Sprungleiste, Suche) und ein
  Detailbereich mit Regel- und Code-Erklärung.
  Export nach HTML / Markdown / JSON.
- **Neu in 0.6.0: alles durchsuchen, mehr ETL lesen.**
  - **Suche über alle Dateien** (Explorer, Feld «Search all files…», Enter;
    CLI `norn-trace search <paket> <begriff>`): Textlogs, `.reg`,
    XML/HTML/JSON, dekodierte evtx-Einträge und ETL-Events sowie rohe ASCII-
    und UTF-16-Zeichenketten in Binärdateien. Treffer mit Datei,
    Zeile/Record/Event-Nummer (oder Byte-Offset) und Kontext; ein Klick öffnet
    die Datei an der Fundstelle. Eine GUID wird in jeder Schreibweise
    gefunden: mit oder ohne Klammern, `{{…}}`, URL-kodiert `%7B…%7D`, ohne
    Bindestriche und in der gepackten Form des Windows Installers
    (`Installer\Products\<gepackt>`), gross/klein egal.
  - **ETL:** rotierte Tracedateien (`CloudExperienceHostOobe.etl.001` …) werden
    gelesen. Eine neue eingebaute Schema-Tabelle (`data/etw-schemas.tsv`, rund
    8200 Events von 48 Providern, mit TDH auf Windows-Runnern erzeugt)
    dekodiert Manifest-Events mit Feld- und Eventnamen und Wertetabellen.
  - **`norn-trace etw-dump`** (Windows): schreibt Schemas und Wertetabellen der
    dort installierten Provider in eine Tabelle; `analyze --etw-schemas DATEI`
    nutzt sie auf jeder Plattform. `--from <paket>` nimmt alle
    Manifest-Provider aus den ETL-Dateien eines Pakets dazu.
  - Neue Regel **HOTPATCH-MSI-C0000099** (Blocker): Hotpatch-Loader-Event 153
    mit NtStatus 0xC0000099 (bekanntes Problem des Hotpatch KB5132043),
    zeitlich verknüpft mit MSI 1719/1603 und MDM-MSI-Fehlern; Fix-Text mit dem
    Microsoft-Workaround `HotPatchTableSize`. Neue Regeln
    ESP-POLICY-PROVIDERS-TIMEOUT und MSI-EVENTLOG-ERROR; Ursachen stehen vor
    ihren Folgen.
- **Neu in 0.5.2: Herkunft jeder Meldung.** Jeder Befund zeigt neben dem
  Titel als kleines Badge, woher er stammt: die Datei im Paket
  (`IntuneManagementExtension.log`, `AgentExecutor.log`, ein MSI-Log), bei
  Event-Logs den Kanal (`Event log: Application`,
  `Event log: Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin`),
  bei ETL-Traces die Datei mit dem ETW-Provider. Der Tooltip zeigt den vollen
  Pfad im ZIP, die Zeile (Textlogs), den Record (evtx) bzw. die
  Ereignisnummer (ETL) und den Zeitraum. Treffer derselben Regel aus mehreren
  Dateien werden pro Datei aufgezählt (meiste Treffer zuerst, «+N more» im
  Kopf, alle unter Details). Belegzeilen, wiederholte Fehler und die
  Logs-Ansicht tragen dasselbe Badge; der Kopier-Knopf (⧉) eines Befunds
  kopiert Titel, Regel, Zeitraum, Quellen und Codes als Textblock.
  - Berichte: Zeile `Source(s):` pro Befund im Markdown, Badges mit Tooltip
    im HTML, `[Datei:Zeile]` vor jeder Belegzeile.
  - JSON: jeder Befund hat `sources` (Liste), jede Belegzeile ein Objekt
    `source`: `label`, `name` (Dateiname), `path` (Pfad im Paket), `kind`
    (`log`, `evtx`, `etl`, `registry`, `xml`), `channel` und `provider` (nur
    evtx/ETL), `unit` (`line`, `record`, `event`), `lines`, `count`,
    `first`, `last`. `time_basis` sagt, worauf die Zeit einer Belegzeile oder
    einer Zeile der Zeitachse (`timeline`, `key_events`) beruht: `stated` (UTC
    oder ein Offset im Eintrag), `assumed_user` (`--tz`), `assumed_package`
    (Offset aus anderen Quellen des Pakets), `unknown` (Ortszeit des Geräts)
    oder `no_time`. Bei mehreren Geräten hat eine Zeile von `timeline` auch
    `device`, den Namen, den das Fenster hinter dem Betreff zeigt.
  - Befunde einer fehlgeschlagenen Installation stehen zusammen: der genaueste
    ist der Hauptbefund, die anderen stehen darunter. Versuche einer App, die
    ohne Erfolg dazwischen mit demselben Exit-Code scheiterten, haben einen
    gemeinsamen: den genauesten, der sie alle abdeckt. Das JSON behält alle;
    `belongs_to` (`finding`: Position in der Liste, `rule_id`) nennt den
    Hauptbefund, `parts` zählt dort die anderen auf. Die Zahlen in `summary`
    zählen Hauptbefunde, `belonging` den Rest.
  - CLI: in der Konsolen-Zusammenfassung folgt jedem Blocker
    `source: IntuneManagementExtension.log:18, 152, 598 (3×); …`.
  - Die Maskierung greift auch für die Quellpfade: Ordner werden maskiert
    (Benutzerprofil inkl. der `Users_<name>_…`-Ordner von MDM-Paketen,
    `\\server\share`, jede GUID, bekannte Host- und Tenant-Namen), der
    Dateiname bleibt lesbar. Seit 0.6.2 werden Teile, die nur aus einem
    Dateinamen mit Identität gelernt sind, nur in Datei- und Ordnernamen
    maskiert, nicht im Log-Text; App- und Installer-Namen in Meldungen
    bleiben lesbar. Eine Firma wird auch ohne ihre Rechtsform maskiert
    (`Fabrikam Tools` von `Fabrikam Tools AG`), ausser bei kurzen Namen und
    solchen aus gewöhnlichen Wörtern. Platzhalter erscheinen im HTML-Bericht und im Fenster als
    kleine Chips; kopierter Text enthält weiter `<kind-N>`.
- **Neu in 0.5.0:** ein aufgeräumteres Fenster.
  - **Koordinaten-Leiste** oben: Hostname, OS und Build, Seriennummer, Benutzer (UPN),
    Tenant, Entra- und Intune-Geräte-ID, Zeitraum (UTC) und Paketname, jeder
    Wert per Klick kopierbar, dazu «copy all» als Textblock (unter «more»:
    FQDN, Modell, Join-Art, Tenant-ID). Quellen: `dsregcmd /status`,
    msinfo32, Enrollment-Registry und Event-Logs; fehlende Werte werden
    ausgeblendet. Bei aktiver Maskierung zeigt die Leiste Platzhalter
    (screenshot-sicher), die Kopier-Knöpfe kopieren aber die echten Werte;
    «reveal» zeigt sie seit 0.6.2 in allen Ansichten des Fensters (vorher nur
    in der Leiste), bis man wieder zuklappt. Berichte und
    Exporte bleiben maskiert.
  - **Overview** danach gegliedert, was zu tun ist: Handlung nötig («action
    required»), fehlgeschlagene Abläufe, zuerst prüfen («check first»); wiederholte
    Fehler, Lücken, historische, erledigte und rein informative Befunde und Noise
    sind eingeklappt. Jede Gruppe zeigt ihre Anzahl, leere Gruppen fallen weg.
    Jeder Befund sagt, ob jemand handeln muss (yes, no, check first), was er am
    Gerät bewirkt (none, limited, blocks, unknown) und warum. Das ist kein zweiter
    Schweregrad: Ein Skript mit einem Fehler blockiert nichts und braucht trotzdem
    jemanden. Die Kopfzeile nennt, was zu beheben ist. Berichte, Kommandozeile und
    JSON (`effect`, `action`, `action_reason`, `group`, `summary.overview`) sagen
    dasselbe.
  - Klappbare Abschnitte überall (Befunde, Belege, Abläufe, Quellen & Lücken)
    mit «Expand all / Collapse all»; das Fenster merkt sich, was offen war.
  - Dieselben Koordinaten stehen oben in den HTML-/Markdown-Berichten und im
    JSON (`coords`).
- **Neu in 0.4.0:**
  - Englische Oberfläche und CLI.
  - Explorer-Spalten in der Breite verstellbar: Trenner ziehen, die Breiten
    werden gemerkt.
  - Fortschrittsbalken, während ein Paket geladen wird.
  - Neuer Reiter **Event Logs**: alle EVTX-Einträge in einer Tabelle, filterbar
    nach Level, Provider, Event-ID, Zeitraum und Volltext, nach Spalte
    sortierbar, Fehler und Warnungen hervorgehoben. Seit 0.6.3 lassen sich
    Zeilen auswählen (Klick, Ctrl+Klick, Shift+Klick, Ctrl+A) und wie in der
    Ereignisanzeige («Details als Text kopieren», Ctrl+C) oder als TSV für
    Excel (Ctrl+Shift+C) kopieren.
- **Jeder Installationsversuch einer App einzeln:** Erkennung, Anwendbarkeit
  (mit der Anforderung, die nicht erfüllt war), Download, Installation,
  Exit-Code, Erkennung danach. Der Zustand ist `succeeded`, `failed` oder
  `unknown`; `unknown` nennt die Etappe, die in den Logs fehlt, und heisst nicht
  fehlgeschlagen. Der Zustand aus der Registry steht bei dem Versuch, den er
  meldet. Abhängigkeiten und Ablösungen (Supersedence) kommen aus den Policies
  im Agent-Log; wartet eine App auf eine andere, steht da, auf welche.
- **CLI** (Windows, Linux): `norn-trace analyze …` schreibt eigenständiges HTML
  (kein CDN, hell/dunkel, Schweregrad-Filter), Markdown (Tickettext) und JSON.
- **Nichts verlässt den Rechner.** Der einzige Netzzugriff ist das ausdrücklich
  gestartete Self-Update gegen die GitHub-Releases.
- **Maskierung standardmässig an:** UPNs, SIDs, Benutzerpfade, DOMAIN\user,
  Konten hinter `/user:`, `/u:` und `schtasks /ru` auf Kommandozeilen, Seriennummern, Host-/Tenant-Namen (inkl. Werten aus `dsregcmd /status`) und
  kontextabhängige GUIDs werden durch stabile Platzhalter ersetzt (`<upn-1>` ist
  immer derselbe Benutzer), auch in Versionen, App-IDs, Paketnamen und
  OS-Angaben aus der Registry.
- **Geheimnisse entfernt:** Passwörter, Token, Schlüssel, Cookies,
  Authorization-Header, Zugangsdaten in URLs und auf Kommandozeilen, private
  Schlüssel und Wiederherstellungskennwörter in Logs, Ereignissen, ETL-Einträgen,
  Registry-Exporten und zwischengespeicherten Skripten werden zu
  `<redacted:ART>`, mit den Mustern von norn-collect. Erkannt werden sie an
  ihrer Form oder am Namen daneben, eine Garantie ist das nicht: Bericht vor
  dem Weitergeben durchsehen. Der Bericht zählt sie je Art, ohne die von
  norn-collect schon ersetzten; «reveal» zeigt
  Namen wieder an, nie ein Geheimnis. Ohne Maskierung (`--no-mask`, Schalter)
  stehen Texte so da wie im Paket; was norn-trace daraus ableitet (Flows,
  App-Zustand, Remediation-Ausgaben), bleibt ohne Geheimnisse. Mit Maskierung
  zeigt die Suche bei einem Treffer, den es nur in den Rohbytes einer evtx-
  oder ETL-Datei gibt, allein den Suchbegriff, ebenso in anderen Binärdateien
  neben einer sehr langen Zeichenfolge.

## Download

Releases: <https://github.com/bitfroest/norn-trace/releases>

| Datei | Was |
|---|---|
| `norn-trace-x86_64-pc-windows-msvc.exe` | Windows-Fenster (portabel, braucht WebView2, auf Windows 10/11 vorinstalliert) |
| `norn-trace-cli-x86_64-pc-windows-msvc.exe` | Windows-Konsolenwerkzeug (Drag & Drop auf die exe geht auch) |
| `norn-trace-x86_64-unknown-linux-gnu` | Linux-Konsolenwerkzeug |
| `SHA256SUMS` | Prüfsummen, geprüft von `self-update` |

Zwei Windows-Programme mit Absicht: Eine exe im GUI-Subsystem kann nicht in die
Konsole schreiben, aus der sie gestartet wurde, und eine Konsolen-exe blendet
beim Doppelklick kurz ein Konsolenfenster ein. Das Fenster ist für Menschen, die
CLI für Skripte und Tickets.

## CLI

```text
norn-trace <zip|folder|file>                 # drag & drop mode: report next to the input
norn-trace analyze <zip|dir|file...> [--out DIR] [--format html,md,json,llm]
                   [--no-mask] [--last-run] [--rules DIR] [--tz +01:00] [--no-etl] [--full]
                   [--keep-extracted DIR]
norn-trace events <zip|dir|file...> [--level error,warning] [--provider X] [--id 1000-1010,!7036]
                  [--from 2026-12-01] [--to "2026-12-02 18:00"] [--grep TEXT]
                  [--sort time|level|provider|event_id|channel|file] [--desc] [--limit N] [--json]
                                             # alle evtx-Einträge, gefiltert/sortiert
norn-trace search <zip|dir|file> <term> [--no-mask] [--json] [--etw-schemas FILE]
norn-trace etw-dump [FILE] [--from PACKAGE] [--provider GUID|NAME] [--no-messages]
norn-trace gen-sample [--size-mb 600] [--out FILE]   # synthetisches Testpaket (keine echten Daten)
norn-trace codes <0x87D1041C | -2016345060 | 1603>
norn-trace rules [--rules DIR]               # self-test built-in (and extra) rules
norn-trace self-update [--check]
norn-trace version
```

- Der Drag-&-Drop-Modus schreibt `<name>.norn-trace.html/.md/.json` neben die
  Eingabe und lässt die Konsole offen, wenn per Doppelklick oder Drop gestartet.
  Ohne Argument gibt er eine kurze Anleitung aus.
- Exit-Codes von `analyze` und vom Drag-&-Drop-Modus:

  | Code | Bedeutung |
  |---|---|
  | `0` | jede Eingabe gelesen, kein Blocker gefunden (Warnungen sind möglich). Eine beschädigte oder zu grosse Datei darin ändert den Code nicht; Kopfzeile und `summary.incomplete_files` nennen sie |
  | `1` | Blocker gefunden; die Kopfzeile nennt auch eine Eingabe, die nicht lesbar war |
  | `2` | Aufruf falsch, Datei fehlt oder lässt sich nicht schreiben |
  | `3` | kein Blocker gefunden, aber mindestens eine Eingabe war nicht auswertbar: abgeschnitten, leer, kein Archiv, nichts Lesbares darin. Der Bericht wird trotzdem geschrieben und nennt den Grund. JSON: `summary.analysed` ist `false`, wenn gar nichts lesbar war, `summary.not_analysed` listet die Eingaben mit Grund |

  `events` und `search` enden mit `3`, wenn nichts lesbar war; `search` mit `1`,
  wenn es nichts findet.
- `--last-run`: nur Ereignisse seit dem letzten Start des IME-Agents (sonst die
  letzten 24 h), je Gerät.
- `--full`: jede Zeile jedes Textlogs behalten (Standard: alle IME/PSADT-Zeilen,
  MSI-Schlüsselzeilen plus die Zeilen vor jedem `Return value 3`,
  Warnungen/Fehler aller anderen).
- ETL-Dateien werden auf jeder Plattform nativ dekodiert (Standard). `--no-etl`
  überspringt sie (sie stehen dann als Lücke in der Liste). Unter Windows wird
  `tracerpt.exe` nur als Rückfall genutzt, wenn eine Datei nicht nativ lesbar ist.
- Archive (verschachtelte ZIP/CAB) werden im Speicher entpackt; die Parser lesen
  die Bytes direkt, nichts wird auf die Platte geschrieben. Was über das
  Speicherbudget (siehe unten) hinausgeht, wartet komprimiert. `--keep-extracted DIR`
  schreibt den entpackten Baum nach `DIR` (muss leer oder neu sein) und behält ihn.
- Das Fenster behält jedes Element des Pakets für den Explorer: im Speicher bis
  insgesamt 512 MB (eine Datei höchstens 128 MB); was darüber hinausgeht, kommt in
  einen privaten Auslagerungsordner im Temp-Verzeichnis, der beim Schliessen der
  Analyse entfernt wird. Die Auswertung liest sie von dort, eine nach der
  anderen, statt eine zweite Kopie zu halten. `NORN_TRACE_MEM_LIMIT_MB` ändert
  das Budget. Fehlt dort eine Datei, bevor sie an der Reihe ist, steht sie als
  Lücke im Bericht, ebenso eine Datei eines Eingabeordners, die bis dahin eine
  andere Grösse hat. Unter Linux und macOS kannst nur du den Auslagerungsordner
  öffnen; unter Windows liegt er im Temp-Ordner deines Profils.
  Auslagerungsordner, die ein Absturz zurückgelassen hat, entfernt der nächste
  Lauf nach einem Tag.

## Was es liest

| Eingabe | Hinweise |
|---|---|
| Intune-Diagnose-ZIP | `(NN) FoldersFiles/Events/RegistryKey/Command …`, `results.xml` als Inventar, Einträge `(NN) No Results - Error [0x…]` werden zu Lücken mit dekodiertem Code. Verträgt ZIPs, deren lokale und zentrale Header beim UTF-8-Flag nicht übereinstimmen. |
| Verschachtelte Archive | ZIP und CAB (MSZIP, LZX; z. B. `mdmlogs-*.cab`, `MpSupportFiles.cab`), bis 4 Ebenen. Quantum-CABs und alles Unlesbare werden zu einer Lücke mit Begründung. |
| CMTrace-Logs | IME (`IntuneManagementExtension`, `AppWorkload`, `AgentExecutor`, `AppActionProcessor`, `HealthScripts`), ConfigMgr-Stil, PSADT v3/v4 (jeweils mit eigener Zeitzonen-Konvention). Rotierte Dateien werden zusammengeführt. |
| Einfache Logs | ISO-, US- und deutsche Zeitstempel, MSI-Verbose-Logs (Mitternachtsübergang; Reihenfolge Monat/Tag oder Tag/Monat aus den Logs desselben Geräts, unklare Daten stehen unter «Gaps»), Windows-Update-`ReportingEvents.log`. |
| `.evtx` | über das Crate `evtx`; DeviceManagement-Enterprise-Diagnostics-Provider, ModernDeployment, AAD, MsiInstaller, User Device Registration, Provisioning, Shell-Core vollständig; System/Application Boot-Marker und Level 1–3. |
| `.etl` | eigener Reader (keine Windows-API): Puffer, Logfile-Header, QPC-/Systemzeit-/CPU-Zyklen-Uhren nach UTC. TraceLogging-Ereignisse werden vollständig aus ihren selbstbeschreibenden Metadaten dekodiert; Manifest-Ereignisse mit dem im Trace eingebetteten Schema (Merged Traces, geteilt über alle Dateien eines Pakets), unter Windows mit dem Manifest des auf dem Rechner installierten Providers (TDH), sonst mit einer Vorlage aus öffentlichen Manifest-Daten; übrige Manifest-Ereignisse zeigen Provider, ID, Level und Rohfelder. Wertetabellen (`valueMap`/`bitMap`) werden aus den im Trace eingebetteten Tabellen aufgelöst, unter Windows aus dem installierten Manifest, sonst aus einer eingebauten, unter Windows mit TDH erzeugten Tabelle (`data/etw-maps.tsv`, auch unter Linux/macOS): `Name (raw)` und `A\|B (0x..)`; Regeln treffen weiterhin auf den Rohwert. WPP-Ereignisse (brauchen private PDB/TMF) sind eine gemeldete Lücke mit Provider, Zeitraum und Anzahl. «Quellen & Lücken» zeigt pro ETL: dekodiert / teilweise / WPP-Lücke. Standardmässig bleiben Warnungen/Fehler, Fehlercodes und wichtige WU-/USO-/Autopilot-Schritte erhalten; `--full` behält alle Ereignisse. |
| Patch-My-PC-Client-Logs | `PatchMyPCIntuneLogs\PatchMyPC-SoftwareUpdateDetectionScript.log`/`SoftwareDetectionScript.log` (Zeilen `~[App Version]~[Found:…]~[Purpose:…]`), `PatchMyPC-ScriptRunner.log`, Installationslogs in `PatchMyPCInstallLogs`, rotierte `.lo_`: alle Zeilen bleiben. Abschnitt «Patch My PC»: eine Zeile pro App (geprüfte Version, Zustand, letzte Prüfung, letzte Installation, verschwunden oder nicht mehr geprüft), Installationen mit Produkt, Version und Exit-Code, frühere Versionen eingeklappt (siehe [Patch My PC Log Reference](https://docs.patchmypc.com/get-help/log-reference-guide)). |
| `.reg`, `dsregcmd /status`, Befehlsausgaben | Registry-Exporte (IME-`Win32Apps`-Durchsetzungsstatus mit Fehlercodes), Join-/PRT-/MDM-Status. |

## Zeitachse und Abläufe

Alle Quellen kommen auf eine gemeinsame UTC-Zeitachse. Den Geräte-Offset nimmt
es aus Logs, die ihn angeben (PSADT, ConfigMgr-Bias, Suffixe wie `+0100`), oder
aus dem Log von norn-collect; sonst
werden Zeiten als «ohne Zeitzonenbezug» markiert und eine Lücke gemeldet.
Bei mehreren Geräten hat jedes seinen eigenen, keines übernimmt den eines anderen.
Nur einzeln angegebene Dateien neben einem einzigen Paket teilen dessen Offset, und der
Bericht sagt es.
Eine Datei, die mitten in ihrem letzten Eintrag endet, ist ebenfalls eine Lücke, mit
Zeilennummer. Beruht ein Befund auf der Reihenfolge zweier Einträge, von denen einer
keine bekannte Zeitzone hat, und liegen sie so nah beieinander, dass es darauf ankommt,
sagt er es; im JSON-Bericht steht das Paar unter `uncertain_order`.
Rücksprünge von mehr als 90 Minuten innerhalb eines Logs werden als Zeitsprünge
gemeldet (Dateien, die gar nicht chronologisch sind, werden übersprungen).
Zeitstempel in der Zukunft werden markiert.

Abläufe werden pro Win32-/WinGet-App gruppiert (Policy → Download → Hash →
Installation → Exit-Code → Zuordnung → Erkennung) und pro Skript/Remediation
(Erkennung → Behebung → Nach-Erkennung), wobei GUIDs anhand der IME-Policy-Payloads
auf Namen abgebildet werden. PSADT-Logs werden über den IMECache-Pfad ihrer App
zugeordnet. «Context» nennt das Konto, mit dem der letzte Versuch lief (System
oder Benutzer), soweit das Log es nennt.

Ein fehlgeschlagener Ablauf nennt den Zeitpunkt des letzten Fehlers und ob er
noch aktuell ist: `active`, `recurring` (an mehreren Tagen fehlgeschlagen, ohne
Erfolg dazwischen), `historical` (mehr als 7 Tage vor dem Ende des Pakets) oder
`unknown` (das Log nennt keine Zeit). Eine spätere Erkennung ohne Installation
ändert daran nichts.

### Remediations

Der Abschnitt «Remediations» listet jede Intune-Remediation (Proactive
Remediation, IME «HealthScripts») aus dem Paket, fehlschlagende zuerst. Jede
Ausführung wird als Einheit gelesen (Erkennung, Behebung, Nach-Erkennung, je mit
Exit-Code, Start und Dauer). Der Zustand stammt aus dem letzten Lauf mit
Ergebnis: `compliant`, `not compliant` (nur Erkennung), `remediated`,
`remediation failed`, `script error` (Syntaxfehler, Ergebnis nicht lesbar),
`timeout` (nur mit ausdrücklichem Ereignis) oder `unknown`; frühere Läufe stehen
als Verlauf daneben und überschreiben ihn nie. Die Details zeigen Ausgabe- und
Fehlertext jedes Skripts, ob das Problem noch besteht, und die letzten Läufe.
Quellen: `HealthScripts.log`, `AgentExecutor.log`, der Registry-Schlüssel
`HKLM\SOFTWARE\Microsoft\IntuneManagementExtension\SideCarPolicies\Scripts\Reports\<user>\<policy>\Result`
(Teil des Intune-Diagnose-ZIPs) und, falls vorhanden,
`IMECache\HealthScripts\<policy>_<ver>\*.ps1` (erste Zeilen und SHA-256).

Das Gerät speichert den Anzeigenamen einer Remediation nicht, nur ihre GUID.
Schreibt ihr Skript ein Transcript, steht der Name dieser Datei als Hinweis neben
der GUID (`Remediation 1a2b3c4d · Contoso_CleanCacheV1`).
Für Namen einmal exportieren und mit `--names DATEI` übergeben (Fenster:
«⋯ → Load names (CSV/JSON)…»):

- Graph Explorer (oder `Invoke-MgGraphRequest`), Berechtigung
  `DeviceManagementScripts.Read.All`:
  `GET https://graph.microsoft.com/beta/deviceManagement/deviceHealthScripts?$select=id,displayName`
  → die JSON-Antwort unverändert speichern (bei mehreren Seiten `@odata.nextLink` folgen).
- Oder eine beliebige CSV mit einer ID- und einer Namensspalte (`id,displayName`,
  `;`- oder Tab-getrennt), z. B. aus dem Intune Admin Center (Geräte → Skripts und
  Wartungen; die ID steht in der URL einer Remediation) oder aus
  `GET …/deviceAppManagement/mobileApps?$select=id,displayName` für Apps und
  `GET …/deviceManagement/deviceManagementScripts?$select=id,displayName` für
  Plattform-Skripts.

Namen sind Katalognamen des Admins (wie App-Namen); mit Mask werden sie wie
App-Namen maskiert.

## Regeln

87 YAML-Regeln (26 Blocker, 31 Warnungen, 22 Kontext, 8 Rauschen) sind eingebaut;
`--rules DIR` ergänzt oder ersetzt Regeln (gleiche `id`). Jede Regel hat einen
Schweregrad mit Begründung, Titel, Ursache, Behebung und Referenzen. `effect` und
`action` sagen, was der Befund am Gerät bewirkt und ob jemand handeln muss; eigene
Regeln ohne diese Felder laden weiter, der Bericht nennt es dann unbekannt.
Zeilenregeln bringen ihre eigenen Testzeilen mit; Detektorregeln (Neustart
ausstehend, auch nach 3010, Neustart während der Installation, nach Erfolg nicht
erkannt, immer wieder installierte Apps, bei jedem Lauf wieder nötige
Remediations, Zeitsprung, dsregcmd nicht gejoint / kein PRT / kein MDM) sind durch
Unit-Tests abgedeckt. ETL-Regeln (`ETL-*`, Quelle `etl:*`) erkennen
Installations-, Such- und Download-Fehler von Windows Update mit ihrem
Ergebniscode, USO-Fehler, Autopilot- und MDM-Fehler, fehlgeschlagene
CSP-Befehle und beim Tracing verlorene Ereignisse. Siehe [docs/RULES.md](docs/RULES.md).
Regeln können das betroffene Objekt benennen (`subject`), zeitnahe Ereignisse
aus allen Quellen an den Befund hängen (`correlate`) und sich als
wahrscheinliche Folge einer früheren Regel kennzeichnen (`follows`). Eine Regel der
Art `together` nennt Gruppen von Belegen, die nur zählen, wenn mehrere davon beim
selben Benutzer in einem Zeitfenster zusammenstehen; eine Ursache behauptet sie nie. Die
eingebaute (`SIGN-IN-USER`) weist auf ein mögliches Anmeldeproblem hin, wenn beim
selben Benutzer innert einer Stunde mindestens zwei von Token-Broker, Benutzer-Token
des MDM-Syncs und Primary Refresh Token scheitern. Wer angemeldet war, sagt ihr das
System-Protokoll. Störungen von Netz, Proxy, DNS oder Zertifikaten kommen dazu, wo
ein gemeinsamer Fehlercode, der Name eines Anmeldeservers oder eine wiederholte
Abfolge sie mit der Anmeldung verbindet.

Regeln können auch trennen, was die Zeilen zeigen (`observation`) und was der Grund
sein kann (`hypotheses`), je mit einem Muster, das ihn bestätigt oder ausschliesst.
Es zählt nur ein Eintrag desselben Vorgangs, nicht einer, der bloss zeitlich nah ist.
Sagt das Paket über dieselbe Sache zweierlei, zeigt der Bericht beides mit Datei und
Zeile.

`fix` einer Regel ist ein Text oder eine Liste von Schritten mit Aufwand und Risiko.
Was das Paket schon beantwortet, steht mit Datei, Zeile und Zeit anstelle des
Schritts: der Proxy von WinHTTP und des Benutzers, der freie Platz auf dem
Systemlaufwerk, ein Neustart seither oder ein Eintrag derselben Installation. Eine
Antwort muss dasselbe Gerät und denselben Benutzer betreffen und zeitlich nahe genug
sein; im Zweifel bleibt der Schritt stehen und sagt, warum. Zuerst kommen Schritte zu
einer Ursache, die im Log steht, dann was mehrere Quellen stützen, Annahmen und zuletzt
die allgemeine Fehlersuche, die nur noch Ergänzung ist, sobald es etwas Besseres gibt.
Eine Behebung steht vor einer Umgehung, und bei einem erledigten Befund gibt es nichts
zu reparieren. Der JSON-Bericht hat das als `advice` (`steps`, `answered`, `rows`);
`fix` ist dort weiterhin der Text der Regel. Die Grundsätze dazu stehen in [docs/DESIGN.md](docs/DESIGN.md).

## Berichtsabschnitte für den nächsten Schritt

Der Markdown-Bericht und der Export `--format llm`
(`<name>.norn-trace.llm.md`, maskiert ausser mit `--no-mask`, höchstens etwa
190 KB) enthalten zusätzlich:

- **Restarts**: ob das Gerät auf einen Neustart wartet, aus den Angaben von
  norn-collect: ja, nur ein schwaches Zeichen (Dateien, die beim nächsten Start
  umbenannt werden), kein Zeichen oder unbekannt. Sagt das Paket nichts dazu, ist
  es unbekannt und kein Nein. Auch im HTML-Bericht, in der Kommandozeile und im
  Fenster über der Zeitleiste. Darunter die Neustarts aus dem Systemprotokoll:
  wann, wer sie verlangt hat oder dass es ein Absturz war, und die
  Windows-Updates, die ihn brauchten. Ein Update, das nur um diese Zeit
  installiert wurde, heisst auch nur so.
- **Which source the report follows** (welcher Quelle der Bericht folgt): Auf
  dieselbe Frage antworten oft mehrere Quellen, und nicht immer gleich. Ist die App
  installiert, ging das Update durch, ist der Benutzer bei Entra ID angemeldet,
  steht ein Neustart aus: Jede Antwort nennt die Quelle, der sie folgt, und die, die
  etwas anderes sagen, mit Wert, Zeit, Datei und Zeile, dazu die besseren Quellen,
  die im Paket fehlen. Die Reihenfolge der Quellen und der Grund für jeden Platz
  stehen in [docs/RULES.md](docs/RULES.md). Sie entscheidet nur bei gleicher Sache,
  gleichem Benutzer und gleichem Zeitpunkt; liegt mehr dazwischen, zählt das neuere
  Ergebnis, und ein Stand ohne Zeit kommt nie gegen einen Eintrag mit Zeit an. Sagte
  eine bessere Quelle früher etwas anderes oder hat ein neuerer Versuch noch kein
  Ergebnis, steht das dabei. Kein
  Befund ändert sich dadurch. Markdown, HTML und das Fenster zeigen 20 Antworten je
  Frage, die Kommandozeile und die Übergabe 10 von denen mit Widerspruch, alle
  zusammen jede, die für einen gefundenen Widerspruch steht; im JSON stehen alle
  (`questions`).
- **Failure chains** (Fehlerketten): dieselben Schritte in derselben Reihenfolge in
  zwei oder mehr Versuchen einer App oder zwei Installationen eines Updates, mit der
  Zahl der Versuche, dem ersten und dem letzten. Ein Schritt ist ein Eintrag, den eine
  Regel meldet. Es ist eine beobachtete Reihenfolge, keine Ursache. Andere Geräte,
  Benutzer, Konten, Revisionen und Uhren kommen nie zusammen; ein Versuch, der nicht
  ganz im Log steht, wird nicht verglichen, aber gezählt. Auch Versuche, die am Ende
  gelingen, können eine Kette sein; das steht dann dabei, und sie kommt zuletzt. Übergabe und Kommandozeile
  zeigen fünf, der Markdown-Bericht 20. HTML-Bericht und Fenster führen sie über der
  Zeitachse auf (20, die übrigen eingeklappt). Eine Zeile, die ein Schritt ist, hat eine
  Doppellinie am Rand und eine Marke wie «chain 1 · 2/12» (Versuch 2 von 12), die zur
  Kette führt; ein Versuch dort führt zu seinem ersten Eintrag, im Fenster im Log. Im JSON stehen alle unter `chains`: `number`,
  `kind` (`app`, `update`), `subject`, `device` (nur bei mehreren), `context`,
  `steps` (`rules`, `text`, `count`),
  `result`, `runs`, `first`, `last`, `time_basis`, `other_runs`, `not_compared`,
  `run_list` (die neuesten zehn: `number`, `start`, `events`), `runs_left_out` und die
  Zeilen der anderen Berichte als `head`, `order` und `note`. Eine Zeile von `timeline`,
  die ein Schritt ist, hat `chain` mit der Nummer der Kette (`chain`), des Versuchs
  (`run`) und des Schritts (`step`).
- **Needs investigation**: höchstens fünf der «Unmatched errors», jeder mit zwei
  voneinander unabhängigen Zeichen, dass sich ein Blick lohnt: in den letzten
  24 Stunden des Pakets noch aktiv, Verbindung zu einer gescheiterten App, einem
  Update oder der Anmeldung, Verbindung zu einem offenen Befund, wiederholt. Die
  Anzahl allein genügt nie. Bei jedem steht, warum er hier ist und was als
  Nächstes zu prüfen ist. Es sind keine Befunde: Die Auswirkung ist nicht
  bekannt, Zähler und Exit-Code bleiben gleich. Auch im HTML-Bericht, auf der
  Kommandozeile und im Fenster.
- **Unmatched errors**: Ereignisprotokoll-Fehler, die keine Regel abdeckt,
  gruppiert nach Provider + Event-ID (+ Prozess oder Code), mit Anzahl,
  erster/letzter Zeit und einem Beispiel. Zuerst solche, die eine
  fehlgeschlagene App oder ein fehlgeschlagenes Update nennen, dann nach
  zeitlichem Abstand zum nächsten Blocker, Komponente eines Befunds und
  Häufigkeit; Fehler, die zuletzt mehr als 7 Tage vor dem Ende des Pakets
  auftraten, stehen am Schluss; höchstens 50 Gruppen, der Rest wird
  gezählt, nie stillschweigend abgeschnitten.
- **App deployment state**: MSI-Apps aus `EnterpriseDesktopAppManagement` und
  IME-Win32-Apps aus Registry-Dumps mit ProductCode/App-ID, Name, Statustext,
  letztem Fehler mit Codetext und Erstellzeit.
- **OS/patch level**: Build und UBR, Hotpatch-Werte und -Richtlinien,
  erwähnte KB-Nummern.

Der `llm`-Export ergänzt einen kurzen Kopf für einen Assistenten und alle
Ereignisse aller Quellen ±15 Minuten um jeden Blocker. An der Grössengrenze
werden zuerst die Zeilen dieser Zeitfenster gekürzt und gezählt; Vollständigkeit
und Lücken bleiben stehen.

## Fehlercodes

`crates/norn-core/data/error-codes.yaml`: 3017 Einträge / 2941 verschiedene Codes
aus 14 Dokumentationsseiten von Microsoft und PSADT (jeder Eintrag nennt seine
Quelle; siehe THIRD_PARTY_NOTICES). Unbekannte HRESULTs werden zerlegt
(Severity, Facility, Code; Win32 ⇄ `0x8007xxxx`). Neu erzeugen mit
`tools/gen_codes.py`.

## Self-Update

`norn-trace self-update` (und der Update-Knopf im Fenster) fragt
`api.github.com/repos/bitfroest/norn-trace/releases/latest` ab, lädt das Asset
für das laufende Programm und `SHA256SUMS` herunter, prüft die Prüfsumme und
ersetzt die laufende Programmdatei. Solange das Repository privat ist, meldet es
«kein öffentliches Release erreichbar»; ein Token kann über
`NORN_TRACE_GITHUB_TOKEN` mitgegeben werden. Eine Code-Signatur gibt es noch
nicht, nur die Prüfsumme.

## Bauen

```sh
cargo test --workspace                 # core + CLI
cargo build --release -p norn-cli      # target/release/norn-trace
# window (own workspace; needs WebView2 on Windows or webkit2gtk-4.1 on Linux)
cargo build --release --manifest-path crates/norn-app/Cargo.toml
```

`scripts/check.sh` führt fmt, clippy (`-D warnings`), die Tests, den Linux-Build
und einen Windows-Cross-Build (`cargo xwin`) aus. Das Frontend des Fensters ist
reines HTML/CSS/JS in `crates/norn-app/ui/` (kein npm, kein Build-Schritt). Seine
Tests in `crates/norn-app/ui-test/` (`scripts/check.sh ui`) laufen in einem Chrome
ohne Fenster unter den Regeln des Fensters; sie brauchen Node 22 und Chrome oder
Chromium und werden ohne sie übersprungen.

Aufbau: `crates/norn-core` (Engine, ohne GUI), `crates/norn-cli` (Konsole),
`crates/norn-app` (Tauri-2-Fenster).

## Datenschutz

Die Test-Fixtures sind synthetisch. Die Maskierung ist in jeder Ausgabe und im
Fenster standardmässig an; `--no-mask` bzw. der Schalter schalten sie nur für den
aktuellen Bericht aus.

## Lizenz

MIT © Bitfröst. Hinweise zu Drittkomponenten: [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
