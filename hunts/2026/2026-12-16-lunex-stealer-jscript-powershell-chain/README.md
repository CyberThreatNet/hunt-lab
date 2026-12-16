# Hunt: Lunex Stealer script chain: JScript to hidden PowerShell, fake print spooler files and a browser extension with a native host

> **Status:** Experimental: untested against a live environment. Sigma checked; KQL and SPL not run against live data.

| | |
|---|---|
| **Hunt ID** | 2026-12-16-lunex-stealer-jscript-powershell-chain |
| **Date** | 16 December 2026 |
| **Status** | Experimental |
| **Platforms** | Windows endpoints (process, file, registry and network telemetry); Microsoft Defender XDR; Splunk |
| **ATT&CK** | T1059.007 Command and Scripting Interpreter: JavaScript; T1059.001 PowerShell; T1047 Windows Management Instrumentation; T1176.001 Browser Extensions; T1555.003 Credentials from Web Browsers; T1036.005 Masquerading: Match Legitimate Resource Name or Location; T1053.005 Scheduled Task/Job: Scheduled Task; T1102 Web Service |
| **CVEs** | n/a |
| **Files** | rule-wscript-script-from-user-folder.yml, rule-wmi-launched-hidden-powershell-bypass.yml, rule-lunex-fake-printspooler-loader-files.yml, rule-lunex-native-messaging-host-registration.yml, rule-lunex-user1utils-scheduled-task.yml, query.kql, query.spl, sources.md, README.md |

## Hypothesis

An attacker delivers a heavily obfuscated JScript file (approximately 22 MB) to a victim, by a route that is not yet confirmed (ThreatDown judged spear phishing plausible but did not observe it). Windows Script Host executes the file, which starts a hidden PowerShell stager through WMI, passing the script through a named pipe so no PowerShell code touches disk. Subsequent stages write masqueraded loader and container files to the user's local AppData, deploy a fake "Google Translate" browser extension and register a native messaging host named com.lunex.explorer, giving the operator remote control over the victim's browser and stolen credentials.

## Threat context

- 3 December 2026: ThreatDown reported a new Lunex Stealer delivery chain mainly aimed at the European hospitality sector, starting with an obfuscated JScript file instead of the earlier MSI delivery method [S1].
- The JScript file is executed by Windows Script Host and spawns PowerShell via WMI (Win32_Process.Create) with arguments -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass; the PowerShell code is transferred through a named pipe and never written to disk [S1].
- Stage 1 PowerShell writes a loader named printspoolngv.exe and a container named printspoolngv.db to %LOCALAPPDATA%, then deletes both files after a short delay [S1].
- The stealer deploys a Manifest V3 extension disguised as "Google Translate" version 2.0.15 and registers a PowerShell-based native messaging host named com.lunex.explorer [S1].
- Command and control uses an Ethereum smart contract as a dead drop; the stealer queries public Ethereum RPC endpoints to retrieve its C2 base URL before switching to a REST API [S1].

The file names printspoolngv.exe, printspoolngv.db, the scheduled task name user1Utils, the native messaging host name com.lunex.explorer and the WMI launch arguments are all REPORTED by ThreatDown for this specific chain. The pattern of WScript running a large script from a user-writable folder is a GENERIC hunting pattern that applies to many threats, not only Lunex.

**IOCs:** ThreatDown lists indicators of compromise in its published post; specific network indicators were not copied into this pack and should be reviewed by the editor from the original source.

## How to use this pack

1. Scope exposure first: identify users who receive unsolicited email attachments or visit untrusted sites, especially in the hospitality sector, as the reported targeting focuses there [S1].
2. Review whether users who do not need JScript execution have .js and .jse file associations blocked or restricted; blocking Windows Script Host execution for those users is a generic hardening measure, not specific to Lunex.
3. Run rule-wscript-script-from-user-folder.yml or KQL Query 1 to detect WScript or CScript executing .js or .jse files from Downloads, AppData, Temp or Users\Public. Investigate any hit as a potential initial access or execution stage.
4. Run rule-wmi-launched-hidden-powershell-bypass.yml or KQL Query 2 to detect PowerShell started by WMI with hidden window and bypass flags. This is the mechanism the reported Lunex chain uses to launch its stager without touching disk.
5. Run rule-lunex-fake-printspooler-loader-files.yml or KQL Query 3 to detect creation of printspoolngv.exe or printspoolngv.db in AppData\Local. Note: the loader files are deleted within approximately 60 seconds, so timing is critical; you may not catch them if telemetry is delayed.
6. Run rule-lunex-native-messaging-host-registration.yml or KQL Query 4 to detect registry keys containing NativeMessagingHosts\com.lunex.explorer. This indicates browser extension persistence already established.
7. Run rule-lunex-user1utils-scheduled-task.yml or KQL Query 5 to detect creation of a scheduled task named user1Utils. Note: the persistence code was disabled in the analysed build; other builds may enable it.
8. If any rule fires, isolate the endpoint, reset browser sessions and saved passwords, rotate tokens, and check wallet exposure. Do not rely on MSI-based controls (such as watching msiexec command lines) because the reported chain does not use an MSI.

## Data sources and tables

| File | Data source | Requirement |
|------|-------------|-------------|
| rule-wscript-script-from-user-folder.yml | process_creation (Sysmon ESM or equivalent) | Command line, image path, parent process |
| rule-wmi-launched-hidden-powershell-bypass.yml | process_creation (Sysmon ESM or equivalent) | Parent image, image, command line |
| rule-lunex-fake-printspooler-loader-files.yml | file_event (Sysmon ESM or equivalent) | Target file name, file path |
| rule-lunex-native-messaging-host-registration.yml | registry_set (Sysmon or Windows registry telemetry) | Target object key path |
| rule-lunex-user1utils-scheduled-task.yml | process_creation (Sysmon ESM or equivalent) | Command line containing task name |
| query.kql | Microsoft Defender XDR DeviceProcessEvents, DeviceFileEvents, DeviceRegistryEvents, DeviceNetworkEvents | Advanced hunting enabled; Defender XDR for Endpoint |
| query.spl | Splunk (Sysmon or Windows event logs) | Sysmon or equivalent Windows event collection; adjust field names to match your data model |

## ATT&CK mapping

| ID | Technique | Where it shows in this pack |
|----|-----------|----------------------------|
| T1059.007 | Command and Scripting Interpreter: JavaScript | rule-wscript-script-from-user-folder.yml; KQL Query 1 |
| T1059.001 | Command and Scripting Interpreter: PowerShell | rule-wmi-launched-hidden-powershell-bypass.yml; KQL Query 2 |
| T1047 | Windows Management Instrumentation | rule-wmi-launched-hidden-powershell-bypass.yml; KQL Query 2 |
| T1036.005 | Masquerading: Match Legitimate Resource Name or Location | rule-lunex-fake-printspooler-loader-files.yml; KQL Query 3 |
| T1176.001 | Browser Extensions | rule-lunex-native-messaging-host-registration.yml; KQL Query 4 |
| T1555.003 | Credentials from Web Browsers | Contextual: the stealer harvests browser credentials and wallet data [S1] |
| T1053.005 | Scheduled Task/Job: Scheduled Task | rule-lunex-user1utils-scheduled-task.yml |
| T1102 | Web Service | KQL Query 5 (the analysed sample was hosted on Dropbox; one sample only) |

## Tuning and false positives

- Rule A (WScript from user folders): legitimate logon scripts or installers that run JScript from Temp folders may trigger this. Software deployment tools that use .jse files are another known source. Review parent process and signing context before escalating.
- Rule B (WMI to hidden PowerShell): management tools such as configuration management platforms or remote administration suites may launch PowerShell through WMI with the same flags. Check the parent script host and the initiating user account.
- Rule C (fake print spooler files): no known benign use of these file names. ThreatDown states these names imitate print spooler components; no legitimate Microsoft product ships with them.
- Rule D (native messaging host com.lunex.explorer): no known benign use. This registry key path is specific to the reported Lunex chain.
- Rule E (scheduled task user1Utils): no known benign use. The task name was observed in the analysed sample.
- Coverage gap: the loader files in Rule C are deleted within approximately 60 seconds after execution. If your file telemetry is not near real time, you may miss these events entirely. This is not a tuning problem; it is a timing limitation.
- Coverage gap: controls built around MSI installation (such as watching msiexec command lines with URLs) will never detect this chain, because the reported delivery method does not use an MSI.
- Expected volume: Rules C, D and E should produce zero or near-zero hits in most environments. Rules A and B may produce moderate volume depending on your software deployment practices.

## Triage steps

1. Confirm the alert is not from a known management tool or deployment system. Check the parent process chain and the user account that triggered it.
2. Preserve memory and disk images before isolation if possible, as the loader files self-delete within 60 seconds and volatile evidence is lost on reboot.
3. Check browser profiles for an extension named "Google Translate" with version 2.0.15 that was not installed from the Chrome Web Store or equivalent official store.
4. Check for a native messaging host registered under com.lunex.explorer in the registry. This indicates the stealer attempted its browser extension deployment.
5. Escalate immediately if the scheduled task user1Utils exists, as this indicates persistence was enabled in this build (the analysed sample had it disabled, but other builds may not).
6. Reset all browser sessions, saved passwords, tokens and check wallet exposure for the affected user. Infostealers feed access brokers, so treat any stealer hit as a credential incident, not only a malware clean-up.

## Validation notes
Sigma rules checked with sigma-cli 3.1.0 using `sigma check --fail-on-error --fail-on-issues` (0 errors, 0 issues) and converted without errors with: `sigma convert -t kusto -p microsoft_xdr`, `sigma convert -t splunk -p splunk_windows`. The query files were generated into the queries folder by `scripts/convert_queries.py`. The KQL and SPL files are hand written starting points. None of this was run against live data, a test tenant or a lab, so expect to tune it. No network indicators from ThreatDown are included. The editor can add them from the source post if wanted.

## Credits and licence
- Rules: Detection Rule License (DRL) 1.1. Queries and this README: MIT.
- Author: Cyber-Threat.net Hunt Lab.
