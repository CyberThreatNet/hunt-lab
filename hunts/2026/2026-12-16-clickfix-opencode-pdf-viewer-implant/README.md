# Hunt: ClickFix to OpenCode agent and browser implant: Run dialog PowerShell, PDF Viewer extension and hourly task

> **Status:** Experimental: untested against a live environment. Sigma checked; KQL and SPL not run against live data.

| | |
|---|---|
| **Hunt ID** | 2026-12-16-clickfix-opencode-pdf-viewer-implant |
| **Date** | 16 December 2026 |
| **Status** | Experimental |
| **Platforms** | Windows endpoints with process, registry, file and network telemetry; Microsoft Defender XDR; Sentinel; Splunk |
| **ATT&CK** | T1204.004 User Execution: Malicious Copy and Paste; T1059.001 Command and Scripting Interpreter: PowerShell; T1553.005 Subvert Trust Controls: Mark-of-the-Web Bypass; T1176.001 Browser Extensions; T1053.005 Scheduled Task/Job: Scheduled Task; T1539 Steal Web Session Cookie; T1071.001 Application Layer Protocol: Web Protocols |
| **CVEs** | n/a |
| **Files** | rule-clickfix-run-dialog-powershell-download.yml, rule-clickfix-unblock-file-temp-script.yml, rule-pdfviewer-maintenance-task-and-runner.yml, rule-opencode-from-pdfviewer-directory.yml, rule-runmru-powershell-or-lolbin-entry.yml, query.kql, query.spl, sources.md, README.md |

## Hypothesis

An attacker lures a user into pasting a PowerShell command into the Windows Run dialog, which downloads and executes a script that drops a malicious browser extension named "PDF Viewer" and a scheduled task called PDFViewerMaintenance. The extension exfiltrates cookies, history and screenshots over a WebSocket channel. The scheduled task runs an AI task runner script that abuses a legitimate AI coding agent to automate further data theft. In telemetry this appears as PowerShell processes spawned from explorer.exe with download and unblock patterns, followed by file creation under PDFViewerExt and PDFViewer directories, a new scheduled task, and network connections to known campaign domains.

## Threat context

- Microsoft reported a ClickFix campaign targeting cryptocurrency users that installs a malicious browser extension and abuses the OpenCode AI coding agent [S1].
- The campaign uses a fake CAPTCHA page that instructs users to paste a clipboard command into the Windows Run dialog, which downloads a PowerShell script to %TEMP%\i.ps1 [S1].
- The script calls Unblock-File to remove Mark-of-the-Web data, then dot-sources the script in the same PowerShell process [S1].
- The installer deploys a browser extension named "PDF Viewer" (version 1.0.5, ID kklpcoclpjjfiboodbmcpogicnanoopp) that targets Chrome, Edge, Brave and Opera profiles [S1].
- The extension can return cookies, up to 5,000 history entries, capture screenshots and form fields, strip Content-Security-Policy headers and run remote JavaScript [S1].
- A scheduled task named PDFViewerMaintenance runs hourly with hidden PowerShell and an execution policy bypass, downloads a fresh installer and reruns it in maintenance mode [S1].
- The task runner script at %LOCALAPPDATA%\PDFViewer\run-ai.ps1 fetches tasking from the campaign domain or a fallback prompt file in a GitHub repository, downloads a legitimate OpenCode release, and runs it with automatic approval [S1].
- Beazley Security reported that "Malware" initial access rose from 14% to 19% of ransomware cases it investigated in Q3 2026, mostly ClickFix variants [S3].
- Beazley found that ransomware deployment and extortion generally followed a ClickFix foothold by two to three weeks [S3].

The file names, paths, domain, task name and OpenCode use are REPORTED for this specific campaign by Microsoft [S1]. The Run dialog to PowerShell behaviour is a GENERIC ClickFix pattern shared by many campaigns [S2].

**IOCs:** Domain wln.ink (primary; paths /i installer, /p tasking, /u?id= upload; WebSocket ws://wln.ink:8791/ws/core), fallback domains pt.macbookboost.pro and pt.macosboost.pro, historical upload mirror c.doghodl.com, and SHA-256 of the captured i.ps1 installer: 138386E8B4363A5FED9E2CB4A0614589241172633439C6F970ABCCC6B23ECCD4, all published by Microsoft [S1]. Microsoft notes hashes may change as the campaign updates and that the campaign-specific alert titles are not confirmed [S1].

## How to use this pack

1. Check whether Win+R pasted commands are possible on your endpoints and whether PowerShell script block logging is enabled [S1][S2].
2. Review browser extensions in Chrome, Edge, Brave and Opera profiles for an extension named PDF Viewer with the ID kklpcoclpjjfiboodbmcpogicnanoopp [S1].
3. Run rule-clickfix-run-dialog-powershell-download.yml to detect PowerShell spawned from Explorer with download and execute patterns (generic ClickFix pattern).
4. Run rule-clickfix-unblock-file-temp-script.yml to detect PowerShell Unblock-File of scripts in temp folders (generic ClickFix pattern).
5. Run rule-pdfviewer-maintenance-task-and-runner.yml to detect the PDFViewerMaintenance scheduled task or AI task runner script (specific to this reported campaign).
6. Run rule-opencode-from-pdfviewer-directory.yml to detect OpenCode running from the PDFViewer directory with auto approval (specific to this reported campaign).
7. Run rule-runmru-powershell-or-lolbin-entry.yml to detect Run dialog history containing PowerShell or script host commands (generic ClickFix pattern).
8. If a hit: isolate the host; removing the extension is not enough, delete the scheduled task and the PDFViewer folders and treat browser sessions, cookies and saved credentials as exposed (reset sessions and credentials) [S1].

## Data sources and tables

| File | Data source | Requirement |
|---|---|---|
| rule-clickfix-run-dialog-powershell-download.yml | Sysmon or Windows process creation | Process creation events with ParentImage, Image, CommandLine fields |
| rule-clickfix-unblock-file-temp-script.yml | Sysmon or Windows process creation | Process creation events with Image, CommandLine fields |
| rule-pdfviewer-maintenance-task-and-runner.yml | Sysmon or Windows process creation | Process creation events with CommandLine field |
| rule-opencode-from-pdfviewer-directory.yml | Sysmon or Windows process creation | Process creation events with Image, CommandLine fields |
| rule-runmru-powershell-or-lolbin-entry.yml | Sysmon or Windows registry | Registry set events with TargetObject, Details fields |
| query.kql | Microsoft Defender XDR | DeviceProcessEvents, DeviceNetworkEvents, DeviceFileEvents tables |
| query.spl | Splunk | Sysmon or Windows process creation events (EventCode=1 or source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational") |

## ATT&CK mapping

| ID | Technique | Where it shows in this pack |
|---|---|---|
| T1204.004 | User Execution: Malicious Copy and Paste | rule-clickfix-run-dialog-powershell-download.yml, rule-runmru-powershell-or-lolbin-entry.yml, query.kql Query 1 |
| T1059.001 | Command and Scripting Interpreter: PowerShell | rule-clickfix-run-dialog-powershell-download.yml, rule-clickfix-unblock-file-temp-script.yml, rule-pdfviewer-maintenance-task-and-runner.yml, rule-opencode-from-pdfviewer-directory.yml, query.kql Query 2 |
| T1553.005 | Subvert Trust Controls: Mark-of-the-Web Bypass | rule-clickfix-unblock-file-temp-script.yml |
| T1176.001 | Browser Extensions | query.kql Query 4 |
| T1053.005 | Scheduled Task/Job: Scheduled Task | rule-pdfviewer-maintenance-task-and-runner.yml, query.kql Query 2 |
| T1539 | Steal Web Session Cookie | query.kql Query 4 (rescue_stage1 directory and stage1_*.zip files) |
| T1071.001 | Application Layer Protocol: Web Protocols | query.kql Query 3 |

## Tuning and false positives

- rule-clickfix-run-dialog-powershell-download.yml: users or helpdesk pasting install one-liners into Run; software that launches PowerShell from Explorer shortcuts. Expected volume: low to medium in environments where users run commands from Win+R.
- rule-clickfix-unblock-file-temp-script.yml: admin scripts that unblock downloaded files. Expected volume: low in environments with strict software installation policies.
- rule-pdfviewer-maintenance-task-and-runner.yml: none known; names come from the Microsoft report and can be changed by the actor. Expected volume: zero outside this campaign.
- rule-opencode-from-pdfviewer-directory.yml: none known for this path; legitimate OpenCode installs live elsewhere. Expected volume: zero outside this campaign.
- rule-runmru-powershell-or-lolbin-entry.yml: administrators who run commands from Win+R; developers. Filter by user group if needed. Expected volume: medium in developer-heavy environments.
- Coverage gap: hunting for the extension on disk is not possible in Defender tables without browser inventory; use the manual check in the How to use section.

## Triage steps

1. Verify the process chain: check ParentImage, Image and CommandLine fields to confirm PowerShell was spawned from explorer.exe with download and unblock patterns.
2. Check for the PDFViewerMaintenance scheduled task and files under %LOCALAPPDATA%\PDFViewerExt and %LOCALAPPDATA%\PDFViewer\ai.
3. Review browser extensions in Chrome, Edge, Brave and Opera profiles for the extension named PDF Viewer with ID kklpcoclpjjfiboodbmcpogicnanoopp.
4. Check network logs for connections to wln.ink, pt.macbookboost.pro, pt.macosboost.pro or c.doghodl.com, especially WebSocket connections on port 8791.
5. If confirmed: isolate the host immediately, delete the scheduled task, delete the PDFViewer folders, and treat all browser sessions, cookies and saved credentials as exposed (reset sessions and credentials).
6. Escalate to incident response if the host shows evidence of data staging (rescue_stage1 directory or stage1_*.zip files) or if the campaign domain received uploads.

## Validation notes

Sigma rules checked with sigma-cli 3.1.0 using `sigma check --fail-on-error --fail-on-issues` (0 errors, 0 issues) and converted without errors with: `sigma convert -t kusto -p microsoft_xdr`, `sigma convert -t splunk -p splunk_windows`. The query files were generated into the queries folder by `scripts/convert_queries.py`. The KQL and SPL files are hand written starting points. None of this was run against live data, a test tenant or a lab, so expect to tune it. The alert titles and process names come from the Microsoft report. Microsoft did not publish detection names for this campaign.

## Credits and licence

- Rules: Detection Rule License (DRL) 1.1. Queries and this README: MIT.
- Author: Cyber-Threat.net Hunt Lab.
