# Hunt: Emperador ransomware and SystemKiller: kernel driver service, security tool kills and the commands that run before encryption

> **Status:** Experimental: untested against a live environment. Sigma checked; KQL and SPL not run against live data.

| | |
|---|---|
| **Hunt ID** | 2026-12-16-emperador-systemkiller-byovd |
| **Date** | 16 December 2026 |
| **Status** | Experimental |
| **Platforms** | Windows endpoints and servers; Microsoft Defender for Endpoint, Sysmon or Windows process, file and System log events; Microsoft Sentinel; Splunk |
| **ATT&CK** | T1068 Exploitation for Privilege Escalation; T1543.003 Windows Service; T1053.005 Scheduled Task; T1564.012 File/Path Exclusions; T1112 Modify Registry; T1550.002 Pass the Hash; T1490 Inhibit System Recovery; T1486 Data Encrypted for Impact |
| **CVEs** | n/a |
| **Files** | rule-systemkiller-command-line.yml, rule-systemkiller-service-installed.yml, rule-ksldriver-file-created.yml, rule-schtasks-wucache-system-task.yml, rule-defender-exclusion-windows-temp-e.yml, rule-local-account-token-filter-policy.yml, query.kql, query.spl, sources.md, README.md |

## Hypothesis

An attacker with local admin access loads a vulnerable signed driver as a kernel service named SystemKiller, which kills security products using a table of 1,210 process names, of which Symantec identified 138 covering at least 30 vendors. The attacker then creates a scheduled task named WUCache to run the encryptor from C:\Windows\Temp\e, adds Defender exclusions for that folder, disables the firewall, deletes shadow copies, and spreads laterally using Impacket-style tools and a LocalAccountTokenFilterPolicy registry change. In telemetry this appears as process creation events for systemkiller.exe with `--kill-svc`, a new service entry for KSLDriver.sys, Defender exclusion commands, and a reg add command setting LocalAccountTokenFilterPolicy to 1 across many hosts.

## Threat context

- Symantec tracks the Emperador ransomware operation under the name Imperialis, active since at least August 2026, with over sixty claimed victims by the end of November [S1].
- The Emperador encryptor is written in Rust and uses ChaCha20 with one hardcoded 32-byte key per build and a random nonce per file stored in a footer [S2].
- Before encrypting, the encryptor deletes shadow copies, the backup catalog, restore points and event logs; adds Microsoft Defender exclusions; turns off the Windows firewall; disables Task Manager, the registry editor and safe mode; and stops databases, backup, Exchange and Volume Shadow Copy services and 32 named processes [S2].
- SystemKiller is a custom BYOVD tool that holds an XOR-encrypted copy of KSLDriver.sys, a genuine Microsoft-signed driver with a September 2011 compile timestamp [S3].
- SystemKiller hashes each lowercased running process name with 64-bit FNV-1a and looks it up in a table of 1,210 entries; matches are killed from kernel mode with up to three retries [S3].
- Symantec matched 138 of the 1,210 entries to names covering at least 30 vendors including Microsoft Defender, Symantec, CrowdStrike Falcon, SentinelOne, Sophos, ESET, Kaspersky, McAfee, Trellix, Trend Micro and Bitdefender [S3].
- On about 98 machines the attackers set LocalAccountTokenFilterPolicy to 1, removing a Windows restriction on remote administration by local accounts [S5].
- The encryptor reached machines as chunk files with a .tt extension rebuilt with copy /b, or was downloaded with bitsadmin or Certutil [S5].
- Tunnelling tools used: NetBird, Cloudflare tunnels and Chisel [S5].
- Symantec reported its own product blocked the killer on every machine at the financial company where it appeared [S7].

The behaviours described above are REPORTED by Symantec and BleepingComputer for the Emperador campaign. The Sigma rules in this pack are GENERIC hunting patterns derived from those reported indicators. They are not confirmed detections for all variants. File names, folder names and the service name can change in new builds, so the SHA-256 values in the hash sweep age fast. SystemKiller may kill the security agent, so a missing agent heartbeat on one host is itself a lead.

**IOCs:** SHA-256 hashes for the encryptor builds, SystemKiller builds and the KSLDriver.sys driver are published in [S6]. The hash sweep query in query.kql and query.spl contains these values. No onion addresses or victim names are included.

## How to use this pack

1. Check whether the Microsoft Defender attack surface reduction rule "Block abuse of exploited vulnerable signed drivers" is in block mode, and whether the Microsoft Vulnerable Driver Blocklist is on (advice from the DugganUSA summary listed in sources.md). The sources do not say whether KSLDriver.sys is on that blocklist.
2. Run rule-ksldriver-file-created and rule-systemkiller-service-installed to find the driver and the kernel service named SystemKiller [S1][S3].
3. Run rule-systemkiller-command-line, rule-schtasks-wucache-system-task and rule-defender-exclusion-windows-temp-e for the commands run just before encryption [S4].
4. Run rule-local-account-token-filter-policy and the hash sweep queries (query.kql and query.spl) for earlier movement and known file hashes [S5][S6]. Check whether machines share one local administrator password [S5][S7].
5. Any hit: isolate the host, preserve evidence, assume the security agent may have been killed, check other hosts for the same names and the five-second process-kill loop described in [S3], and review local administrator password reuse [S1][S3][S5].

## Data sources and tables

| File | Data source | Requirement |
|---|---|---|
| rule-systemkiller-command-line.yml | Sysmon EventCode 1 or DeviceProcessEvents | Process creation logging enabled |
| rule-systemkiller-service-installed.yml | Windows System log EventID 7045 | Service installation auditing enabled |
| rule-ksldriver-file-created.yml | Sysmon EventCode 11 or DeviceFileEvents | File creation monitoring on temp folders |
| rule-schtasks-wucache-system-task.yml | Sysmon EventCode 1 or DeviceProcessEvents | Process creation logging enabled |
| rule-defender-exclusion-windows-temp-e.yml | Sysmon EventCode 1 or DeviceProcessEvents | Process creation logging enabled |
| rule-local-account-token-filter-policy.yml | Sysmon EventCode 1 or DeviceProcessEvents | Process creation logging enabled |
| query.kql | Microsoft Sentinel and Defender tables DeviceProcessEvents, DeviceFileEvents, Event | Defender for Endpoint onboarding; Sentinel data connectors configured |
| query.spl | Splunk index with XmlWinEventLog:Microsoft-Windows-Sysmon/Operational and WinEventLog:System | Sysmon and Windows event log forwarding to Splunk |

## ATT&CK mapping

| ID | Technique | Where it shows in this pack |
|---|---|---|
| T1068 | Exploitation for Privilege Escalation | rule-systemkiller-command-line.yml, rule-ksldriver-file-created.yml |
| T1543.003 | Windows Service | rule-systemkiller-service-installed.yml |
| T1053.005 | Scheduled Task | rule-schtasks-wucache-system-task.yml |
| T1564.012 | File/Path Exclusions | rule-defender-exclusion-windows-temp-e.yml |
| T1112 | Modify Registry | rule-local-account-token-filter-policy.yml |
| T1550.002 | Pass the Hash | rule-local-account-token-filter-policy.yml |
| T1490 | Inhibit System Recovery | Context for the encryptor behaviour described in the threat context |
| T1486 | Data Encrypted for Impact | Context for the encryptor behaviour described in the threat context |

## Tuning and false positives

- rule-systemkiller-command-line.yml: low false positive rate expected for the `--kill-svc` combination. File names vary across builds, so this rule may miss renamed variants.
- rule-systemkiller-service-installed.yml: low false positive rate expected. The service name could change in later builds.
- rule-ksldriver-file-created.yml: the driver is a signed Microsoft driver from 2011 and may exist legitimately. Check the hash in the hash sweep query before acting.
- rule-schtasks-wucache-system-task.yml: administrators who use that task name could trigger it. The name mimics Windows Update and is unusual.
- rule-defender-exclusion-windows-temp-e.yml: low false positive rate expected. The folder name may change.
- rule-local-account-token-filter-policy.yml: administrators enabling remote administration for local accounts in workgroup or lab setups could trigger this. Expect it on few machines, not many in one window.
- Coverage gap: 1,072 of the 1,210 targeted process names are unknown. Detections based on those names are not available.
- Coverage gap: the sources do not say whether KSLDriver.sys is on the Microsoft Vulnerable Driver Blocklist.

## Triage steps

1. Isolate the host immediately. Assume the security agent may have been killed by SystemKiller.
2. Preserve evidence: capture memory, collect the KSLDriver.sys file if present, and record the service installation event.
3. Check whether the Microsoft Defender attack surface reduction rule "Block abuse of exploited vulnerable signed drivers" is in block mode on this host and others.
4. Review whether machines in the same network share one local administrator password.
5. Check other hosts for the same file names, the service name SystemKiller, and the five-second kill loop pattern.
6. Escalate if the hash sweep query returns matches or if LocalAccountTokenFilterPolicy was set to 1 on multiple machines in a short window.

## Validation notes

Sigma rules checked with sigma-cli 3.1.0 using `sigma check --fail-on-error --fail-on-issues` (0 errors, 0 issues) and converted without errors with: `sigma convert -t splunk --without-pipeline`. The query files were generated into the queries folder by `scripts/convert_queries.py`. The KQL and SPL files are hand written starting points. None of this was run against live data, a test tenant or a lab, so expect to tune it. The behaviours, file names, service names and hashes are as reported by Symantec and corroborated by BleepingComputer. Check the hashes against the primary report before blocking.

## Credits and licence

- Rules: Detection Rule License (DRL) 1.1. Queries and this README: MIT.
- Author: Cyber-Threat.net Hunt Lab.
