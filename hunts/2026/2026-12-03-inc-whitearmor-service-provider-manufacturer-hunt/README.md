# Hunt: INC Ransom and WhiteArmor, intrusions at service providers and manufacturers

Companion article is in review on Cyber-Threat.net, proposed slug `accenture-foxconn-inc-whitearmor-hunt`. The link will be added when it is published.

> **Status:** Draft for review, untested. Sigma rules pass `sigma check` and convert; the hand-written KQL and SPL blocks have not been run against live data.

| | |
|---|---|
| **Hunt ID** | `2026-12-03-inc-whitearmor-service-provider-manufacturer-hunt` |
| **Date** | 3 December 2026 |
| **Status** | Experimental |
| **Platforms** | Windows (process creation, System log, Defender log), Linux (process creation), AWS CloudTrail, IIS logs, Fortinet firewall logs; Defender XDR, Microsoft Sentinel, Splunk |
| **ATT&CK** | T1190, T1133, T1078, T1136, T1569.002, T1036.005, T1685, T1003.003, T1074, T1560.001, T1567.002, T1537, T1530, T1213 |
| **CVEs** | n/a (context only: CVE-2026-15409 and CVE-2026-15410 for SonicWall SMA 1000, in CISA KEV since 14 July 2026) |
| **Files** | seven Sigma rules (`rule-*.yml`, DRL 1.1), `query.kql`, `query.spl`, `queries/` (generated SIEM queries), `cve-context.yaml`, `sources.md`, `README.md` |

## Hypothesis

An affiliate of the INC Ransom group, or an extortion group such as WhiteArmor, may be inside a service provider or a manufacturer. If so, we may see tooling and staging before any encryption. Signs include a renamed PsExec service called winupd and Microsoft Defender settings changed from a command line. They also include the Active Directory database copied with esentutl, and archive commands that skip executables and media. Later stages may show rclone or MEGAsync copying data out, and cloud keys or web application data being read in bulk.

## Threat context

- Accenture says the INC Ransom claim relates "solely to a service delivery environment for one client" (SecurityWeek, 3 December 2026). INC claims over 35 GB and threatens to release S3 credentials. Accenture and INC have not said how access was gained.
- Hon Hai (Foxconn) told the London Stock Exchange on 2 December 2026 that certain group information systems were attacked and that WhiteArmor claimed 55 GB. Hon Hai said it secured the compromised servers and patched the relevant vulnerabilities. It told BleepingComputer it found no malicious encryption.
- WhiteArmor appeared in October 2026. A vendor analysis (Proven Data, 30 November) calls it a data-theft group with no documented encryptor. Its entry methods come from the group's own posts and are unconfirmed.
- INC behaviour is **reported** for INC by the ACSC advisory (6 March 2026), MITRE G1032 and S1139, and Huntress (2023 and 2024). It is also used by other groups, so a hit is a lead, not attribution.
- The WhiteArmor-specific rule (PostgreSQL starting a shell) is a **generic** hunt for a technique the group says it used. No victim has confirmed it.

**IOCs:** none beyond behaviours and names published by the cited sources (winupd, SystemSettingsAdminFlows.exe, the Fortinet account names). No hashes, domains or addresses are included.

## How to use this pack

1. Start with the rules that look for staging and exfiltration (`rule-inc-7zip-exclusion-staging.yml`, `rule-inc-whitearmor-cloud-copy-tools.yml`, and the MEGA and rclone network query). They fire earliest.
2. Run the credential and lateral movement rules (`rule-inc-esentutl-ntds-copy.yml`, `rule-inc-winupd-service.yml`, `rule-inc-winupd-process.yml`) and the Defender tamper rule.
3. For service providers, run the two AWS queries over your client delivery accounts and shared workspaces. Rotate any cloud key that sat in a shared workspace.
4. For manufacturers, run the web application volume query and the PostgreSQL rule against HR, recruitment, supplier and bidding systems.
5. For edge devices, search firewall logs for the Fortinet account names, confirm SonicWall SMA 1000 versions, and go back to 22 June 2026 on those devices.

## Data sources and tables

| Query | Data source | Requirement |
|---|---|---|
| `rule-inc-winupd-service.yml` | Windows System log, event 7045 | System log collection |
| `rule-inc-winupd-process.yml`, `rule-inc-defender-tamper-systemsettingsadminflows.yml`, `rule-inc-esentutl-ntds-copy.yml`, `rule-inc-7zip-exclusion-staging.yml`, `rule-inc-whitearmor-cloud-copy-tools.yml` | Windows process creation | Sysmon event 1, Security 4688 with command line, or EDR |
| `rule-postgres-process-spawns-shell-linux.yml` | Linux process creation | auditd or EDR with parent process |
| `query.kql` | DeviceEvents, DeviceProcessEvents, DeviceNetworkEvents, Event, AWSCloudTrail, W3CIISLog, CommonSecurityLog | Defender XDR or Sentinel with those connectors |
| `query.spl` | Windows event logs, `aws:cloudtrail`, firewall index, Web data model | Splunk Add-on for AWS and a firewall add-on |

## ATT&CK mapping

| ID | Technique |
|---|---|
| T1190 | Exploit Public-Facing Application |
| T1133, T1078 | External Remote Services, Valid Accounts (manual VPN check, no query) |
| T1136 | Create Account (Fortinet account names) |
| T1569.002, T1036.005 | Service Execution, Masquerading (winupd) |
| T1685 | Disable or Modify Tools (Defender settings) |
| T1003.003 | OS Credential Dumping: NTDS (esentutl) |
| T1074, T1560.001 | Data Staged, Archive via Utility |
| T1567.002, T1537 | Exfiltration to Cloud Storage, Transfer Data to Cloud Account |
| T1530 | Data from Cloud Storage |
| T1213 | Data from Information Repositories |

## Tuning and false positives

- winupd rules: very specific, so few false positives, but the name is easy to change. A miss is not an all clear.
- Defender tamper: admin scripts that change Defender settings. Filter by the account or script that runs them.
- esentutl: planned domain controller backup tests.
- 7-Zip exclusions and rclone: backup scripts and approved migrations. Compare with the owning service account.
- MEGAsync: staff using personal cloud sync is a policy issue, not always an intrusion.
- PostgreSQL shell rule: archive, backup and replication commands. The `pg_wal/` filter covers the default archive command; extend it for your own.
- AWS queries: new addresses appear with normal travel, new build runners and VPN changes. Large S3 reads happen in batch jobs. Baseline first.
- Coverage gaps: S3 object reads need CloudTrail data events. VPN logins without MFA are not queried because the table depends on your VPN product.

## Validation notes

- `sigma check` (sigma-cli 3.1.0, pysigma 1.5.1): no errors, no condition errors, no issues on all seven rules.
- Converted with `sigma convert -t splunk --without-pipeline` and `-t kusto -p microsoft_xdr` on 3 December 2026. The winupd service rule has no Defender XDR conversion, so hand-written KQL covers it.
- Not run against live data. No benign simulation has been done. A lab test with a renamed PsExec on a throwaway host is still needed.

## Credits and licence

- Behaviour reported by Huntress (Team Huntress, Harlan Carvey), MITRE ATT&CK contributors (Matt Anderson, Huntress), the ACSC with CERT Tonga and the New Zealand NCSC, Fortinet and Proven Data. The Defender tamper rule is derived from the MIT-licensed Huntress Sigma rule `proc_creation_win_disable_defender_threat_protection_settings.yml` (id `ad44351e-89c4-4b1c-8cb0-676c55bf11ce`, Alden Schmidt and Matt Anderson), and our thanks go to Huntress for it.
- `rule-*.yml`: [DRL 1.1](../../../LICENSE-DRL). `query.kql`, `query.spl` and this README: [MIT](../../../LICENSE).

## Sources

See [sources.md](sources.md).
