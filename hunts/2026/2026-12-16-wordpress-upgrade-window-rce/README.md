# Hunt: WordPress 7.1.4 upgrade-window remote code execution CVE-2026-119977: probing the wp-content/upgrade staging path and post-exploitation indicators

> **Status:** Experimental: untested against a live environment. Sigma checked; KQL and SPL not run against live data.

| | |
|---|---|
| **Hunt ID** | 2026-12-16-wordpress-upgrade-window-rce |
| **Date** | 16 December 2026 |
| **Status** | Experimental |
| **Platforms** | Linux and Windows web servers running WordPress; Apache and Nginx access logs; Microsoft Defender for Endpoint, Sysmon or Linux auditd; Microsoft Sentinel; Splunk |
| **ATT&CK** | T1190 Exploit Public-Facing Application; T1505.003 Web Shell |
| **CVEs** | CVE-2026-119977 |
| **Files** | rule-wp-upgrade-path-setup-config-probe.yml, rule-wp-upgrade-path-php-file-created.yml, rule-wp-new-admin-user-created.yml, query.kql, query.spl, sources.md, README.md |

## Hypothesis

An unauthenticated attacker targets the brief window during a WordPress full-package upgrade when the installer is staged in a predictable path under wp-content/upgrade. In telemetry this appears as a burst of HTTP requests targeting setup-config.php under that path, followed by unexpected PHP files written to the same directory by the web server process and potentially new admin users created after the upgrade completes.

## Threat context

- CVE-2026-119977 is a remote code execution flaw in WordPress Core during a full-package upgrade. Affected versions unpack files into a predictable path under wp-content/upgrade that can include the installer and is often web-accessible [S1].
- Affected versions: WordPress 4.7 through 7.1.3. Fixed in 7.1.4 (28 October 2026) and matching security releases on older branches [S2].
- CISA added CVE-2026-119977 to its Known Exploited Vulnerabilities catalogue on 3 November 2026. US federal agencies must fix by 6 November 2026 [S3].
- Wordfence reported on 29 October 2026 that it had recorded more than 18,500 requests targeting staged setup-config.php paths in the first 21 hours after its firewall rule went live [S4].

The exploitation pattern described by Wordfence is a reported observation: high volumes of requests to the wp-content/upgrade path during the upgrade window. The exact exploit payload, specific installer filenames used in attacks, attacker infrastructure and identity are not publicly reported. The detections in this pack are generic hunting patterns based on the observable path pattern and post-exploitation indicators, not confirmed attacker infrastructure.

**IOCs:** No indicators of compromise (IP addresses, domains, hashes) were published for this CVE.

## How to use this pack

1. Find every WordPress site running version 4.7 through 7.1.3 and update to 7.1.4 or the matching security release for your branch immediately [S2][S5].
2. If you cannot update yet, deny public HTTP access to /wp-content/upgrade/ at the web server or edge as a temporary measure, then update as soon as possible [S5].
3. Convert rule-wp-upgrade-path-setup-config-probe to your SIEM query language, or use the KQL and SPL searches provided, to find requests targeting setup-config.php under wp-content/upgrade [S4].
4. Run rule-wp-upgrade-path-php-file-created on endpoint telemetry to detect unexpected PHP files written under wp-content/upgrade by the web server process [S6].
5. Run rule-wp-new-admin-user-created to check for new admin users added after the upgrade window; also review installed plugins for ones you did not install [S6].
6. For any hits, preserve web server logs, endpoint telemetry and WordPress audit logs before remediation. Escalate if unexpected PHP files or unauthorised admin accounts are found.

## Data sources and tables

| File | Data source | Requirement |
|---|---|---|
| rule-wp-upgrade-path-setup-config-probe.yml | Web server access logs (Apache, Nginx, IIS) | Logs must capture cs-uri-stem or uri field with the requested path |
| rule-wp-upgrade-path-php-file-created.yml | Endpoint file event telemetry (Sysmon EventCode 11, Defender for Endpoint DeviceFileEvents) | File creation events under the WordPress web root must be collected |
| rule-wp-new-admin-user-created.yml | WordPress application logs or audit trail | Application-level user creation events must be available |
| query.kql | Microsoft Sentinel (W3CIISLog, DeviceFileEvents) | IIS access logs and Defender for Endpoint file events ingested |
| query.spl | Splunk (access_combined, XmlWinEventLog:Microsoft-Windows-Sysmon/Operational) | Web server access logs and Sysmon file creation events indexed |

## ATT&CK mapping

| ID | Technique | Where it shows in this pack |
|---|---|---|
| T1190 | Exploit Public-Facing Application | rule-wp-upgrade-path-setup-config-probe.yml, KQL queries 1 and 2, SPL queries 1 and 2 |
| T1505.003 | Web Shell | rule-wp-upgrade-path-php-file-created.yml, KQL queries 3 and 4, SPL queries 3 and 4 |
*(row removed)*

## Tuning and false positives

- Rule A (setup-config.php probe) will fire during legitimate upgrade processes. Correlate alerts with change management records and known upgrade events on the same server to reduce noise.
- Rule B (PHP file created under wp-content/upgrade) requires baselining your environment. The upgrade process itself writes files to this path. Only investigate PHP files created outside a known upgrade window.
- Rule C (new admin user created) fires for legitimate site administrators creating new admin accounts. Review against change management records before escalating.
- The upgrade window is brief. The exact request bytes, attacker infrastructure and specific installer filenames are not reported, so detections are limited to the wp-content/upgrade path pattern and unexpected file creation.
- Sites running versions other than 4.7 through 7.1.3 are not affected [S2].
- Patching is the primary mitigation. The deny rule for /wp-content/upgrade/ is a temporary measure only [S5].
- SPL query 3 and 4 have no direct Linux equivalent using Sysmon. On Linux hosts use auditd or inotify logs for file creation under wp-content/upgrade. The pack includes a Linux auditd query (SPL query 5) for this purpose.

## Triage steps

1. Confirm the WordPress version on the affected host. If it is 4.7 through 7.1.3 and not yet patched, treat as high priority.
2. Preserve web server access logs, endpoint file creation telemetry and WordPress audit logs for the time window of the alert.
3. Check whether the alert coincides with a legitimate upgrade event in your change management system.
4. If no legitimate upgrade is recorded, review the requested paths and any PHP files created under wp-content/upgrade for signs of web shells or unexpected code.
5. Review WordPress user accounts for new admin users created after the upgrade window.
6. Escalate to incident response if unexpected PHP files, unauthorised admin accounts or plugins you did not install are found.

## Validation notes

Sigma rules checked with sigma-cli 3.1.0 using `sigma check --fail-on-error --fail-on-issues` (0 errors, 0 issues) and converted without errors with: `sigma convert -t splunk --without-pipeline`. The query files were generated into the queries folder by `scripts/convert_queries.py`. The KQL and SPL files are hand written starting points. None of this was run against live data, a test tenant or a lab, so expect to tune it. Check every statement against the sources listed before publishing.

## Credits and licence

- Rules: Detection Rule License (DRL) 1.1. Queries and this README: MIT.
- Author: Cyber-Threat.net Hunt Lab.
