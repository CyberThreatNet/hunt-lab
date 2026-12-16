# Hunt: HPE Networking Central On-Premises (COP) hard-coded credentials CVE-2026-137285 CVE-2026-137286 CVE-2026-137294: unexpected SSH logins and management-plane access from outside the designated VLAN

> **Status:** Experimental: untested against a live environment. Sigma checked; KQL and SPL not run against live data.

| | |
|---|---|
| **Hunt ID** | 2026-12-16-hpe-cop-hardcoded-creds |
| **Date** | 6 January 2027 |
| **Status** | Experimental |
| **Platforms** | Linux hosts running sshd (COP appliance); syslog or auth.log; firewall or flow logs; Microsoft Sentinel (syslog or CommonSecurityLog tables); Splunk (SSH login searches only) |
| **ATT&CK** | T1078.001 Valid Accounts: Default Accounts; T1021.004 Remote Services: SSH |
| **CVEs** | CVE-2026-137285, CVE-2026-137286, CVE-2026-137294 |
| **Files** | rule-cop-ssh-successful-login-unknown-account.yml, rule-cop-mgmt-plane-from-external.yml, query.kql, query.spl, sources.md, README.md |

## Hypothesis

An attacker with network access to an HPE Networking Central On-Premises (COP) appliance could use hard-coded credentials to log in over SSH without prior authentication, potentially gaining full administrative control of the appliance [S2]. In telemetry this appears as a successful SSH login event from an unexpected source IP, using an account name that does not match any known COP administrator, or as inbound connections to TCP 22 from outside the designated management VLAN.

## Threat context

- HPE advisory HPESBNW05189 (revision 1, FINAL, severity Critical) was published on 1 December 2026 and patches 21 vulnerabilities in HPE Networking Central On-Premises (COP) versions 2.5.8.0 through 2.5.8.12. The fixed version is 2.5.8.13 [S1].
- CVE-2026-137285 (CVSS 10.0) allows unauthenticated SSH login to the COP appliance using hard-coded credentials, potentially granting full administrative control [S2].
- CVE-2026-137286 (CVSS 10.0) allows an unauthenticated remote attacker to obtain or modify sensitive information through hard-coded credentials [S3].
- CVE-2026-137294 (CVSS 9.1) allows an unauthenticated remote attacker to gain unauthorised access to the affected system through hard-coded credentials [S4].
- HPE reported that it was not aware of any public discussion or exploit code targeting these vulnerabilities as of the advisory release date [S6].
- None of the 21 CVEs are listed in the CISA KEV catalogue as of 2 December 2026 [S6].
- HPE has not published the hard-coded account names, passwords, or default account strings [S5].

The hard-coded credential behaviour is reported by HPE in advisory HPESBNW05189. The detection patterns in this pack (unexpected SSH logins, management-plane access from outside the designated VLAN) are generic hunting patterns derived from the HPE workaround guidance, not from published exploitation telemetry. No exploitation in the wild has been reported.

**IOCs:** No indicators of compromise (IP addresses, domains, hashes, file paths) were published by HPE or any other source for these CVEs.

## How to use this pack

1. Inventory every HPE Networking Central On-Premises (COP) instance. Check the installed version via the app: set filter to Global, under Maintain click System Management, click Version tab [S7]. If the version is 2.5.8.0 through 2.5.8.12, plan the upgrade to 2.5.8.13 or later from the HPE Networking Support Portal [S1].
2. Confirm whether SSH (TCP 22) and the web management interface are reachable from outside the dedicated management VLAN. If they are, restrict access immediately using the HPE workaround: dedicated layer 2 segment/VLAN and/or firewall policies at layer 3 and above [S7].
3. Review authentication and accounting logs for unexpected successful SSH logins to COP appliances, especially from source addresses outside the known management network [S7].
4. Run rule-cop-ssh-successful-login-unknown-account and rule-cop-mgmt-plane-from-external on syslog and firewall telemetry. Replace the placeholder account list with accounts from your own COP administrator inventory [S5][S7].
5. Operators with isolated networks must transfer 2.5.8.13 through their normal software process. Do not test the hard-coded login; HPE has not published the account names or passwords [S5].

## Data sources and tables

| File | Data source | Requirement |
|---|---|---|
| rule-cop-ssh-successful-login-unknown-account.yml | Linux auth.log or syslog (category: authentication, product: linux, service: sshd) | Successful SSH login events with username field available |
| rule-cop-mgmt-plane-from-external.yml | Firewall or flow logs (category: firewall) | Inbound connection logs with source address, destination port, and direction fields |
| query.kql | Microsoft Sentinel Syslog and CommonSecurityLog tables | Syslog table (TimeGenerated, Computer, Facility, Severity, SyslogMessage, SourceIP, EventData); CommonSecurityLog table (TimeGenerated, DeviceName, SourceIP, DestinationIP, DestinationPort, Protocol, AdditionalExtensions) |
| query.spl | Splunk index with syslog sourcetype | index=* (replace with your index); sourcetype=syslog for SSH login searches only |

## ATT&CK mapping

| ID | Technique | Where it shows in this pack |
|---|---|---|
| T1078.001 | Valid Accounts: Default Accounts | rule-cop-ssh-successful-login-unknown-account.yml detects logins using accounts not in the defender-maintained COP administrator inventory, which may include hard-coded default accounts |
| T1021.004 | Remote Services: SSH | rule-cop-mgmt-plane-from-external.yml detects inbound SSH connections from outside the management VLAN; query.kql query 1 and query.spl query 1 detect successful SSH logins from unexpected accounts |

## Tuning and false positives

- Tuning: rule-cop-mgmt-plane-from-external matches every inbound SSH connection to the appliance. Exclude sources inside your dedicated management VLAN, for example with a source_address|cidr filter for 10.10.0.0/24.
- Tuning: rule-cop-ssh-successful-login-unknown-account matches every successful SSH login. Exclude the accounts in your own COP administrator inventory with a username filter.

- Legitimate new administrator accounts added after the COP administrator inventory was built will trigger rule-cop-ssh-successful-login-unknown-account. Keep the inventory current.
- Jump hosts or bastion servers inside the management VLAN may trigger rule-cop-mgmt-plane-from-external if their subnet is not explicitly excluded. Add them to the allowlist.
- No published threshold exists for SSH login frequency. Query 3 in query.kql uses a 5-login-per-10-minute threshold as a starting point; treat high counts as a lead, not a confirmed compromise.
- Coverage gap: HPE has not published COP-specific syslog formats or log field names. The Sigma rules and queries use generic Linux SSH log patterns. If COP uses non-standard log formats, the rules may not fire.
- A clean result does not prove a server was not probed.

## Triage steps

1. Confirm the affected host is an HPE Networking Central On-Premises (COP) appliance and check its installed version against the vulnerable range (2.5.8.0 through 2.5.8.12) [S1].
2. Review the source IP address of the SSH login. Determine whether it falls inside or outside the designated management VLAN [S7].
3. Check whether the account name used for the login appears in your COP administrator inventory. If it does not, treat it as suspicious [S5].
4. Preserve authentication logs, accounting logs, and firewall logs for the affected time window before making changes.
5. If the login is unexpected and the source is outside the management network, escalate immediately and restrict SSH access to the dedicated VLAN if not already in place [S7].
6. Verify whether the COP appliance has been upgraded to 2.5.8.13 or later. If not, prioritise the upgrade [S1].

## Validation notes

Sigma rules checked with sigma-cli 3.1.0 using `sigma check --fail-on-error --fail-on-issues` (0 errors, 0 issues) and converted without errors with: `sigma convert -t splunk --without-pipeline`. The query files were generated into the queries folder by `scripts/convert_queries.py`. The KQL and SPL files are hand written starting points. None of this was run against live data, a test tenant or a lab, so expect to tune it. Check every statement against the sources listed before publishing.

## Credits and licence

- Rules: Detection Rule License (DRL) 1.1. Queries and this README: MIT.
- Author: Cyber-Threat.net Hunt Lab.
