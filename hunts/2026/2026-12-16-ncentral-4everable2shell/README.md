# Hunt: N-able N-central exploited in the wild: CVE-2026-90436 Apache Axis chain, XMRig deployment and remediation via Hotfix 4

> **Status:** Experimental: untested against a live environment. Sigma checked; KQL and SPL not run against live data.

| | |
|---|---|
| **Hunt ID** | 2026-12-16-ncentral-4everable2shell |
| **Date** | 16 December 2026 |
| **Status** | Experimental |
| **Platforms** | N-central on-premises servers (Appliance 2026.4.x); N-central Agents and Probes on Windows and Linux; Microsoft Defender for Endpoint, Sysmon or equivalent endpoint telemetry; Microsoft Sentinel; Splunk |
| **ATT&CK** | T1190 Exploit Public-Facing Application; T1068 Exploitation for Privilege Escalation; T1496 Resource Hijacking; T1105 Ingress Tool Transfer |
| **CVEs** | CVE-2026-90436, CVE-2026-125883, CVE-2026-125881, CVE-2026-125878, CVE-2026-125879, CVE-2026-125882, CVE-2026-91000, CVE-2026-125880, CVE-2026-129271 to CVE-2026-129287 |
| **Files** | rule-xmrig-binary-deployed.yml, rule-ncentral-agent-probe-version-check.yml, query.kql, query.spl, sources.md, README.md |

## Hypothesis

An attacker exploits a public-facing N-central server using CVE-2026-90436 (Apache Axis, rated 9.8), escalates to root, then deploys XMRig to mine Monero. The miner binary is named after the victim IP address and connects to a publicly listed mining pool. In telemetry this appears as a new executable written to disk on the N-central server (or a managed endpoint), followed by outbound connections to known mining pool infrastructure.

## Threat context

- On 8 November 2026, a researcher published proof-of-concept exploits for more than 30 unpatched flaws in N-central [S7].
- On 10 November 2026, N-able released Hotfix 2 (build 2026.4.1.26), fixing seven CVEs including two critical flaws (CVE-2026-125883, CVE-2026-125881) [S4].
- On 12 November 2026 at 03:58 UK, exploit code for CVE-2026-90436 went public [S2].
- On 12 November 2026 at 09:16 UK, the same attacker sent the full chain to Huntback decoy servers, about five hours after publication [S2].
- On 12 November 2026 at 12:50 UK, Huntback counted 21 live N-central servers mining Monero for the attacker [S2].
- CISA added CVE-2026-90436 to its Known Exploited Vulnerabilities catalogue on 18 November 2026, with a remediation due date of 21 November 2026 [S1].
- On 16 November 2026, N-able released Hotfix 3, which permanently removes access to the Legacy API [S3].
- On 20 November 2026, N-able released Hotfix 4 (build 2026.4.1.40), the current recommended build [S3].
- Agent2Shell code is also public, but no report of it being used in attacks has been found [S5].

Exploitation in the wild has been reported and observed [S1][S2]. The 4EverAble2Shell chain (CVE-2026-90436, XMRig deployment) is a reported, observed attack. The XMRig binary detection pattern is generic. The fact sheet does not provide specific log strings, file paths, process names, or network patterns unique to this campaign. It only provides the XMRig binary name and the IOCs N-able published in incident 202613 [S5]. A clean result does not prove a server was not probed.

**IOCs:** N-able published a short list of download addresses and outbound connections in incident 202613 at 13:40 UK on 13 November 2026 [S5]. These matter only to customers who have not disabled the Legacy API. No other campaign-specific IOCs have been published.

## How to use this pack

1. Confirm every on-premises N-central server is running Hotfix 4 (build 2026.4.1.40) or later [S3]. If it is on HF2 (build 2026.4.1.26) or earlier, treat it as potentially compromised [S2].
2. Confirm the Legacy API is disabled on every N-central server [S5][S6]. The exploit requires the Legacy API to be on [S6].
3. Upgrade all Agents and Probes to the same build as the server, even if a previous hotfix was applied [S3].
4. Check for XMRig binaries and mining pool connections on N-central servers and managed endpoints using the KQL and SPL queries below [S1][S2].
5. Review the IOCs published by N-able in incident 202613 for download addresses and outbound connections [S5].

## Data sources and tables

| File | Data source | Requirement |
|---|---|---|
| rule-xmrig-binary-deployed.yml | Sysmon EventCode 11 (FileCreate) or EDR file_event telemetry | Windows endpoints with file creation monitoring enabled |
| rule-ncentral-agent-probe-version-check.yml | Sysmon EventCode 1 (ProcessCreate) or EDR process telemetry | Windows endpoints running N-central Agent or Probe |
| query.kql | Microsoft Defender DeviceFileEvents, DeviceNetworkEvents, DeviceProcessEvents | Defender for Endpoint or Sentinel with these tables populated |
| query.spl | Splunk XmlWinEventLog:Microsoft-Windows-Sysmon/Operational, stream:dns, stream:http | Sysmon forwarding and network stream collection configured |

## ATT&CK mapping

| ID | Technique | Where it shows in this pack |
|---|---|---|
| T1190 | Exploit Public-Facing Application | Context for the hunt; CVE-2026-90436 targets N-central web interface |
| T1068 | Exploitation for Privilege Escalation | Context for the hunt; chain escalates to root before deploying miner |
| T1496 | Resource Hijacking | rule-xmrig-binary-deployed.yml, KQL query 1, SPL query 1 |
| T1105 | Ingress Tool Transfer | KQL query 2, SPL query 2 (mining pool connections as proxy for tool transfer) |

## Tuning and false positives

- Security researchers analysing XMRig in a lab environment will trigger rule-xmrig-binary-deployed.yml. Exclude known analysis hosts.
- The miner is named after the victim IP address, so the filename may vary from the default. This rule covers the default name only. Consider adding high-entropy filename detection in temp directories as a supplementary check.
- rule-ncentral-agent-probe-version-check.yml is a template for a custom inventory check. Replace it with your asset management query if available. Servers intentionally left on an older build for testing should be documented as exceptions.
- Coverage gaps: the fact sheet does not provide specific log strings, file paths, process names or network patterns unique to this campaign. The Sigma rules are limited to what the fact sheet supports and cannot cover the full attack chain.
- A clean result does not prove a server was not probed.

## Triage steps

1. If a hit fires, preserve the full process tree, file artefacts and network connections on the affected host before any remediation.
2. Check whether the N-central server is running Hotfix 4 (build 2026.4.1.40) or later. If not, treat it as potentially compromised.
3. Check whether the Legacy API was enabled. If it was on, the server was exposed to the exploit chain.
4. Cross-reference any network connections against the IOCs published by N-able in incident 202613.
5. Escalate immediately if XMRig is found on a server that has not been patched to Hotfix 4.
6. If Agent2Shell code is found on a host, note that no report of it being used in attacks has been found, but investigate as a potential precursor.

## Validation notes

Sigma rules checked with sigma-cli 3.1.0 using `sigma check --fail-on-error --fail-on-issues` (0 errors, 0 issues) and converted without errors with: `sigma convert -t splunk --without-pipeline`. The query files were generated into the queries folder by `scripts/convert_queries.py`. The KQL and SPL files are hand written starting points. None of this was run against live data, a test tenant or a lab, so expect to tune it. Check every statement against the sources listed before publishing.

## Credits and licence

- Rules: Detection Rule License (DRL) 1.1. Queries and this README: MIT.
- Author: Cyber-Threat.net Hunt Lab.
