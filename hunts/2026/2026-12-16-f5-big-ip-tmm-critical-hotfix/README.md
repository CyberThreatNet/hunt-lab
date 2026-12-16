# Hunt: F5 BIG-IP six critical TMM buffer overflow CVEs (CVE-2026-116953, CVE-2026-120285, CVE-2026-120292, CVE-2026-120722, CVE-2026-121805, CVE-2026-123637): inventory, hotfix deployment and TMM restart monitoring

> **Status:** Experimental: untested against a live environment. Sigma checked; KQL and SPL not run against live data.

| | |
|---|---|
| **Hunt ID** | 2026-12-16-f5-big-ip-tmm-critical-hotfix |
| **Date** | 16 December 2026 |
| **Status** | Experimental |
| **Platforms** | F5 BIG-IP branches 21.x, 17.5.x, 17.1.x (see affected versions in [S4]); F5 BIG-IP Next for Kubernetes; F5 BIG-IP Next CNF; F5 iControl REST API for inventory queries; F5 system logs (LTM, APM); SIEM or log aggregator ingesting F5 BIG-IP logs |
| **ATT&CK** | T1190 Exploit Public-Facing Application |
| **CVEs** | CVE-2026-116953, CVE-2026-120285, CVE-2026-120292, CVE-2026-120722, CVE-2026-121805, CVE-2026-123637 |
| **Files** | rule-bigip-tmm-restart.yml, rule-bigip-tmm-restart-burst.yml, query.kql, query.spl, sources.md, README.md |

## Hypothesis

A remote, unauthenticated attacker sends crafted requests to a BIG-IP virtual server that triggers a stack-based buffer overflow in the Traffic Management Microkernel (TMM), causing TMM to terminate and potentially allowing remote code execution [S1]. In telemetry this may appear as unexpected TMM restart events in LTM logs, though no published log field names or strings specific to exploitation of these CVEs were available as of 22 November 2026.

## Threat context

- On 18 November 2026, F5 published six critical security advisories and released out-of-band engineering hotfixes the same day [S1].
- All six flaws are stack-based buffer overflows (CWE-121) in the TMM. Undisclosed requests can cause TMM to terminate and may lead to remote code execution [S1].
- CVSS 3.1 score is 9.8 Critical. CVSS 4.0 score is 9.3 Critical. Network vector, low complexity, no privileges required, no user interaction [S3].
- CISA SSVC assessment on each NVD record: exploitation none, automatable yes, technical impact total [S3].
- None of the six CVEs are in the CISA Known Exploited Vulnerabilities catalogue (catalogVersion 2026.11.20, checked 22 November 2026) [S6].
- No credible public report of exploitation in the wild or a public proof of concept was found as of 22 November 2026 [S6].
- CVE-2026-126822 (SAML, High) and CVE-2026-125274 (iControl SOAP, High) are separate issues and should not be merged with this pack [S7].

The TMM restart detection rules and queries in this pack are a GENERIC hunting pattern. No published log field names, log strings, process names, file paths, registry keys, command lines or network patterns specific to exploitation of these CVEs were available as of 22 November 2026. The Sigma rules use generic TMM restart keywords as a baseline and must be tuned to your environment's actual log format.

**IOCs:** No indicators of compromise were published for these CVEs as of 22 November 2026.

## How to use this pack

1. Find every BIG-IP and BIG-IP Next system and its version. Use the iControl REST API or your configuration management database to inventory all systems [S4].
2. Check each system against the affected version list. BIG-IP 21.x 21.1.0, 17.5.x 17.5.0 and later, 17.1.x 17.1.0 and later, BIG-IP Next for Kubernetes 2.4.x, 2.3.x, 2.2.x are affected [S4]. Systems on 16.1.x or 15.1.x have no listed fix; plan an upgrade to a supported branch [S4]. Note that F5 does not evaluate versions past End of Technical Support, so the absence of a listed fix is not proof of safety.
3. For each affected system, check virtual servers for iRules that use GENERICMESSAGE::route, PSC::ip_address, MR::message route, DNS::scrape or PEM::subscriber, and for APM per-request policies with the Client Information and Endpoint Security agents [S2]. A system without the specific configuration is not exposed to that CVE [S1].
4. Install the F5 engineering hotfix for your branch from MyF5 (login needed). The hotfixes are ENG and EHF builds, not a scheduled maintenance release [S5]. Check your K article for any mitigation guidance [S5].
5. Review the Sigma rules rule-bigip-tmm-restart.yml and rule-bigip-tmm-restart-burst.yml. These detect unexpected TMM restarts using generic keywords. Tune them to your environment's actual log format before deployment.
6. Run the KQL queries in query.kql against your SIEM to baseline normal TMM restart patterns and identify bursts of multiple restarts in short periods.
7. Run the SPL searches in query.spl against your Splunk instance to perform the same detection. Note that query 3 has no SPL equivalent; consult F5 documentation for iControl REST API inventory methods.
8. For any TMM restart hit, check whether the system is patched to the hotfix versions listed in [S4]. If unpatched, escalate immediately. If patched, investigate for other causes such as configuration changes or maintenance windows.

## Data sources and tables

| File | Data source | Requirement |
|---|---|---|
| rule-bigip-tmm-restart.yml | F5 BIG-IP LTM logs | SIEM or log aggregator ingesting F5 BIG-IP logs with TMM restart events |
| rule-bigip-tmm-restart-burst.yml | F5 BIG-IP LTM logs | SIEM or log aggregator ingesting F5 BIG-IP logs with TMM restart events |
| query.kql | BigIP_LTM_Logs, BigIP_System_Status | Microsoft Sentinel or SIEM ingesting F5 BIG-IP logs |
| query.spl | bigip_ltm sourcetype | Splunk instance ingesting F5 BIG-IP LTM logs |

## ATT&CK mapping

| ID | Technique | Where it shows in this pack |
|---|---|---|
| T1190 | Exploit Public-Facing Application | All Sigma rules and KQL/SPL queries detect TMM restarts that may indicate exploitation attempts against F5 BIG-IP systems |

## Tuning and false positives

- Planned maintenance windows will generate TMM restart events. Baseline your restart patterns and exclude known maintenance windows.
- Configuration changes and software upgrades cause TMM restarts. Correlate with change management records.
- System-wide configuration reloads and high availability failover events may trigger the burst detection rule. Exclude these events if they are expected.
- The generic TMM restart keywords in the Sigma rules may not match your environment's actual log format. Review your F5 log samples and adjust the keywords accordingly.
- Routine TMM process monitoring (for example health checks or watchdog restarts) could generate matching log lines. Exclude these if they are expected.
- No published indicators of compromise or specific request patterns are available for these CVEs. Detection relies on observing TMM restart behaviour, which is a generic pattern that must be tuned to your environment.

## Triage steps

1. Check whether the affected system is patched to the F5 engineering hotfix version for its branch [S4].
2. If unpatched, treat as a high-priority incident. Preserve system logs, configuration backups and network captures before applying the hotfix.
3. If patched, check change management records for recent maintenance windows, configuration changes or software upgrades that may explain the TMM restart.
4. Review virtual server configurations for iRules that use GENERICMESSAGE::route, PSC::ip_address, MR::message route, DNS::scrape or PEM::subscriber, and for APM per-request policies with the Client Information and Endpoint Security agents [S2].
5. If the system is unpatched and no benign cause is found, escalate to incident response and check F5 MyF5 for the latest advisory and hotfix guidance [S5].
6. Document the TMM restart event, the system's patch status, and any configuration changes in your incident tracking system.

## Validation notes

Sigma rules checked with sigma-cli 3.1.0 using `sigma check --fail-on-error --fail-on-issues` (0 errors, 0 issues) and converted without errors with: `sigma convert -t splunk --without-pipeline`. The query files were generated into the queries folder by `scripts/convert_queries.py`. The KQL and SPL files are hand written starting points. None of this was run against live data, a test tenant or a lab, so expect to tune it. Check every statement against the sources listed before publishing.

## Credits and licence

- Rules: Detection Rule License (DRL) 1.1. Queries and this README: MIT.
- Author: Cyber-Threat.net Hunt Lab.
