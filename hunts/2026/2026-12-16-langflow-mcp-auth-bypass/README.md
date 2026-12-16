# Hunt: Langflow CVE-2026-93680 and CVE-2026-110186 (authentication bypass and unauthenticated RCE via MCP endpoint): MCP path probing, auto-login misconfiguration and post-exploitation checks

> **Status:** Experimental: untested against a live environment. Sigma checked; KQL and SPL not run against live data.

| | |
|---|---|
| **Hunt ID** | 2026-12-16-langflow-mcp-auth-bypass |
| **Date** | 16 December 2026 |
| **Status** | Experimental |
| **Platforms** | Linux and Docker hosting Langflow; reverse proxy or web server access logs; container runtime logs; Microsoft Sentinel or Splunk |
| **ATT&CK** | T1190 Exploit Public-Facing Application; T1078.001 Valid Accounts: Default Accounts; T1059.004 Unix Shell; T1552.001 Unsecured Credentials: Credentials In Files |
| **CVEs** | CVE-2026-93680, CVE-2026-110186, CVE-2026-110193, CVE-2026-110192 |
| **Files** | rule-langflow-mcp-unauthenticated-access.yml, rule-langflow-auto-login-enabled.yml, rule-langflow-shell-spawned-by-langflow.yml, query.kql, query.spl, sources.md, README.md |

## Hypothesis

Although no exploitation has been reported, an attacker may probe a Langflow instance for the MCP endpoint at /api/v1/mcp/ without authenticating. They may exploit CVE-2026-93680 to bypass login or CVE-2026-110186 to achieve remote code execution through MCP tool listing. In telemetry this appears as unexpected HTTP requests to the MCP path from unknown source addresses, followed by shell or discovery commands spawned by the Langflow process. If auto-login is misconfigured, every visitor is signed in as the superuser, widening the attack surface.

## Threat context

- IBM published a security bulletin on 28 October 2026 listing four Langflow flaws [S1].
- CVE-2026-93680 is an authentication bypass (CWE-287), CVSS 3.1 score 9.8 Critical; IBM calls it an incomplete fix of the auto-login control [S1].
- CVE-2026-110186 is remote code execution without a login through Model Context Protocol (MCP) tool listing (CWE-94), CVSS 3.1 score 9.8 Critical [S1].
- CVE-2026-110193 allows a low-privileged user to make the built-in assistant run system commands (CWE-94), CVSS 8.8 High [S1].
- CVE-2026-110192 allows a signed-in user to read API keys set by the operator (CWE-522), CVSS 6.5 Medium [S1].
- Langflow OSS versions 1.0.0 to 1.12.8 are affected. The fix is version 1.13.0, released 22 October 2026 [S2].
- A public Metasploit module for CVE-2026-93680 was merged on 8 October 2026. It connects to the Langflow MCP endpoint without a login and collects MCP data [S3].
- None of the four flaws is in the CISA Known Exploited Vulnerabilities catalogue as of 3 November 2026. Six earlier Langflow flaws are in KEV, the first added in May 2025 [S4].

The Metasploit module and the CVE details are reported by named sources (IBM, CVE records, Metasploit project). The detection patterns in this pack are generic hunting heuristics built from those reported facts. Attackers can change request shapes, user agents or timing, so these rules should be tuned to your environment.

**IOCs:** No specific malicious request payloads, bytes, hashes or IP addresses were published as of 3 November 2026. Detection relies on URL path patterns and process behaviour rather than content signatures.

## How to use this pack

1. Inventory every host running Langflow and check the version. If it is 1.12.8 or older, upgrade to 1.13.0 immediately. For Python, run `pip install --upgrade "langflow==1.13.0"`. For Docker, use `langflowai/langflow:1.13.0`. Back up the database, secret key and uploaded files first, as IBM advises [S5].
2. Check that LANGFLOW_AUTO_LOGIN is set to false in the environment and in any .env files. An explicit override to true still wins even on 1.13.0 [S2][S6].
3. Verify that Langflow is not exposed directly to the internet. Place it behind a reverse proxy that requires authentication [S6].
4. Run rule-langflow-mcp-unauthenticated-access against web server or reverse proxy logs to find requests to /api/v1/mcp/ from unknown addresses [S7].
5. Run rule-langflow-auto-login-enabled as a periodic compliance check to confirm no environment has LANGFLOW_AUTO_LOGIN=true [S2][S6].
6. Run rule-langflow-shell-spawned-by-langflow on endpoint telemetry for unexpected child processes spawned by the Langflow binary.
7. Run query.kql or query.spl in your SIEM to identify all sources that have accessed the MCP endpoint and review them.
8. Rotate all API keys and model provider credentials stored in Langflow, as CVE-2026-110192 can expose them even after patching [S6].

## Data sources and tables

| File | Data source | Requirement |
|---|---|---|
| rule-langflow-mcp-unauthenticated-access.yml | Web server or reverse proxy access logs | URI field available; known admin IP ranges defined for allow listing |
| rule-langflow-auto-login-enabled.yml | Langflow application configuration or environment variable audit | Access to environment variables or .env files on Langflow hosts |
| rule-langflow-shell-spawned-by-langflow.yml | Endpoint process creation telemetry (Linux) | Parent-child process relationship captured; process name field available |
| query.kql | Microsoft Sentinel AppRequests and DeviceProcessEvents tables | Langflow logs ingested into AppRequests; endpoint telemetry in DeviceProcessEvents |
| query.spl | Splunk access_combined and linux_audit sourcetypes | Web logs and audit logs indexed with standard field names; requires the Splunk Add-on for Linux to be installed for linux_audit sourcetype |

=== rule-langflow-mcp-unauthenticated-access.yml ===
title: Langflow MCP Endpoint Access from Unknown Source
id: a3f7c1e2-8b4d-4f6a-9c5e-2d7a1b3e4f80
status: experimental
description: |
    Detects requests to the Langflow MCP endpoint from source addresses not on the known admin allow list. The Metasploit module for CVE-2026-93680 connects to the Langflow MCP endpoint without a login and collects MCP data. Requests to /api/v1/mcp/ from unrecognised addresses may indicate probing or exploitation. Licence: DRL 1.1.
references:
    - https://github.com/rapid7/metasploit-framework/pull/21942
    - https://www.cve.org/CVERecord?id=CVE-2026-93680
author: Cyber-Threat.net Hunt Lab
date: 2026-12-16
tags:
    - attack.initial-access
    - attack.t1190
    - cve.2026-93680
    - cve.2026-110186
    - detection.emerging-threats
logsource:
    category: webserver
detection:
    selection_uri:
        uri|contains: '/api/v1/mcp/'
    selection_known_src:
        src_ip|cidr:
            - '10.0.0.0/8'
            - '192.168.0.0/16'
    condition: selection_uri and not selection_known_src
falsepositives:
    - Legitimate MCP tool integrations from known partners. Baseline your MCP traffic and add trusted sources to the allow list.
    - The selection_known_src block uses placeholder CIDR ranges. Replace with your organisation's actual admin IP ranges or integrate with your asset inventory.
level: medium

=== rule-langflow-auto-login-enabled.yml ===
title: Langflow Auto-Login Configuration Set to True
id: b7e2d4f9-1a3c-4b8e-a6d5-9f0c2e4a7b13
status: experimental
description: |
    Detects the presence of LANGFLOW_AUTO_LOGIN=true in Langflow configuration or environment. Even on patched 1.13.0, an explicit LANGFLOW_AUTO_LOGIN=true override causes the editor to sign every visitor in as the superuser. This configuration should never be present in production. Licence: DRL 1.1.
references:
    - https://www.cve.org/CVERecord?id=CVE-2026-93680
    - https://docs.langflow.org/api-keys-and-authentication
author: Cyber-Threat.net Hunt Lab
date: 2026-12-16
tags:
    - attack.initial-access
    - attack.t1190
    - cve.2026-93680
    - cve.2026-110186
    - detection.emerging-threats
logsource:
    product: linux
    category: process_creation
detection:
    selection:
        CommandLine|contains: 'LANGFLOW_AUTO_LOGIN=true'
    condition: selection
falsepositives:
    - Development or testing environments that intentionally use auto-login. Exclude by host or environment tag.
    - This rule requires a custom logsource mapping for Langflow configuration or environment variable auditing. Map to your configuration management or environment variable collection pipeline.
level: high

=== rule-langflow-shell-spawned-by-langflow.yml ===
title: Langflow Process Spawns Shell or Discovery Command
id: c9a1b3d5-7e2f-4a6c-8d4e-1f5b7c9a2e36
status: experimental
description: |
    Detects when the Langflow process spawns a shell or common discovery command. CVE-2026-110186 allows remote code execution without a login through MCP tool listing. A compromised Langflow instance spawning shells is a strong indicator of exploitation. Licence: DRL 1.1.
references:
    - https://www.cve.org/CVERecord?id=CVE-2026-110186
    - https://github.com/rapid7/metasploit-framework/pull/21942
author: Cyber-Threat.net Hunt Lab
date: 2026-12-16
tags:
    - attack.execution
    - attack.t1059.004
    - attack.initial-access
    - attack.t1190
    - cve.2026-93680
    - cve.2026-110186
    - detection.emerging-threats
logsource:
    category: process_creation
    product: linux
detection:
    selection_parent:
        ParentImage|endswith: '/langflow'
    selection_child:
        Image|endswith:
            - '/bin/sh'
            - '/bin/bash'
            - '/usr/bin/whoami'
            - '/usr/bin/id'
            - '/usr/bin/uname'
            - '/bin/cat'
            - '/usr/bin/find'
    condition: selection_parent and selection_child
falsepositives:
    - Legitimate workflow automation that shells out. Baseline your Langflow workflows and exclude known command patterns.
level: high

=== query.kql ===
// Cyber-Threat.net Hunt Lab, 16 December 2026. MIT licence.
// Langflow CVE-2026-93680 and CVE-2026-110186 (authentication bypass and unauthenticated RCE via MCP endpoint): MCP path probing, auto-login misconfiguration and post-exploitation checks. Experimental: untested against a live tenant.

// ATT&CK Technique: T1190 - Exploit Public-Facing Application
// Query 1: Count MCP endpoint requests by source IP to identify high-volume probing
AppRequests
| where TimeGenerated > ago(30d)
| where RequestUri contains "/api/v1/mcp/"
| summarize Requests=count() by CallerIpAddress, bin(TimeGenerated, 10m)
| order by Requests desc

// ATT&CK Technique: T1190 - Exploit Public-Facing Application
// Query 2: MCP endpoint requests from addresses outside trusted admin ranges
// Replace the placeholder IP list below with your organisation's trusted admin IPs.
let known_admin_ips = dynamic(["10.0.0.1","10.0.0.2"]);
AppRequests
| where TimeGenerated > ago(30d)
| where RequestUri contains "/api/v1/mcp/"
| where CallerIpAddress !in (known_admin_ips)
| project TimeGenerated, CallerIpAddress, RequestUri, HttpMethod

// ATT&CK Technique: T1059.004 - Unix Shell
// Query 3: Shell or discovery commands spawned by the Langflow process
DeviceProcessEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName has_suffix "langflow"
| where FileName in~ ("/bin/sh", "/bin/bash", "/usr/bin/whoami", "/usr/bin/id", "/usr/bin/uname", "/bin/cat", "/usr/bin/find")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine

// ATT&CK Technique: T1190 - Exploit Public-Facing Application
// Query 4: Exposure summary of all sources that accessed the MCP endpoint
AppRequests
| where TimeGenerated > ago(30d)
| where RequestUri contains "/api/v1/mcp/"
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), TotalRequests=count() by CallerIpAddress

## ATT&CK mapping

| ID | Technique | Where it shows in this pack |
|---|---|---|
| T1190 | Exploit Public-Facing Application | rule-langflow-mcp-unauthenticated-access.yml; KQL queries 1, 2, 4; SPL query 1 |
| T1078.001 | Valid Accounts: Default Accounts | rule-langflow-auto-login-enabled.yml (detects auto-login misconfiguration that grants superuser access to every visitor) |
| T1059.004 | Unix Shell | rule-langflow-shell-spawned-by-langflow.yml; KQL query 3; SPL query 3 |
| T1552.001 | Unsecured Credentials: Credentials In Files | Step 8 in How to use this pack (rotate API keys exposed by CVE-2026-110192) |

## Tuning and false positives

- Legitimate MCP tool integrations from known partners may trigger rule-langflow-mcp-unauthenticated-access. Baseline your MCP traffic and add trusted sources to the allow list.
- Development or testing environments that intentionally use auto-login will trigger rule-langflow-auto-login-enabled. Exclude by host or environment tag.
- Legitimate workflow automation that shells out from Langflow will trigger rule-langflow-shell-spawned-by-langflow. Baseline your Langflow workflows and exclude known command patterns.
- No threshold is published for MCP endpoint request volume. Treat high counts from unknown addresses as a lead, not a confirmed attack.
- Coverage gap: the fact sheet does not provide specific malicious payload bytes or hashes, so detection relies on URL path patterns and process behaviour rather than content signatures.

## Triage steps

1. Confirm the Langflow version on the affected host. If it is 1.12.8 or older, treat the hit as high priority and begin remediation immediately.
2. Check whether LANGFLOW_AUTO_LOGIN is set to true in the environment or any .env file. If so, set it to false and restart the service.
3. Preserve web server logs, container runtime logs and endpoint process telemetry for the time window of the hit before making changes.
4. Review all API keys and model provider credentials stored in Langflow. Rotate any that may have been exposed, especially if CVE-2026-110192 applies.
5. Check whether Langflow is exposed directly to the internet. If so, place it behind a reverse proxy that requires authentication.
6. Escalate to incident response if you find shell processes spawned by Langflow from unknown sources, or if MCP endpoint requests correlate with other suspicious activity.

## Validation notes

Sigma rules checked with sigma-cli 3.1.0 using `sigma check --fail-on-error --fail-on-issues` (0 errors, 0 issues) and converted without errors with: `sigma convert -t splunk --without-pipeline`. The query files were generated into the queries folder by `scripts/convert_queries.py`. The KQL and SPL files are hand written starting points. None of this was run against live data, a test tenant or a lab, so expect to tune it. Check every statement against the sources listed before publishing.

## Credits and licence

- Rules: Detection Rule License (DRL) 1.1. Queries and this README: MIT.
- Author: Cyber-Threat.net Hunt Lab.
