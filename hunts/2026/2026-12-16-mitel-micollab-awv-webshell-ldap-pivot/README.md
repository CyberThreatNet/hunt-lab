# Hunt: Mitel MiCollab AWV zero-days (MISA-2026-0012): web shell, LDAP credential pivot and actor infrastructure

> **Status:** Experimental: untested against a live environment. Sigma checked; KQL and SPL not run against live data.

| | |
|---|---|
| **Hunt ID** | 2026-12-16-mitel-micollab-awv-webshell-ldap-pivot |
| **Date** | 16 December 2026 |
| **Status** | Experimental |
| **Platforms** | MiCollab and MiVoice Border Gateway web or reverse proxy logs; proxy, DNS and firewall logs; Linux file events where available; Windows domain controller authentication logs; Microsoft Sentinel; Splunk |
| **ATT&CK** | T1190 Exploit Public-Facing Application; T1505.003 Server Software Component: Web Shell; T1078.002 Valid Accounts: Domain Accounts; T1558.003 Steal or Forge Kerberos Tickets: Kerberoasting; T1567 Exfiltration Over Web Service; T1070 Indicator Removal |
| **CVEs** | CVE-2026-133275, CVE-2026-133303, CVE-2026-133311, CVE-2026-133323, CVE-2026-133324 |
| **Files** | rule-micollab-awv-cgi-post-then-pictures-webshell.yml, rule-micollab-actor-infrastructure-proxy.yml, rule-micollab-actor-tooling-files-tmp.yml, query.kql, query.spl, sources.md, README.md |

## Hypothesis

An attacker exploits one or more of the five MiCollab AWV flaws to upload a web shell under /pictures/, runs commands through the web shell (the curl/8.14.1 user agent was seen, as a supporting indicator only) and escalates to root on the MiCollab server. The actor harvests directory credentials from the LDAP connector configuration, performs Kerberoasting and exfiltrates data over HTTPS to actor-controlled infrastructure. In telemetry this appears as POST requests to /awcuser/cgi-bin/ from unfamiliar sources followed by access to /pictures/ paths, then outbound connections to known actor IPs and domains from the MiCollab host.

## Threat context

- Mitel published advisory MISA-2026-0012 on 16 November 2026 (revision 2.0 on 24 November) describing five flaws in the AWV component, all exploitable by an unauthenticated attacker [S1].
- CISA added all five CVEs to the KEV catalogue on 25 November 2026, with due dates of 28 November (four CVEs) and 9 December (CVE-2026-133311) [S2].
- Accenture APEX Labs assessed with high confidence that a threat actor exploited the flaws before the advisory was published, based on web shell activity at one victim before 23:00 UTC on 15 November 2026 [S3].
- SecurityWeek reported on 4 December 2026 that Mitel confirmed exploitation in the wild [S4].
- The advisory text did not describe exploitation in the wild; SecurityWeek is a secondary source for this claim.

The exploitation timeline, web shell paths, tooling filenames, actor infrastructure IPs and domains are all reported by Accenture APEX Labs [S3]. The five CVEs and their CVSS scores are reported by Mitel [S1]. The KEV additions and due dates are reported by CISA [S2]. All Sigma rules, KQL queries and SPL searches in this pack target specific indicators and behaviour patterns published by those sources, not generic hunting heuristics.

**IOCs:** IPs 204.76.203.204 and 204.76.203.216, domain 204-76-203-204.sslip.io, domain freeware-peter-desktop-parker.trycloudflare.com, URL paths /bkup/ and /bkdl/ on the actor server, TLS certificate SHA-256 df2184dda5ca97d0c8589640ac1eb9392dfab8cc990f51949099ce757f47397f, and web shell path pattern /pictures/*/shell.asp or shell.jsp all come from Accenture APEX Labs [S3]. Filenames roast*.py, mkccache.py, testcreds.py, testcreds2.py, relay_one.exp, relay.py, *_batch_*.tgz and t.cgi in a database server web root come from Accenture APEX Labs [S3]. Network behaviour indicators (MiCollab servers calling api.ipify.org, ifconfig.me, *.trycloudflare.com, or downloading JDBC drivers from repo1.maven.org) come from Accenture APEX Labs [S3].

## How to use this pack

1. Confirm patch status: verify that MiCollab is running 10.3 (10.3.0.18) or later and that the patch from knowledge base article KB000129195 has been applied [S1]. Restrict external access to the AWV component if not already done.
2. Look back to at least 6 November 2026 in upstream proxy, WAF, DNS and firewall logs. Local logs on the MiCollab server may have been edited [S3].
3. Run rule-micollab-awv-cgi-post-then-pictures-webshell.yml and KQL queries 1 and 2 to detect web shell requests and POST activity to /awcuser/cgi-bin/ from unfamiliar sources.
4. Run rule-micollab-actor-infrastructure-proxy.yml and KQL query 3 across proxy, DNS and firewall data to detect connections to known actor infrastructure.
5. Run rule-micollab-actor-tooling-files-tmp.yml to detect actor tooling files in /tmp on MiCollab hosts.
6. Check the directory account used by the MiCollab LDAP connector: run KQL query 4 to list its logons from any address other than the MiCollab servers, and rotate the account [S3].
7. Kerberoasting and credential testing from the MiCollab server are reported by Accenture [S3]. This pack has no rule for them beyond the tooling file names, so review domain controller ticket requests from the MiCollab server yourself, and treat exposed AD credentials as compromised.
8. Preserve disk images before cleaning [S3].

## Data sources and tables

| File | Data source | Requirement |
|---|---|---|
| rule-micollab-awv-cgi-post-then-pictures-webshell.yml | MiCollab web server logs | CommonSecurityLog or equivalent web logs with cs-uri-stem and cs-user-agent fields |
| rule-micollab-actor-infrastructure-proxy.yml | Proxy logs | Proxy logs with cs-host, cs-uri-stem and cs-method fields |
| rule-micollab-actor-tooling-files-tmp.yml | Linux file events | Linux file event monitoring with TargetFilename field (e.g. Sysmon, auditd) |
| query.kql | Microsoft Sentinel | CommonSecurityLog, DnsEvents, SecurityEvent tables |
| query.spl | Splunk | Proxy, DNS and Windows Security Event Log indexes |

## ATT&CK mapping

| ID | Technique | Where it shows in this pack |
|---|---|---|
| T1190 | Exploit Public-Facing Application | KQL query 1, rule-micollab-awv-cgi-post-then-pictures-webshell.yml |
| T1505.003 | Server Software Component: Web Shell | KQL query 1, rule-micollab-awv-cgi-post-then-pictures-webshell.yml |
| T1078.002 | Valid Accounts: Domain Accounts | KQL query 4 (LDAP connector account logon anomalies) |
| T1558.003 | Steal or Forge Kerberos Tickets: Kerberoasting | rule-micollab-actor-tooling-files-tmp.yml (roast*.py, mkccache.py files in /tmp) |
| T1567 | Exfiltration Over Web Service | rule-micollab-actor-infrastructure-proxy.yml, KQL query 3 (PUT requests to /bkup/ paths, connections to actor IPs and domains) |
| T1070 | Indicator Removal | Contextual: APEX Labs reported web shell requests filtered out of web server, error and admin logs at one victim |

## Tuning and false positives

- rule-micollab-awv-cgi-post-then-pictures-webshell.yml: no known false positives for shell.asp or shell.jsp under /pictures/. Legitimate automation using curl 8.14.1 may access other /pictures/ paths; review the rule logic to exclude known internal scanners.
- rule-micollab-actor-infrastructure-proxy.yml: the PUT method to /bkup/ path selection alone is weak. Many organisations use PUT for backups. Combine this with the source host being a MiCollab server before escalating. The IPs and domains are specific to this actor; no false positives expected if the host is a MiCollab server.
- rule-micollab-actor-tooling-files-tmp.yml: scripts with the same names are possible in unrelated contexts (e.g. testcreds.py in a developer sandbox). Expected volume is very low on production MiCollab servers.
- Tuning values: the LDAP connector account query needs two values before it runs. In KQL, fill the micollab_ips list and replace REPLACE_WITH_LDAP_CONNECTOR_ACCOUNT. In SPL, replace REPLACE_WITH_LDAP_CONNECTOR_ACCOUNT and replace_with_micollab_ips. As shipped, the query matches nothing useful.
- KQL query 1 first part (POST to /awcuser/cgi-bin/) is broad. The actor's exact endpoints were not published. Use the count-by-day query (KQL query 2) to identify unfamiliar source IPs rather than alerting on every POST.
- Coverage gaps: this pack does not detect all MiCollab AWV exploitation variants. The five CVEs may have additional exploitation patterns not yet observed. The actor's exact vulnerable endpoints were not published.

## Triage steps

1. Confirm the source IP is external and not a known MiCollab integration partner or monitoring system.
2. Check whether the MiCollab server is running a version affected by the five CVEs (10.3 or earlier before the KB000129195 patch).
3. Look for files under /pictures/ on the MiCollab server and review web server logs for POST requests to /awcuser/cgi-bin/ from the same source IP.
4. Preserve disk images of the MiCollab server and any related systems (backup server, database server) before taking remediation action [S3].
5. If a web shell is found, isolate the MiCollab server from the network, reset all credentials stored in MiCollab configuration (especially LDAP connector credentials), and rotate the LDAP connector account.
6. Escalate to incident response if the LDAP connector account has been used from an unfamiliar IP, if Kerberoasting activity is observed, or if files matching the tooling filenames are found in /tmp.

## Validation notes

Sigma rules checked with sigma-cli 3.1.0 using `sigma check --fail-on-error --fail-on-issues` (0 errors, 0 issues) and converted without errors with: `sigma convert -t splunk --without-pipeline`. The query files were generated into the queries folder by `scripts/convert_queries.py`. The KQL and SPL files are hand written starting points. None of this was run against live data, a test tenant or a lab, so expect to tune it. The advisory text gives no endpoint names for the flaws, so the AWV CGI query is broad by design. Indicator dates come from the Accenture report.

## Credits and licence

- Rules: Detection Rule License (DRL) 1.1. Queries and this README: MIT.
- Author: Cyber-Threat.net Hunt Lab.
