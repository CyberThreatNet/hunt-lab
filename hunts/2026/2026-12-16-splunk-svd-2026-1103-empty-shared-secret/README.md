# Hunt: Splunk Enterprise SVD-2026-1103 (CVE-2026-76536 and CVE-2026-76535): empty shared secret authentication bypass on Cluster Configuration and RapidDiag REST APIs

> **Status:** Experimental: untested against a live environment. Sigma checked; KQL and SPL not run against live data.

| | |
|---|---|
| **Hunt ID** | 2026-12-16-splunk-svd-2026-1103-empty-shared-secret |
| **Date** | 16 December 2026 |
| **Status** | Experimental |
| **Platforms** | Splunk Enterprise (standalone and clustered); splunkd access logs; Splunk Enterprise server.conf; Microsoft Sentinel or any SIEM ingesting Splunk internal logs |
| **ATT&CK** | T1190 Exploit Public-Facing Application; T1078.001 Valid Accounts: Default Accounts; T1552.001 Unsecured Credentials: Credentials In Files |
| **CVEs** | CVE-2026-76536, CVE-2026-76535 |
| **Files** | rule-splunk-empty-pass4symmkey-config.yml, rule-splunk-unauthenticated-rest-cluster-config.yml, rule-splunk-unauthenticated-rest-rapid-diag.yml, rule-splunk-clustering-settings-changed.yml, query.kql, query.spl, sources.md, README.md |

## Hypothesis

An attacker could send unauthenticated requests to the Splunk Enterprise Cluster Configuration or RapidDiag REST API endpoints using an empty shared secret to bypass authentication. In telemetry this appears as unauthenticated HTTP requests to cluster configuration or RapidDiag paths in splunkd access logs, and as server.conf files with an empty or missing pass4SymmKey value in configuration audit logs.

## Threat context

- Splunk advisory SVD-2026-1103 lists 38 CVEs affecting Splunk Enterprise, including 2 Critical, 13 High, and 23 Medium severity issues [S1].
- CVE-2026-76536 (CVSS 9.4 Critical) allows an unauthenticated user to read and modify clustering configuration through the cluster configuration REST API when an empty clustering shared secret is accepted on a standalone instance [S2].
- CVE-2026-76535 (CVSS 9.1 Critical) allows an unauthenticated user to run arbitrary SPL searches through RapidDiag task collection when an empty shared secret is accepted [S3].
- As of 23 November 2026, neither CVE is in the CISA KEV catalogue [S4].
- No source reports exploitation in the wild or a public proof of concept for either CVE [S4].
- No finder is credited for either CVE [S4].

The authentication bypass behaviours described in CVE-2026-76536 and CVE-2026-76535 are reported by Splunk in advisory SVD-2026-1103 and by NVD. The detection rules in this pack are generic hunting patterns derived from the advisory and NVD data. Exact REST endpoint paths are not published in the advisory, so the Sigma rules use path patterns that must be tuned to each environment.

**IOCs:** No indicators of compromise were published for either CVE.

## How to use this pack

1. Inventory every Splunk Enterprise instance, including standalone ones, and compare versions against the fix table: 10.6.1, 10.4.5, 10.2.9, 10.0.12, 9.4.17 or higher [S1].
2. On each instance check etc/system/local/server.conf for an empty or missing pass4SymmKey, especially under the [clustering] stanza on standalone instances [S1].
3. If a weak or empty pass4SymmKey is found, set a strong unique value of at least 12 characters in the [clustering] stanza and restart Splunk Enterprise [S1]. For RapidDiag, set pass4SymmKey to a non-empty value on every node and restart [S3].
4. Review splunkd access logs for unauthenticated requests to cluster configuration and RapidDiag REST endpoints, and for unexpected clustering settings changes [S1].
5. Limit network access to the splunkd management REST interface to trusted admin hosts only [S1].
6. Run rule-splunk-empty-pass4symmkey-config.yml to identify instances with an empty or missing pass4SymmKey.
7. Run rule-splunk-unauthenticated-rest-cluster-config.yml and rule-splunk-unauthenticated-rest-rapid-diag.yml to detect unauthenticated requests to the affected REST APIs.
8. Run rule-splunk-clustering-settings-changed.yml to detect unexpected clustering configuration changes by non-admin users.

## Data sources and tables

| File | Data source | Requirement |
|---|---|---|
| rule-splunk-empty-pass4symmkey-config.yml | Configuration audit logs | Splunk Enterprise configuration audit collection enabled; server.conf file path and config key/value fields available |
| rule-splunk-unauthenticated-rest-cluster-config.yml | splunkd access logs | splunkd access log collection enabled; fields: log_source, auth_status, uri_path, http_method |
| rule-splunk-unauthenticated-rest-rapid-diag.yml | splunkd access logs | splunkd access log collection enabled; fields: log_source, auth_status, uri_path |
| rule-splunk-clustering-settings-changed.yml | splunkd access logs | splunkd access log collection enabled; fields: log_source, uri_path, http_method, user |
| query.kql | SplunkdAccessLog, SplunkConfigAudit | Microsoft Sentinel or Splunk Cloud with tables SplunkdAccessLog and SplunkConfigAudit ingested |
| query.spl | splunkd_access, splunk_config_audit | Splunk Enterprise with sourcetypes splunkd_access and splunk_config_audit available |

## ATT&CK mapping

| ID | Technique | Where it shows in this pack |
|---|---|---|
| T1190 | Exploit Public-Facing Application | rule-splunk-unauthenticated-rest-cluster-config.yml, rule-splunk-unauthenticated-rest-rapid-diag.yml, rule-splunk-clustering-settings-changed.yml, query.kql queries 1/2/4, query.spl queries 1/2/4 |
| T1078.001 | Valid Accounts: Default Accounts | rule-splunk-unauthenticated-rest-cluster-config.yml, rule-splunk-unauthenticated-rest-rapid-diag.yml |
| T1552.001 | Unsecured Credentials: Credentials In Files | rule-splunk-empty-pass4symmkey-config.yml, query.kql query 3, query.spl query 3 |

## Tuning and false positives

- The rules already filter on auth_status=unauthenticated. Legitimate unauthenticated health-check probes or monitoring tools hitting cluster or RapidDiag endpoints may still trigger alerts. Tune the path patterns and exclusion lists to your environment.
- Legitimate cluster configuration changes by authorised administrators will trigger rule-splunk-clustering-settings-changed.yml. Maintain an exclusion list of known administrative users such as admin and known_cluster_manager.
- The custom logsource rules assume splunkd access logs and configuration audit logs are being collected. If these are not available the detections cannot run.
- Exact REST endpoint paths are not published in the advisory. The path patterns in the Sigma rules must be tuned to your environment.
- A clean result does not prove a server was not probed.

## Triage steps

1. Confirm the affected Splunk Enterprise instance version and compare against the fix table: 10.6.1, 10.4.5, 10.2.9, 10.0.12, 9.4.17 or higher [S1].
2. Check etc/system/local/server.conf for an empty or missing pass4SymmKey value, especially under the [clustering] stanza [S1].
3. Review splunkd access logs for the source IP, URI path, and HTTP method associated with the alert [S1].
4. If a weak or empty pass4SymmKey is found, set a strong unique value of at least 12 characters and restart Splunk Enterprise [S1][S3].
5. Escalate if unauthenticated requests to cluster configuration or RapidDiag endpoints are observed from an untrusted source.
6. Limit network access to the splunkd management REST interface to trusted admin hosts only [S1].

## Validation notes

Sigma rules checked with sigma-cli 3.1.0 using `sigma check --fail-on-error --fail-on-issues` (0 errors, 0 issues) and converted without errors with: `sigma convert -t splunk --without-pipeline`. The query files were generated into the queries folder by `scripts/convert_queries.py`. The KQL and SPL files are hand written starting points. None of this was run against live data, a test tenant or a lab, so expect to tune it. Check every statement against the sources listed before publishing.

## Credits and licence

- Rules: Detection Rule License (DRL) 1.1. Queries and this README: MIT.
- Author: Cyber-Threat.net Hunt Lab.
