# Hunt: BTCPay Server hot wallet drains on 2.4.1 and older: confirmed exploitation, remediation and what cannot be detected

> **Status:** Experimental: untested against a live environment. Sigma checked; KQL and SPL not run against live data.

| | |
|---|---|
| **Hunt ID** | 2026-12-16-btcpay-server-hot-wallet-drain |
| **Date** | 16 December 2026 |
| **Status** | Experimental |
| **Platforms** | BTCPay Server instances (Linux); any server running BTCPay Server 2.4.1 or older; LND nodes on versions before 2.4.2 |
| **ATT&CK** | T1190 Exploit Public-Facing Application; T1078 Valid Accounts; T1552.001 Unsecured Credentials: Credentials In Files |
| **CVEs** | n/a (no CVE has been published for either issue) |
| **Files** | rule-btcpay-version-check.yml, rule-btcpay-lnd-credential-access.yml, query.kql, query.spl, README.md |

## Hypothesis

An attacker exploits a flaw in a BTCPay Server instance running version 2.4.1 or older to drain hot wallets, then reads LND credential files to steal Lightning Network funds. In telemetry this appears as a vulnerable version string in application events. It also appears as unexpected processes accessing LND credential files such as tls.key, admin.macaroon and node_id.

## Threat context

- On 2 November 2026 the BTCPay Server project confirmed thefts of Bitcoin and Litecoin from hot wallets on servers running version 2.4.1 or older [S1].
- Version 2.4.1 was released on 23 July 2026. The flaw was fixed in version 2.4.2, released on 7 August 2026 [S1].
- The project's August advisory reported that attackers stole LND credential files and funds [S1].
- One drain happened at 13:46 UTC on 1 November and the first theft report arrived at 20:56 UTC [S2].
- The project warned users on X at 22:25 UTC and asked hosting firms, including LunaNode, to take instances offline [S2].
- The latest recommended release is 2.4.7, released 29 October 2026 with further security fixes, one rated critical [S4].
- No CVE has been published for either issue. There is no entry in the CISA Known Exploited Vulnerabilities catalogue [S5].
- The project has not released technical details about the exploited flaw [S5].

The vendor confirmed exploitation [S1][S2]. This is not a theoretical risk. The thefts are reported by the BTCPay Server project. The Sigma rules and KQL/SPL queries in this pack are generic hunting patterns built from the limited observable data available. Because no CVE, log strings, file paths, process names, command lines or network patterns were published, detection coverage is narrow. The version inventory rule and the LND credential file access rule are the detections supported by the facts available.

**IOCs:** No IP addresses, domains, hashes, file paths, process names, command lines or network patterns were published by any source. The project listed one Bitcoin and one Litecoin destination address in its post, but those are not detection indicators.

## How to use this pack

1. Check your BTCPay Server version at the bottom of any page after you log in [S7]. If you are on 2.4.1 or older, treat the server as compromised [S1].
2. Create a new wallet with a new seed on a trusted device and sweep any hot-wallet funds into it immediately [S6]. Do not wait for the server to be rebuilt.
3. Take the old server offline. Keep its logs and transaction records for investigation [S6]. Do not restore the whole old server onto a new machine.
4. Build a fresh virtual machine with the latest release 2.4.7 [S5]. From a trusted device, replace every credential the old server could reach, including hosting, SSH, application, API and Lightning keys [S6].
5. If you use LND on any version before 2.4.2, check the node for payments, channel closures or peers you do not recognise [S6]. Going forward, keep only working funds in a hot wallet and hold the rest in a wallet whose keys stay off the server [S6].
6. Run rule-btcpay-version-check.yml to inventory servers still reporting a vulnerable version.
7. Run rule-btcpay-lnd-credential-access.yml to detect unexpected processes reading LND credential files.
8. Use the KQL and SPL queries to triage exposure across your environment. Replace index=* and table/field names with your actual values.

## Data sources and tables

| File | Data source | Requirement |
|---|---|---|
| rule-btcpay-version-check.yml | Custom log source: btcpay_server web events | Application version field available in event data. A custom Sigma parser or translation is required for this product name. |
| rule-btcpay-lnd-credential-access.yml | Linux file_event (auditd or equivalent) | File access events for LND directory paths |
| KQL Query 1 (version inventory) | AppEvents | BTCPay Server application events with version field |
| KQL Query 2 (T1552.001) | DeviceFileEvents | File events with folder path and initiating process name. Requires a Defender for Endpoint licence and sensor deployment. |
| KQL Query 3 (T1190) | AppEvents | BTCPay Server application events with version and timestamp |
| SPL Query 1 (version inventory) | index=* sourcetype=btcpay_server | Replace index and sourcetype with your values |
| SPL Query 2 (T1552.001) | index=* sourcetype=auditd | Replace index and sourcetype with your values. The sourcetype may differ in your environment (for example linux_audit). |
| SPL Query 3 (T1190) | index=* sourcetype=btcpay_server | Replace index and sourcetype with your values |

## ATT&CK mapping

| ID | Technique | Where it shows in this pack |
|---|---|---|
| T1190 | Exploit Public-Facing Application | KQL Query 3 and SPL Query 3: daily event volume on vulnerable servers as a triage aid |
| T1078 | Valid Accounts | Remediation step 4: replace every credential the old server could reach |
| T1552.001 | Unsecured Credentials: Credentials In Files | rule-btcpay-lnd-credential-access.yml, KQL Query 2, SPL Query 2: unexpected processes reading LND credential files |

## Tuning and false positives

- The version inventory rule reads the version string from the application itself. The version string may be stale or absent if the application has not reported recently or the log source is misconfigured.
- The LND credential file access rule will fire on backup scripts, monitoring agents or administrative tools that legitimately read LND files. Baseline your environment and exclude known paths and processes.
- Coverage is limited because no CVE, log strings, file paths, process names, command lines or network patterns were published. The two rules cover version inventory and LND credential file access only.
- Expected volume: low. The version inventory rule fires once per vulnerable server. The LND credential rule fires only when a non-LND process reads credential files.

## Triage steps

These steps restate the remediation actions from the 'How to use this pack' section in the order a hunter should follow them during an active incident.

1. Confirm the BTCPay Server version reported in the hit. If it is 2.4.1 or older, treat the server as compromised.
2. Preserve the server's logs and transaction records before taking it offline.
3. Check whether LND is running on a version before 2.4.2. If so, review the node for payments, channel closures or peers you do not recognise.
4. From a trusted device, create a new wallet with a new seed and sweep any hot-wallet funds into it immediately.
5. Replace every credential the old server could reach, including hosting, SSH, application, API and Lightning keys.
6. Build a fresh virtual machine with the latest release 2.4.7. Do not restore the whole old server onto it.

## Validation notes

Sigma rules checked with sigma-cli 3.1.0 using `sigma check --fail-on-error --fail-on-issues` (0 errors, 0 issues) and converted without errors with: `sigma convert -t splunk --without-pipeline`. The query files were generated into the queries folder by `scripts/convert_queries.py`. The KQL and SPL files are hand written starting points. None of this was run against live data, a test tenant or a lab, so expect to tune it. Check every statement against the sources listed before publishing.

## Credits and licence

- Rules: Detection Rule License (DRL) 1.1. Queries and this README: MIT.
- Author: Cyber-Threat.net Hunt Lab.
