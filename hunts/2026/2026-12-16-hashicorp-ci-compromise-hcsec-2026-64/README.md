# Hunt: HashiCorp CI compromise (HCSEC-2026-64): indicator sweep, unpinned upgrades and the bot-branch CI pattern

> **Status:** Experimental: untested against a live environment. Sigma checked; KQL and SPL not run against live data.

| | |
|---|---|
| **Hunt ID** | 2026-12-16-hashicorp-ci-compromise-hcsec-2026-64 |
| **Date** | 16 December 2026 |
| **Status** | Experimental |
| **Platforms** | Developer and CI hosts (Windows, Linux), proxy and DNS logs, GitHub audit log; Microsoft Defender XDR; Sentinel; Splunk |
| **ATT&CK** | T1195.002 Supply Chain Compromise: Compromise Software Supply Chain; T1552.004 Unsecured Credentials: Private Keys (signing and CI credentials, reported); T1078.004 Valid Accounts: Cloud Accounts (compromised bot accounts, reported); T1071.001 Application Layer Protocol: Web Protocols (published indicator domains) |
| **CVEs** | n/a |
| **Files** | rule-hashicorp-ioc-domains-proxy.yml, rule-hashicorp-ioc-ip-connections.yml, rule-terraform-init-upgrade-in-ci.yml, query.kql, query.spl, sources.md, README.md |

## Hypothesis

An attacker with access to a trusted CI automation identity pushes a branch that triggers a workflow which reads secrets, then uses those credentials to tamper with software supply chains or exfiltrate signing and distribution tokens. In telemetry this appears as unexpected outbound connections to attacker infrastructure from CI hosts, automated tooling running upgrade flags in pipelines, and lock file changes in CI environments during a period when the vendor has restricted new releases.

## Threat context

- 5 Dec 2026: HashiCorp identified malicious CI activity and contained it [S1].
- 7 Dec 2026: bulletin published, new releases restricted as a precaution [S1].
- 8 Dec 2026: Aikido researchers reported two compromised automation accounts pushed probe branches into HashiCorp GitHub repositories, triggering workflows that read stored secrets. Credential theft was reported in at least six repositories, including Vault, Packer, the developer portal, and the AWS, Google Cloud and Azure providers (secondary, via CyberScoop) [S2].
- 9 Dec 2026: unauthorised access found in HCP Terraform and the service suspended. Self-managed products not impacted [S1].
- 11 Dec 2026: a small subset of HCP Terraform customers were impacted and notified directly. HCP Terraform stayed suspended during hardening [S1].
- 14 Dec 2026: HashiCorp preparing restoration. Customers will have to re-enable operations for their tenant [S1].
- 15 Dec 2026: HCP Terraform fully restored. Auto-apply has been turned off on all runs and workspaces. Customers must log in and re-enable auto approve at their discretion [S1]. HashiCorp rotated HCP Terraform cloud access, service-to-service credentials, source control credentials and internal cryptography keys. Network segmentation and trust policies were changed. Hosting and deployment infrastructure was rebuilt. All bots were removed from the HashiCorp GitHub organisation [S1]. Signing key investigation complete: no evidence keys were compromised or exfiltrated. Release-signing review from 4 to 12 December found no unauthorised successful signing [S1]. Repository review found no evidence any published release was compromised. Integrity of published Vault, Terraform, Packer, Boundary, Consul, Nomad, Vagrant, Terraform providers, Vault plugins, container images and distribution packages verified as authentic. Third-party, community and partner providers are out of scope [S1].

The 8 December recommended precautions (review logs for the IOCs, pin with lock files, use official channels, temporarily avoid automated upgrades) have not been withdrawn in the bulletin text [S1].

What is REPORTED: HashiCorp and Aikido report that two compromised bot accounts were used to push branches into HashiCorp repositories, steal credentials from at least six repositories, and that some credentials were exposed in publicly accessible GitHub logs. What is GENERIC: the technique of a trusted automation identity pushing a branch that triggers a workflow which reads secrets is a pattern any organisation using GitHub Actions or similar CI can hunt for, regardless of whether it is HashiCorp specifically.

HashiCorp published three IPs (154.192.25.245, 32.197.127.15, 84.75.40.249) and two domains (euploading.com, app.lhr.life) [S1]. CyberScoop notes that euploading.com, 154.192.25.245 and 84.75.40.249 are not in the Aikido report, and the bulletin gives no detail on their role [S2].

## How to use this pack

1. Note the scope: this pack targets HashiCorp CI compromise indicators. It does not cover third-party, community or partner provider supply chains, which HashiCorp has stated are out of scope [S1].
2. Sweep the five indicators (154.192.25.245, 32.197.127.15, 84.75.40.249, euploading.com, app.lhr.life) in proxy, DNS, firewall and endpoint logs going back to 4 December 2026.
3. Inventory all `terraform init -upgrade` and `packer init -upgrade` calls in CI pipelines. Check for lock file changes in recent commits. Pin dependencies and pause automated upgrades while HashiCorp's precaution stands [S1][S4].
4. Run a generic GitHub audit log review across your organisation for bot accounts creating branches or triggering workflow runs that read secrets. This applies to any organisation using GitHub Actions, not just HashiCorp repositories.
5. Run `rule-hashicorp-ioc-domains-proxy.yml` and `rule-hashicorp-ioc-ip-connections.yml` against your DNS and firewall telemetry. Run `rule-terraform-init-upgrade-in-ci.yml` to flag unpinned or recently upgraded module versions.
6. On any hit, rotate all reachable CI and cloud credentials immediately. Cross-check lock files against the Terraform Registry to confirm whether the resolved versions are genuine.
7. If you are an HCP Terraform Standard or Premium Tier customer, pull audit trails via the Audit trails API back to 26 November 2026 before the extended retention window ends on 28 December 2026. Review all runs, token changes and variable changes in that window for signs of unauthorised activity [S1].
8. Re-enable auto-apply workspace by workspace only after reviewing pending runs for each workspace. Do not bulk re-enable across the organisation without this review. This is our advice, not HashiCorp's; the bulletin leaves timing to each customer [S1].

## Data sources and tables

| File | Data source | Requirement |
|------|-------------|-------------|
| rule-hashicorp-ioc-domains-proxy.yml | Proxy logs | Proxy or DNS logs with cs-host field |
| rule-hashicorp-ioc-ip-connections.yml | Windows network connection logs | Windows endpoint with DestinationIp field |
| rule-terraform-init-upgrade-in-ci.yml | Linux process creation logs | Linux endpoint with process creation auditing enabled |
| query.kql | Microsoft Defender XDR | Defender XDR advanced hunting enabled on endpoints |
| query.spl | Splunk | Splunk index access with process, network and DNS data |

## ATT&CK mapping

| ID | Technique | Where it shows in this pack |
|----|-----------|----------------------------|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | rule-terraform-init-upgrade-in-ci.yml finds CI jobs upgrading HashiCorp tooling; query.kql Query 2 and query.spl search 2 detect terraform and packer init -upgrade commands |
| T1552.004 | Unsecured Credentials: Private Keys (signing and CI credentials, reported) | Context for the hunt; credential theft reported in six repositories [S2] |
| T1078.004 | Valid Accounts: Cloud Accounts (compromised bot accounts, reported) | Context for the hunt; two compromised automation accounts reported [S2] |
| T1071.001 | Application Layer Protocol: Web Protocols (published indicator domains) | rule-hashicorp-ioc-domains-proxy.yml detects connections to euploading.com and app.lhr.life; query.kql Query 1 and query.spl search 1 sweep for all five indicators |

## Tuning and false positives

- app.lhr.life is a tunnelling service domain that HashiCorp lists as an indicator; developers using that service for legitimate testing would also match.
- euploading.com should have no legitimate use known to the source; the source gives no detail on its role.
- Shared hosting addresses may be reused for the three published IPs; the bulletin gives no detail on their role; check the date of the connection against 5 December 2026.
- rule-terraform-init-upgrade-in-ci.yml will fire on routine developer upgrades and is expected in many pipelines; use it to build an inventory, not as an alert.
- Coverage gap: CI runners without Defender need the proxy rule for indicator detection.
- HashiCorp and Aikido sources disagree on which indicators appear in the research; some indicators are shared infrastructure.

- The terraform and packer rule matches any command line containing init and -upgrade, so it also fires for -upgrade=false and for wrapper scripts that call the tools. Check the full command line.
- The network connection rule needs Windows endpoint telemetry (Sysmon event 3 or similar). Linux and macOS runners are not covered by it, so use the proxy rule and your firewall logs for them.

## Triage steps

1. Preserve the host or CI runner logs, workflow run history, and any lock files that changed during the timeframe of the hit.
2. Check whether the connection or process occurred before or after 5 December 2026, when HashiCorp identified the activity.
3. Verify whether the affected CI system has access to signing keys or distribution tokens; HashiCorp says the Signore1 signing key was not shown to be compromised or exfiltrated [S1].
4. Rotate any credentials reachable from the affected host or workflow immediately.
5. Check provider lock files against the Terraform Registry to confirm no unauthorised provider versions were pulled.
6. Escalate if the hit involves a production CI system with access to signing infrastructure or if multiple indicators hit from the same host.

## Validation notes
Sigma rules checked with sigma-cli 3.1.0 using `sigma check --fail-on-error --fail-on-issues` (0 errors, 0 issues) and converted without errors with: `sigma convert -t splunk --without-pipeline`. The query files were generated into the queries folder by `scripts/convert_queries.py`. The KQL and SPL files are hand written starting points. None of this was run against live data, a test tenant or a lab, so expect to tune it. Indicators are taken from the sources listed, which disagree on some entries. See the notes above and check each against the primary source before blocking.

## Credits and licence
- Rules: Detection Rule License (DRL) 1.1. Queries and this README: MIT.
- Author: Cyber-Threat.net Hunt Lab.
