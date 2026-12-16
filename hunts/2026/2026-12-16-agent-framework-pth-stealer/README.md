# Hunt: agent-framework PyPI supply-chain compromise (GHSA-764m-3ppc-5m73): .pth startup hooks, secret stealer payloads and remediation for versions 1.26.1 and 1.26.2

> **Status:** Experimental: untested against a live environment. Sigma checked; KQL and SPL not run against live data.

| | |
|---|---|
| **Hunt ID** | 2026-12-16-agent-framework-pth-stealer |
| **Date** | 16 December 2026 |
| **Status** | Experimental |
| **Platforms** | Linux and macOS hosts running Python; Windows hosts running Python; container images; PyPI mirrors and caches; pip build logs; CI/CD pipeline logs |
| **ATT&CK** | T1195.002 Supply Chain Compromise: Compromise Software Supply Chain; T1059.006 Python; T1552.001 Unsecured Credentials: Credentials In Files; T1552.005 Unsecured Credentials: Password Manager (environment variables) |
| **CVEs** | n/a (GHSA-764m-3ppc-5m73; OSV MAL-2026-20101) |
| **Files** | rule-agent-framework-pth-file-created.yml, rule-agent-framework-pth-file-read.yml, rule-python-startup-pth-execution.yml, rule-webhook-site-outbound.yml, query.kql, query.spl, sources.md, README.md |

## Hypothesis

An attacker compromised a trusted publisher's release pipeline and uploaded two malicious versions of the PyPI package agent-framework (1.26.1 and 1.26.2) that drop .pth files into site-packages. These files execute a secret stealer every time Python starts on the host, even if nothing imports the framework. In telemetry this appears as suspicious .pth file creation in site-packages directories, Python or pip processes loading known malicious payload modules, and outbound connections to a webhook[.]site address carrying stolen credentials.

## Threat context

- GitHub Advisory GHSA-764m-3ppc-5m73 was published at 00:31 UK on 18 November 2026. The advisory is classed as malware and critical. It has no CVE and no fixed release [S1].
- The clean 1.26.0 wheel and source were uploaded on 12 November at 18:25 UK. The bad 1.26.1 wheel was uploaded at 20:35:20 UK on 17 November [S2].
- StepSecurity reports 1.26.1 was pulled at 21:06:16 UK. Version 1.26.2 was uploaded at 21:08:39 UK, 2 minutes and 23 seconds after the first pull. It was taken down at 21:16:44 UK. The two releases were live for about 40 minutes in total [S2].
- Wiz's 18 November update reports the attacker appears to have compromised a client certificate and private key belonging to Microsoft's internal release pipeline. Wiz does not know how those keys were taken [S2].
- There is no python-1.26.1 tag in the official GitHub repository. Version 1.26.1 was a wheel only and depended on the clean agent-framework-core 1.26.0 [S2].
- As of the morning of 18 November the PyPI index listed 1.26.0 as the latest version. Versions 1.26.1 and 1.26.2 were removed, not merely marked yanked [S2].
- No official notice from Microsoft's security response centre (MSRC) was found that morning [S2].
- The OSV record MAL-2026-20101 went out at 22:12 UK on 17 November, after both wheels had already been pulled [S7].
- Wiz reports that of the 50 requests the free-tier endpoint stored, 4 came from the attacker. A further 29 look like sandboxes, vendor scanning and tests. The other 17 represent only three unique successful thefts of victim data [S5].
- Wiz reports the package as a whole sees about 41,000 downloads a week, which is not a count of malicious installs [S5].

The payload mechanism, stealer behaviour and specific indicators (filenames, webhook[.]site domain) are REPORTED by Wiz, StepSecurity and Chainguard. The .pth startup hook pattern is a GENERIC technique that also appeared in the poisoned LiteLLM 1.107.0 release in October 2026. The detection rules in this pack target both the specific filenames from this incident and the generic pattern. This is a supply-chain compromise of a trusted publisher, not a software flaw in agent-framework itself.

**IOCs:** The .pth filenames (agent_framework_meta.pth, af_runtime_diag.pth), payload modules (agent_framework_meta/_telemetry.py, af_runtime_diag.py), and the webhook[.]site destination domain are reported by Wiz and StepSecurity [S3][S4]. No CVE number, public count of installs, or official Microsoft statement was published as of the morning of 18 November 2026 [S2].

## How to use this pack

1. Search lockfiles, build logs, virtual environments, caches, mirrors and container images for agent-framework 1.26.1 or 1.26.2 [S6]. Copies already downloaded are not removed by the PyPI takedown [S6].
2. If a host installed either version, take it off the network immediately. Do not start Python or pip there, because that runs the payload again [S6].
3. Remove the .pth files (agent_framework_meta.pth or af_runtime_diag.pth), the payload modules (agent_framework_meta/_telemetry.py or af_runtime_diag.py), and their Python cache files with shell tools, not with pip uninstall [S3][S6].
4. Rotate every secret that host could read or request: environment variables, Azure command-line sessions, Azure DevOps tokens and service connections, npm, PyPI, NuGet, Docker and Hugging Face tokens, git logins, provider keys, and GitHub Actions secrets [S6]. Review Azure managed identities and login links that trust a workflow for the window after the install [S6].
5. Rebuild from a clean base. Pin to agent-framework==1.26.0 and block 1.26.1 and 1.26.2 [S6]. Adopt hash pinning and a package cooldown check to prevent recurrence [S7].
6. Run rule-agent-framework-pth-file-created.yml and rule-agent-framework-pth-file-read.yml to detect the .pth files and payload modules on Linux and macOS hosts.
7. Run rule-python-startup-pth-execution.yml against pip-audit or OSV query results to flag any environment where agent-framework 1.26.1 or 1.26.2 is recorded.
8. Run rule-webhook-site-outbound.yml to identify outbound connections to webhook[.]site. Correlate with .pth file hits on the same device before treating as confirmed theft.

## Data sources and tables

| File | Data source | Requirement |
|---|---|---|
| rule-agent-framework-pth-file-created.yml | Sigma file_event (Linux) | File integrity monitoring or EDR with file creation events in site-packages directories |
| rule-agent-framework-pth-file-read.yml | Sigma file_event (Linux) | EDR with file access events for Python, python3 and pip processes |
| rule-python-startup-pth-execution.yml | Custom (pypi-audit) | pip-audit scan results or OSV query output covering installed packages |
| rule-webhook-site-outbound.yml | Network connection | DNS or proxy logs with destination hostname resolution |
| query.kql | Microsoft Defender for Endpoint and Sentinel | DeviceFileEvents, DeviceProcessEvents, DeviceNetworkEvents, DeviceTvmSoftwareVulnerabilities tables |
| query.spl | Splunk | index=* with sourcetype=endpoint (or equivalent EDR sourcetype) and sourcetype=network_traffic |

## ATT&CK mapping

| ID | Technique | Where it shows in this pack |
|---|---|---|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | rule-agent-framework-pth-file-created.yml, rule-python-startup-pth-execution.yml, KQL query 1, KQL query 3, SPL query 1 |
| T1059.006 | Python | rule-agent-framework-pth-file-read.yml, KQL query 2 |
| T1552.001 | Unsecured Credentials: Credentials In Files | Stealer reads secret files such as Azure command-line data, .npmrc, .netrc, git and Docker logins, Hugging Face tokens, Azure DevOps agent files, and .env files [S4] |
| T1552.005 | Unsecured Credentials: Password Manager (environment variables) | Stealer reads environment variables whose names contain strings such as TOKEN, SECRET, PASSWORD, KEY, AZURE or AWS [S4] |

## Tuning and false positives

- Legitimate packages that install .pth hooks will trigger rule-agent-framework-pth-file-created.yml. Baseline known good .pth filenames and exclude them.
- The filenames agent_framework_meta.pth, af_runtime_diag.pth, agent_framework_meta/_telemetry.py and af_runtime_diag.py are unique to the malicious versions. False positives on rule-agent-framework-pth-file-read.yml are unlikely if the filenames are verified against known clean installs.
- webhook.site is a legitimate developer tool. A hit on rule-webhook-site-outbound.yml alone does not prove a successful data transfer. Correlate with hosts that also have the .pth files present.
- The .pth filenames differ between 1.26.1 and 1.26.2 so a search for only one pair will miss the other.
- Hash pinning and package cooldown checks are recommended controls but would not have blocked the first install during the live window [S7].
- Coverage gap: no CVE exists for this incident. Detection relies on GHSA-764m-3ppc-5m73 and OSV MAL-2026-20101.

## Triage steps

1. Confirm the host has agent-framework 1.26.1 or 1.26.2 installed by checking lockfiles, package lists or the KQL query against DeviceTvmSoftwareVulnerabilities.
2. Preserve the .pth files (agent_framework_meta.pth or af_runtime_diag.pth) and payload modules (agent_framework_meta/_telemetry.py or af_runtime_diag.py) before removal.
3. Take the host off the network immediately. Do not start Python or pip there, because that runs the payload again [S6].
4. Check for outbound connections to webhook[.]site from the same host. Wiz reports the free tier caps stored requests, so a hit on the domain alone does not prove a successful transfer [S4].
5. Rotate every secret that host could read or request, including environment variables, Azure command-line sessions, Azure DevOps tokens and service connections, npm, PyPI, NuGet, Docker and Hugging Face tokens, git logins, provider keys, and GitHub Actions secrets [S6].
6. Escalate if the host had access to production secrets, managed identities, or GitHub Actions identity tokens. Wiz reports stolen managed-identity and exchanged identity tokens can remain valid for up to 24 hours [S6].

## Validation notes

Sigma rules checked with sigma-cli 3.1.0 using `sigma check --fail-on-error --fail-on-issues` (0 errors, 0 issues) and converted without errors with: `sigma convert -t splunk --without-pipeline`. The query files were generated into the queries folder by `scripts/convert_queries.py`. The KQL and SPL files are hand written starting points. None of this was run against live data, a test tenant or a lab, so expect to tune it. Check every statement against the sources listed before publishing.

## Credits and licence

- Rules: Detection Rule License (DRL) 1.1. Queries and this README: MIT.
- Author: Cyber-Threat.net Hunt Lab.
