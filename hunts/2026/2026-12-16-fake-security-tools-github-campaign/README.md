# Hunt: Fake security tools on GitHub campaign: PowerShell loader retrieval, suspicious files under ProgramData and correlation with build processes

> **Status:** Experimental: untested against a live environment. Sigma checked; KQL and SPL not run against live data.

| | |
|---|---|
| **Hunt ID** | 2026-12-16-fake-security-tools-github-campaign |
| **Date** | 16 December 2026 |
| **Status** | Experimental |
| **Platforms** | Windows endpoints; Microsoft Defender for Endpoint, Sysmon or Windows process and file events; Microsoft Sentinel; Splunk; DNS and proxy logs |
| **ATT&CK** | T1195.002 Supply Chain Compromise: Compromise Software Supply Chain; T1059.001 Windows Command Shell via PowerShell; T1564.003 Hidden Content via Whitespace; T1562.001 Impair Deficiencies: Disable or Modify Tools (antivirus exclusion tampering) |
| **CVEs** | n/a |
| **Files** | rule-powershell-loader-retrieval.yml, rule-programdata-photos-microsoft-exe.yml, rule-defender-exclusion-added.yml, query.kql, query.spl, sources.md, README.md |

## Hypothesis

An attacker publishes malicious repositories on GitHub that pose as security scanning, testing or log-analysis tools. When a developer builds or runs the project, PowerShell retrieves a loader named Microsoft.exe, which delivered AsyncRAT backdoors and an information stealer. The attacker may also add antivirus exclusions to weaken endpoint protection. In telemetry, this appears as unexpected PowerShell activity correlated with build processes, new files under C:\ProgramData\Windows.Microsoft.Photos, and Defender exclusion changes from PowerShell or cmd.exe.

## Threat context

- Doctor Web reports a malware campaign using malicious GitHub repositories posing as scanning automation, security testing and log-analysis tools. More than 2,000 infected PCs were found across the campaign [S1].
- Malicious code was found in Visual Studio project (.csproj) and solution user-options (.suo) files, and in Python and Go source files. Some projects used pre-build events so building the project could run the payload before the expected program was ready [S2].
- The chain used PowerShell to retrieve a loader named Microsoft.exe. Doctor Web identifies it as Trojan.Loader.3261. It delivered AsyncRAT backdoors, clipboard-address theft and an information stealer targeting browser data, VPN settings and developer or remote-access configuration files [S3].
- The report describes attempts to weaken security tools, add antivirus exclusions and interfere with recovery [S4].
- Doctor Web lists indicators: muckanthropic[.]com, muckduck[.]duckdns[.]org, muckcoding[.]com, muckdeveloper[.]com and 130[.]12[.]182[.]172 [S5].
- There is no product CVE or universal patch for this campaign. Antivirus updates help but do not replace provenance checks, project review and endpoint investigation [S6].

The campaign-specific behaviours (malicious repositories, PowerShell loader retrieval, Defender exclusion tampering, files under ProgramData\Windows.Microsoft.Photos) are REPORTED by Doctor Web. The generic hunting patterns in this pack (correlating PowerShell with build processes, checking for whitespace-hidden code, searching for exclusion additions) apply broadly beyond this campaign. The more than 2,000 infected PCs figure is not a count of compromised security teams [S1]. The report describes attempts to weaken security tools but this is not proof that every repository or infection used every technique [S4].

**IOCs:** All indicators listed above come from Doctor Web [S5]. Historical matches need context. These indicators do not establish attribution, and filenames or legitimate hosting services are not suitable blanket blocks.

## How to use this pack

1. Identify Windows analysis and development machines where staff recently downloaded, opened or built unfamiliar security projects, especially experimental scanners, scanning automation, security testing or log-analysis tools [S1][S6].
2. Review project files as text before opening them in an IDE. Check pre-build events and unexpected script execution. Inspect long lines and whitespace-hidden code [S6].
3. Search existing DNS, proxy and endpoint records for the campaign indicators: muckanthropic[.]com, muckduck[.]duckdns[.]org, muckcoding[.]com, muckdeveloper[.]com and 130[.]12[.]182[.]172. Do not visit the destinations [S5].
4. Run the Sigma rules and KQL/SPL queries on endpoint telemetry to correlate unexpected PowerShell activity with IDE or build processes [S6]. Check for new Defender exclusions and unusual files under C:\ProgramData\Windows.Microsoft.Photos [S6].
5. Any hit: preserve the download source, commit identifier and relevant endpoint logs before remediation. If evidence supports compromise, isolate the affected endpoint through your normal response process [S6].

## Data sources and tables

| File | Data source | Requirement |
|---|---|---|
| rule-powershell-loader-retrieval.yml | Sysmon EventCode 1 (process creation) or Defender for Endpoint DeviceProcessEvents | Windows endpoints with process creation logging enabled |
| rule-programdata-photos-microsoft-exe.yml | Sysmon EventCode 11 (file creation) or Defender for Endpoint DeviceFileEvents | Windows endpoints with file creation logging enabled |
| rule-defender-exclusion-added.yml | Sysmon EventCode 1 (process creation) or Defender for Endpoint DeviceProcessEvents | Windows endpoints with process creation logging enabled |
| query.kql | Microsoft Sentinel / Defender for Endpoint tables: DeviceProcessEvents, DeviceFileEvents, DeviceNetworkEvents | Sentinel workspace connected to Defender for Endpoint |
| query.spl | Splunk: sourcetype=XmlWinEventLog:Microsoft-Windows-Sysmon/Operational, sourcetype=dns, sourcetype=proxy | Sysmon, DNS and proxy logs ingested into Splunk |

## ATT&CK mapping

| ID | Technique | Where it shows in this pack |
|---|---|---|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Context: malicious GitHub repositories posing as security tools. Sigma Rule B. KQL query 2. SPL query 2. |
| T1059.001 | Windows Command Shell via PowerShell | Sigma Rule A. KQL query 1. SPL query 1. |
| T1564.003 | Hidden Content via Whitespace | Context: whitespace-hidden code in source files. How to use step 2. |
| T1562.001 | Impair Deficiencies: Disable or Modify Tools (antivirus exclusion tampering) | Sigma Rule C. KQL query 3. SPL query 3. |

## Tuning and false positives

- Legitimate software update processes may reference Microsoft.exe in a different context. Baseline and exclude known software distribution paths before escalating Rule A hits.
- Legitimate Microsoft photo-related processes may use C:\ProgramData\Windows.Microsoft.Photos. Correlate with other indicators before escalating Rule B hits.
- IT administrators may add Defender exclusions for legitimate software. Verify Rule C hits against change management records.
- The correlation query (KQL query 5) uses a 30 minute window as a starting point. Tune this to your environment. The join uses DeviceName (hostname) only; unrelated processes on the same device will correlate. Add AccountName or InitiatingProcessFileName to the join key to reduce false correlations.
- SPL query 4 uses generic sourcetypes (sourcetype="dns", sourcetype="proxy"). These vary by environment; replace with your own DNS and proxy sourcetypes.
- Coverage gaps: this pack does not cover non-Windows platforms, repositories not hosted on GitHub, or campaign variants that do not use the listed indicators.

## Triage steps

1. Preserve the download source, commit identifier and relevant endpoint logs before any remediation.
2. Check whether the PowerShell activity correlates with a known build process or an unfamiliar project.
3. Search for the listed indicators (muckanthropic[.]com, muckduck[.]duckdns[.]org, muckcoding[.]com, muckdeveloper[.]com, 130[.]12[.]182[.]172) in DNS, proxy and endpoint history.
4. If evidence supports compromise, isolate the affected endpoint through your normal response process.
5. Review project files as text before opening them in an IDE. Check pre-build events and unexpected script execution [S6].
6. Review project files as text before opening them in an IDE. Check pre-build events and whitespace-hidden code.

## Validation notes

Sigma rules checked with sigma-cli 3.1.0 using `sigma check --fail-on-error --fail-on-issues` (0 errors, 0 issues) and converted without errors with: `sigma convert -t splunk --without-pipeline`. The query files were generated into the queries folder by `scripts/convert_queries.py`. The KQL and SPL files are hand written starting points. None of this was run against live data, a test tenant or a lab, so expect to tune it. Check every statement against the sources listed before publishing.

## Credits and licence

- Rules: Detection Rule License (DRL) 1.1. Queries and this README: MIT.
- Author: Cyber-Threat.net Hunt Lab.
