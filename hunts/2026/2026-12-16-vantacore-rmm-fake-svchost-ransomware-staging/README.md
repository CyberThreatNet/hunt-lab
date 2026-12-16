# Hunt: VantaCore ransomware staging: Tactical RMM and MeshAgent, fake svchost service, RDP enablement and reverse SSH tunnel

> **Status:** Experimental: untested against a live environment. Sigma checked; KQL and SPL not run against live data.

| | |
|---|---|
| **Hunt ID** | 2026-12-16-vantacore-rmm-fake-svchost-ransomware-staging |
| **Date** | 16 December 2026 |
| **Status** | Experimental |
| **Platforms** | Windows endpoints and servers (process, registry, service and file telemetry); proxy, DNS and firewall logs; Microsoft Defender XDR; Sentinel; Splunk |
| **ATT&CK** | T1105 Ingress Tool Transfer; T1219 Remote Access Tools; T1543.003 Create or Modify System Process: Windows Service; T1036.004 Masquerade Task or Service; T1021.001 Remote Services: Remote Desktop Protocol; T1572 Protocol Tunneling; T1136.002 Create Account: Domain Account; T1482 Domain Trust Discovery |
| **CVEs** | CVE-2026-16232 and CVE-2021-26855 (reported initial access routes; this pack has no rules for them) |
| **Files** | rule-vantacore-fake-svchost-service-install.yml, rule-vantacore-crm-exe-download.yml, rule-rdp-enabled-via-registry.yml, rule-ssh-reverse-tunnel-from-windows.yml, rule-nltest-trusted-domains-dclist.yml, rule-vantacore-rat-loader-file-artifacts.yml, query.kql, query.spl, sources.md, README.md |

## Hypothesis

After gaining access through an exposed edge application, a ransomware actor deploys remote management tools (Tactical RMM agent crm.exe and MeshAgent) downloaded via PowerShell or certutil, installs a fake service named "Windows svchost" backed by a loader called winhostsvc.exe, enables RDP through the fDenyTSConnections registry value, and opens a reverse SSH tunnel from the compromised host. In telemetry this presents as Event ID 7045 service installs with disguised names, PowerShell or certutil downloads referencing crm.exe, registry writes setting fDenyTSConnections to zero, ssh.exe invocations with the -R flag, and nltest queries for domain trust and domain controller enumeration.

## Threat context

- Kaspersky reports that VantaCore is believed to be a rebrand of the earlier Thor group and has targeted organisations in Russia and Belarus, including branches in Kazakhstan, since June 2026 [S1].
- Initial access in observed cases used exploitation of internet-facing applications, including CVE-2026-16232 (Check Point Security Management) and a Microsoft Exchange server vulnerable to CVE-2021-26855 (medium confidence ProxyLogon) with a web shell named fd.aspx [S1].
- Post-exploitation tooling includes the Tactical RMM agent component crm.exe (downloaded with PowerShell or certutil), MeshAgent for remote desktop and file management, and the VantaCoreRAT loader winhostsvc.exe which installs a process-hollowing backdoor and a fake svchost service [S1].
- The group enabled RDP by setting the registry value HKLM\System\ControlSet001\Control\Terminal Server\fDenyTSConnections to 0 and built a reverse SSH tunnel over RDP to an external server [S1].
- Kaspersky lists infrastructure at four Moldovan hosting providers, including seven IP addresses and two domains with subdomains [S1].
- CVE-2026-16232 has been in CISA KEV since 22 July 2026; CVE-2021-26855 since 3 November 2021 [S2].

The use of Tactical RMM, MeshAgent, RDP enablement via registry, reverse SSH tunnelling and nltest enumeration are REPORTED by Kaspersky as observed in VantaCore operations. However, these techniques are shared with many ransomware groups. The detection logic in this pack targets GENERIC hunting patterns that could apply to any actor using remote management tools or the specific VantaCore loader filenames.

**IOCs:** The seven IP addresses (194.180.191.70, 188.214.144.147, 194.180.191.17, 82.25.203.173, 94.158.245.25, 80.96.59.64, 143.246.222.64) and two domains (edgecenter-cdn.net, ycloud-cdn.com) with their subdomains come from Kaspersky [S1]. File hashes are listed in Kaspersky's report but are not repeated in this pack.

## How to use this pack

1. Inventory approved remote management tools across your estate. Flag any Tactical RMM or MeshAgent installation that is not accounted for in your change management records.
2. Review your exposed attack surface. Identify internet-facing applications running versions prior to the fixes for CVE-2026-16232 and CVE-2021-26855, or that have unpatched web shells such as fd.aspx.
3. Run rule-vantacore-fake-svchost-service-install.yml to detect service installs with ServiceName svchost, DisplayName Windows svchost, or ImagePath ending in winhostsvc.exe.
4. Run rule-vantacore-crm-exe-download.yml to catch PowerShell or certutil commands downloading a file named crm.exe.
5. Run rule-rdp-enabled-via-registry.yml to find registry writes setting fDenyTSConnections to 0, which enables RDP.
6. Run rule-ssh-reverse-tunnel-from-windows.yml to identify ssh.exe invocations with the -R or -R: flag, indicating a reverse port forward.
7. Run rule-nltest-trusted-domains-dclist.yml to detect nltest queries for /trusted_domains or /dclist, which map domain trust relationships.
8. Run rule-vantacore-rat-loader-file-artifacts.yml to find files named winhostsvc.exe or C:\agent_debug.log created by the VantaCoreRAT loader.
9. Sweep proxy, DNS and firewall logs for the seven IPs and two domains listed in the KQL Query 5 and SPL searches.
10. For ESXi hosts, review them separately using the techniques described in the source report. This pack covers Windows only.
11. If a hit occurs: isolate the host, preserve memory and disk for forensic analysis, assume domain credentials are exposed, and check for newly created domain accounts.

## Data sources and tables

| File | Data source | Requirement |
|---|---|---|
| rule-vantacore-fake-svchost-service-install.yml | Windows System event log | EventID 7045 (service installed) |
| rule-vantacore-crm-exe-download.yml | Sysmon or Windows process creation logs | Process creation events with command line |
| rule-rdp-enabled-via-registry.yml | Sysmon or Windows registry telemetry | Registry value set events |
| rule-ssh-reverse-tunnel-from-windows.yml | Sysmon or Windows process creation logs | Process creation events with command line |
| rule-nltest-trusted-domains-dclist.yml | Sysmon or Windows process creation logs | Process creation events with command line |
| rule-vantacore-rat-loader-file-artifacts.yml | Sysmon or Windows file creation events | File creation events |
| query.kql | Microsoft Defender XDR | Advanced hunting enabled, DeviceProcessEvents, DeviceEvents, DeviceRegistryEvents, DeviceNetworkEvents tables |
| query.spl | Splunk | Sysmon or Windows logs ingested, field names adjusted to your schema |

## ATT&CK mapping

| ID | Technique | Where it shows in this pack |
|---|---|---|
| T1105 | Ingress Tool Transfer | Rule B, KQL Query 1, SPL searches for PowerShell and certutil downloads of crm.exe |
| T1219 | Remote Access Tools | Context for rules detecting Tactical RMM and MeshAgent deployment |
| T1543.003 | Create or Modify System Process: Windows Service | Rule A, Rule F, KQL Query 2, SPL searches for service installs and file artifacts |
| T1036.004 | Masquerade Task or Service | Rule A (service named svchost with DisplayName Windows svchost) |
| T1021.001 | Remote Services: Remote Desktop Protocol | Rule C, KQL Query 3, SPL searches for fDenyTSConnections registry writes |
| T1572 | Protocol Tunneling | Rule D, KQL Query 4, SPL searches for ssh.exe with -R flag |
| T1136.002 | Create Account: Domain Account | Context in triage steps, not directly detected in this pack |
| T1482 | Domain Trust Discovery | Rule E, SPL searches for nltest queries |

## Tuning and false positives

- Rule A (fake svchost service): The real svchost.exe is not installed as a service named svchost. False positives are not known. Expected volume: none unless an attacker is staging.
- Rule B (crm.exe download): A file named crm.exe could be downloaded from a legitimate customer relationship management product. Check the source URL and hash. Expected volume: low, depends on your use of CRM software.
- Rule C (RDP via registry): Administrators, build processes, imaging scripts and group policy may set fDenyTSConnections. Expected volume: medium to high in environments with frequent endpoint provisioning.
- Rule D (reverse SSH tunnel): Developers and administrators using reverse port forwards will trigger this. Rare on servers. Expected volume: low to medium depending on SSH usage.
- Rule E (nltest enumeration): Administrators, domain join scripts and health checks run nltest. Use with other signals only. Expected volume: low.
- Rule F (RAT loader artifacts): File names winhostsvc.exe and agent_debug.log may change across campaigns. Expected volume: none unless a loader variant is present.
- Coverage gap: this pack does not detect the initial access through Check Point or Exchange, nor the ESXi locker. Those require separate hunts.

## Triage steps

1. Verify the hit. For Rule A, check whether the service install is from a known change ticket or an unknown process. For Rule B, check whether crm.exe came from an approved software distribution point.
2. Preserve evidence. Capture memory, disk image and relevant event logs before isolation if possible. If isolation is faster, isolate first, then preserve.
3. Check for lateral movement. Review domain account creation in the past 30 days. Check for new domain trusts or newly discovered domain controllers.
4. Review network connections. For hits involving KQL Query 5 or SPL searches, check firewall and proxy logs for other connections to the same IPs or domains.
5. Escalate to incident response if multiple rules fire on the same host, if a service named svchost or a file named winhostsvc.exe is found, or if domain accounts were recently created.
6. Do not restart or reimage the host until forensic analysis is complete. Assume credentials are compromised.

## Validation notes

Sigma rules checked with sigma-cli 3.1.0 using `sigma check --fail-on-error --fail-on-issues` (0 errors, 0 issues) and converted without errors with: `sigma convert -t splunk -p splunk_windows`. The query files were generated into the queries folder by `scripts/convert_queries.py`. The KQL and SPL files are hand written starting points. None of this was run against live data, a test tenant or a lab, so expect to tune it. The primary source is a Russian-language page. Check whether an English version has been published before the editor finalises the links.

## Credits and licence

- Rules: Detection Rule License (DRL) 1.1. Queries and this README: MIT.
- Author: Cyber-Threat.net Hunt Lab.
