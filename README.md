# Cyber-Threat.net Hunt Lab

[![Validate Sigma rules](https://github.com/CyberThreatNet/hunt-lab/actions/workflows/validate.yml/badge.svg)](https://github.com/CyberThreatNet/hunt-lab/actions/workflows/validate.yml)
[![Sigma rules: DRL 1.1](https://img.shields.io/badge/Sigma%20rules-DRL%201.1-blue)](LICENSE-DRL)
[![Queries and docs: MIT](https://img.shields.io/badge/queries%20%26%20docs-MIT-green)](LICENSE)
[![MITRE ATT&CK mapped](https://img.shields.io/badge/MITRE%20ATT%26CK-mapped-red)](https://attack.mitre.org/)
[![Hunt Lab on Cyber-Threat.net](https://img.shields.io/badge/Hunt%20Lab-cyber--threat.net-0b5394)](https://cyber-threat.net/category/hunt-lab/)
[![Hunt Lab RSS feed](https://img.shields.io/badge/RSS-Hunt%20Lab-orange)](https://cyber-threat.net/category/hunt-lab/feed/)

Free threat-hunting queries and detection rules from **Hunt Lab** at [Cyber-Threat.net](https://cyber-threat.net).

Each week's threats and CVEs become copy-ready hunts for threat hunters, SOC analysts and detection engineers. Hunts are written in **KQL** (Microsoft Sentinel and Defender XDR), **Sigma** and **Splunk SPL**, and mapped to MITRE ATT&CK. Each folder matches a "Hunt of the week" or CVE query pack entry on the site.

Read the write-ups behind each hunt on the [Hunt Lab pages at Cyber-Threat.net](https://cyber-threat.net/category/hunt-lab/), and follow new hunts with the [Hunt Lab RSS feed](https://cyber-threat.net/category/hunt-lab/feed/). For currently exploited vulnerabilities and live incidents, see the [Alert Tracker](https://cyber-threat.net/alert-tracker/) and the [Threat & Hacking Tracker](https://cyber-threat.net/tracker/). To see which MITRE ATT&CK techniques these rules cover, open the [ATT&CK coverage map](attack/README.md). Everything here is free to use under the licences below.

Repository: <https://github.com/CyberThreatNet/hunt-lab>

> **Defensive content only.** No exploit code, no proofs of concept and no step-by-step exploitation. Indicators appear only where a cited source publishes them. They are never invented. Behavioural hunts are labelled as such.

## Latest hunts

| Date | Hunt | CVE | ATT&CK | Write-up | Folder |
|---|---|---|---|---|---|
| 2027-01-01 | VMware vCenter CVE-2026-149566 (exploited): sendmail command injection, mail setting tampering and sendmail child processes | CVE-2026-149566 | T1059.004, T1078, T1071, T1136, T1053.003, T1564.006 | In review | [2027-01-01-vmware-vcenter-cve-2026-149566-sendmail-injection](hunts/2027/2027-01-01-vmware-vcenter-cve-2026-149566-sendmail-injection/) |
| 2026-12-29 | HaloPSA Halo2Shell (exploited): IIS requests, process tree and temporary API applications | CVE-2026-160777, CVE-2026-160778 | T1190, T1059.001, T1505, T1134.001 | In review | [2026-12-29-halopsa-halo2shell-exploitation](hunts/2026/2026-12-29-halopsa-halo2shell-exploitation/) |
| 2026-12-28 | Forgejo Actions CVE-2026-159194 (exploited): pull request creation and workflow runs with secrets | CVE-2026-159194 | T1190, T1078, T1552, T1059 | In review | [2026-12-28-forgejo-actions-cve-2026-159194-secret-theft](hunts/2026/2026-12-28-forgejo-actions-cve-2026-159194-secret-theft/) |
| 2026-12-11 | Microsoft IIS CVE-2026-105519 (exploited, out-of-band fix): path equivalence requests, anonymous access to protected paths and exposure check | CVE-2026-105519 | T1190 | In review | [`2026-12-11-iis-cve-2026-105519-path-equivalence-forms-auth`](hunts/2026/2026-12-11-iis-cve-2026-105519-path-equivalence-forms-auth/) |
| 2026-12-10 | Microsoft IIS and ASP.NET NemesIIS CVE-2026-142748: IIS worker process abuse, web log traces and machineKey theft | CVE-2026-142748 | T1190, T1059.003, T1505.003, T1082, T1552.001, T1552.004, T1134, T1134.001, T1068, T1564.012 | In review | [`2026-12-10-nemesiis-iis-aspnet-cve-2026-142748`](hunts/2026/2026-12-10-nemesiis-iis-aspnet-cve-2026-142748/) |
| 2026-12-03 | INC Ransom and WhiteArmor: intrusions at service providers and manufacturers | n/a (context: CVE-2026-15409, CVE-2026-15410) | T1190, T1133, T1078, T1136, T1569.002, T1036.005, T1685, T1003.003, T1074, T1560.001, T1567.002, T1537, T1530, T1213 | In review | [`2026-12-03-inc-whitearmor-service-provider-manufacturer-hunt`](hunts/2026/2026-12-03-inc-whitearmor-service-provider-manufacturer-hunt/) |
| 2026-12-01 | React2Keys: theft of env and .env secrets after React2Shell | CVE-2025-55182 | T1190, T1552.001, T1098.004 | In review | [`2026-12-01-react2keys-nodejs-env-secret-theft`](hunts/2026/2026-12-01-react2keys-nodejs-env-secret-theft/) |
| 2026-12-01 | Cacti 4HTTP2SHELL: settings_user audit (GHSA-5x85-g4vc-gq53) | None | T1190, T1078 | In review | [`2026-12-01-cacti-4http2shell-settings-audit`](hunts/2026/2026-12-01-cacti-4http2shell-settings-audit/) |
| 2026-11-22 | MONAI Label CVE-2026-133968: exposure checklist and Amazon indicators | CVE-2026-133968 | T1190 | [Article](https://cyber-threat.net/monai-label-cve-2026-133968/) | [`2026-11-22-monai-label-cve-2026-133968-exposure`](hunts/2026/2026-11-22-monai-label-cve-2026-133968-exposure/) |
| 2026-11-21 | SAP NetWeaver Enterprise Portal CVE-2025-42884: inventory and exposure checklist | CVE-2025-42884 | T1190 | [Article](https://cyber-threat.net/sap-netweaver-portal-cve-2025-42884-kev/) | [`2026-11-21-sap-netweaver-portal-cve-2025-42884-inventory`](hunts/2026/2026-11-21-sap-netweaver-portal-cve-2025-42884-inventory/) |
| 2026-11-20 | Cisco Expressway CVE-2026-76466: erlang.log nodeup and unexpected cluster or admin protocol traffic | CVE-2026-76466 | T1190, T1059.006, T1046, T1021.002, T1021.006, T1213.003 | [Article](https://cyber-threat.net/cisco-expressway-cve-2026-76466-exploited/) | [`2026-11-20-cisco-expressway-cve-2026-76466-erlang-nodeup`](hunts/2026/2026-11-20-cisco-expressway-cve-2026-76466-erlang-nodeup/) |
| 2026-11-20 | VMware vCenter CVE-2026-123890 and ARMORY CASTLE (BONESAW) | CVE-2026-123890 | T1190, T1210, T1136, T1552.004, T1606.002, T1021.004, T1548.001, T1505.003 | [Article](https://cyber-threat.net/vmware-vcenter-cve-2026-123890-armory-castle/) | [`2026-11-20-vmware-vcenter-cve-2026-123890-armory-castle`](hunts/2026/2026-11-20-vmware-vcenter-cve-2026-123890-armory-castle/) |
| 2026-11-19 | NGINX HTTP/2 CVE-2026-123007 and CVE-2026-123633: worker crashes and shell spawns | CVE-2026-123007, CVE-2026-123633 | T1190, T1499, T1059.004 | [Article](https://cyber-threat.net/nginx-http2-cve-2026-123007-123633/) | [`2026-11-19-nginx-http2-cve-2026-123007-123633`](hunts/2026/2026-11-19-nginx-http2-cve-2026-123007-123633/) |
| 2026-11-19 | LiteLLM CVE-2026-40217: guardrail sandbox escape | CVE-2026-40217 | T1190, T1078, T1059.004 | [Article](https://cyber-threat.net/cisa-kev-litellm-cve-2026-40217/) | [`2026-11-19-litellm-cve-2026-40217-guardrail-sandbox`](hunts/2026/2026-11-19-litellm-cve-2026-40217-guardrail-sandbox/) |
| 2026-11-18 | Java4Shell CVE-2026-114938: AVX-512 Base64 decoder overflow | CVE-2026-114938 | T1190, T1059.004, T1499 | [Article](https://cyber-threat.net/java4shell-cve-2026-114938/) | [`2026-11-18-java4shell-cve-2026-114938-avx512-base64`](hunts/2026/2026-11-18-java4shell-cve-2026-114938-avx512-base64/) |
| 2026-11-18 | Dokploy 0.31.1 security release and CVE-2026-129433 (member to root) | CVE-2026-129433, CVE-2026-129316, CVE-2026-129315 | T1078, T1059.004, T1053.003, T1611 | [Article](https://cyber-threat.net/dokploy-0-31-1-74-security-flaws-update/) | [`2026-11-18-dokploy-0-31-1-member-to-root`](hunts/2026/2026-11-18-dokploy-0-31-1-member-to-root/) |
| 2026-11-18 | Puppet Server CVE-2026-115731: report deserialization (KEV) | CVE-2026-115731 | T1190, T1059.004, T1552.004, T1588.004 | [Article](https://cyber-threat.net/puppet-server-cve-2026-115731-kev/) | [`2026-11-18-puppet-server-cve-2026-115731-report-rce`](hunts/2026/2026-11-18-puppet-server-cve-2026-115731-report-rce/) |
| 2026-11-17 | Optimizely Web script injection: card skimmer, wallet swapper and iOS exploit loader | — | T1195.002, T1189, T1059.007, T1027, T1056, T1539, T1113, T1565.003, T1041, T1203 | [Article](https://cyber-threat.net/optimizely-supply-chain-attack-check-scripts/) | [`2026-11-17-optimizely-web-script-injection`](hunts/2026/2026-11-17-optimizely-web-script-injection/) |
| 2026-11-17 | NoisyTCP CVE-2026-99288: Linux TCP remote crash exposure and panic check | CVE-2026-99288 | T1499.004, T1190 | [Article](https://cyber-threat.net/noisytcp-cve-2026-99288-linux-tcp-crash/) | [`2026-11-17-noisytcp-cve-2026-99288`](hunts/2026/2026-11-17-noisytcp-cve-2026-99288/) |
| 2026-11-16 | BO Team Log4Shell on vCenter and a supply-chain near miss | CVE-2021-44228 | T1190, T1021.004, T1053.003, T1105, T1003.001, T1003.003, T1036, T1195 | [Article](https://cyber-threat.net/bo-team-log4shell-vcenter-supply-chain/) | [`2026-11-16-bo-team-log4shell-vcenter`](hunts/2026/2026-11-16-bo-team-log4shell-vcenter/) |
| 2026-11-16 | ARTEX agent-speed intrusions: FBI FLASH-20261113-001 infrastructure and behaviour | — | T1190, T1078, T1528, T1110, T1195 | [Article](https://cyber-threat.net/hunt-lab-detecting-artex-agent-speed-intrusions/) | [`2026-11-16-artex-fbi-flash-agent-speed`](hunts/2026/2026-11-16-artex-fbi-flash-agent-speed/) |
| 2026-11-14 | SilentAir and LIMINAL PANDA: signalling interception and GTPDoor on the IPX | — | T1111 | — | [`2026-11-14-silentair-liminal-panda-signalling`](hunts/2026/2026-11-14-silentair-liminal-panda-signalling/) |
| 2026-11-14 | SCKit worm: rogue ScreenConnect clients pushed through cloud Run Command | CVE-2026-127063 | T1199, T1072, T1219, T1105, T1053.005, T1547.001, T1543.003, T1562.001, T1539, T1550.004 | [Article](https://cyber-threat.net/screenconnect-unauthorised-partner-access-sckit/) | [`2026-11-14-sckit-screenconnect-partner-access`](hunts/2026/2026-11-14-sckit-screenconnect-partner-access/) |
| 2026-11-14 | Citrix NetScaler Console CVE-2026-120869: exposure check | CVE-2026-120869 | T1190, T1133 | [Article](https://cyber-threat.net/citrix-netscaler-console-cve-2026-120869/) | [`2026-11-14-citrix-netscaler-console-cve-2026-120869`](hunts/2026/2026-11-14-citrix-netscaler-console-cve-2026-120869/) |
| 2026-11-13 | PHP2Shell on Check Point gateways: portal webshells, TSGA and an ESXi wiper | CVE-2026-109618, CVE-2026-109619, CVE-2026-123039 | T1190, T1595.002, T1068, T1505.003, T1140, T1036.005, T1055, T1090, T1070, T1046, T1021.004, T1078, T1485 | [Article](https://cyber-threat.net/php2shell-check-point-gateways-webshells-tsga-esxi-wiper/) | [`2026-11-13-checkpoint-php2shell-tsga-wiper`](hunts/2026/2026-11-13-checkpoint-php2shell-tsga-wiper/) |
| 2026-11-13 | Apache httpd CVE-2026-119618: find HTTP/2 servers on affected builds | CVE-2026-119618 | T1190 | [Article](https://cyber-threat.net/apache-httpd-cve-2026-119618-mod-http2-exposure-check/) | [`2026-11-13-apache-httpd-mod-http2-cve-2026-119618`](hunts/2026/2026-11-13-apache-httpd-mod-http2-cve-2026-119618/) |
| 2026-11-12 | SCKit worm: rogue ScreenConnect clients via cloud Run Command | CVE-2026-127063 | T1199, T1072, T1219, T1105, T1053.005, T1547.001, T1543.003, T1562.001, T1539, T1550.004 | — | [`2026-11-12-sckit-screenconnect-rogue-client`](hunts/2026/2026-11-12-sckit-screenconnect-rogue-client/) |
| 2026-11-12 | wfx (WFX Phantom) GitHub Actions secret stealer: run gaps and cloud persistence | — | T1078, T1195.002, T1552.001, T1003.007, T1098.001, T1070, T1041, T1567 | [Article](https://cyber-threat.net/wfx-phantom-github-actions-secret-stealer/) | [`2026-11-12-wfx-phantom-github-actions-stealer`](hunts/2026/2026-11-12-wfx-phantom-github-actions-stealer/) |
| 2026-11-11 | Outlook CVE-2026-124194: outbound SMB or WebDAV NTLMv2 disclosure | CVE-2026-124194 | T1187 | [Article](https://cyber-threat.net/hunt-outlook-cve-2026-124194-ntlmv2-hash-leak/) | [`2026-11-11-outlook-cve-2026-124194-ntlm`](hunts/2026/2026-11-11-outlook-cve-2026-124194-ntlm/) |
| 2026-11-11 | Cisco BroadWorks CVE-2026-20320: OCI-P blind XXE file read | CVE-2026-20320 | T1190, T1005, T1048 | n/a | [`2026-11-11-cisco-broadworks-cve-2026-20320-ocip-xxe`](hunts/2026/2026-11-11-cisco-broadworks-cve-2026-20320-ocip-xxe/) |
| 2026-11-11 | Barracuda ESG CVE-2026-116606 and CVE-2026-111560: config-import bypass to root | CVE-2026-111560, CVE-2026-116606 | T1190, T1059.004, T1562.001 | [Alert](https://cyber-threat.net/barracuda-esg-cve-2026-116606-pre-auth-root/) | [`2026-11-11-barracuda-esg-cve-2026-116606-config-import`](hunts/2026/2026-11-11-barracuda-esg-cve-2026-116606-config-import/) |
| 2026-11-11 | Openwave Webtop Media Transcoder CVE-2026-111793: file-type restriction bypass | CVE-2026-111793 | T1190, T1005 | n/a | [`2026-11-11-openwave-webtop-cve-2026-111793-transcoder`](hunts/2026/2026-11-11-openwave-webtop-cve-2026-111793-transcoder/) |
| 2026-11-10 | Qubole vendor-account AssumeRole and stale third-party trust | — | T1199, T1078.004, T1550.001, T1526, T1552, T1530 | [Article](https://cyber-threat.net/qubole-aws-trust-abuse-customer-secrets/) | [`2026-11-10-qubole-sts-assumerole-vendor-trust`](hunts/2026/2026-11-10-qubole-sts-assumerole-vendor-trust/) |
| 2026-11-07 | SonicWall SSL-VPN logins that skipped SAML/MFA (CVE-2026-19868) | CVE-2026-19868 | T1133, T1078, T1556 | [Alert](https://cyber-threat.net/sonicwall-sonicos-cve-2026-19868-saml-mfa-bypass/) | [`2026-11-07-sonicwall-sslvpn-saml-bypass`](hunts/2026/2026-11-07-sonicwall-sslvpn-saml-bypass/) |
| 2026-11-07 | WorkOS breach: ARTEX agent user agents and bulk CRM pulls | — | T1190, T1078.001, T1110, T1213, T1119 | [Alert](https://cyber-threat.net/workos-breach-artex-agent-escaped-sandbox/) | [`2026-11-07-workos-artex-crm-pull`](hunts/2026/2026-11-07-workos-artex-crm-pull/) |
| 2026-11-06 | OpenSSH *sshole musl / Alpine password bypass (CVE-2026-123158) | CVE-2026-123158 | T1078, T1110, T1548 | [Article](https://cyber-threat.net/hunt-openssh-sshole-star-accounts-doas/) | [`2026-11-06-openssh-sshole-musl`](hunts/2026/2026-11-06-openssh-sshole-musl/) |
| 2026-11-06 | CWPdoor: trojanised Control Web Panel cwpsrv | — | T1554, T1071, T1036, T1070 | [Article](https://cyber-threat.net/hunt-cwpdoor-integrity-socket-c2/) | [`2026-11-06-cwpdoor-cwpsrv`](hunts/2026/2026-11-06-cwpdoor-cwpsrv/) |
| 2026-11-05 | CRAFTY FALCON (CERT-In CIAD-2026-0058): BFSI API abuse and AI pentest artefacts | — | T1588.007, T1190, T1078, T1552, T1059, T1505.003, T1651, T1105, T1059.004 | [Article](https://cyber-threat.net/hunt-crafty-falcon-rs1-staging-artex/) | [`2026-11-05-crafty-falcon-bfsi`](hunts/2026/2026-11-05-crafty-falcon-bfsi/) |
| 2026-11-03 | Synology C3RB3R / outdated DSM exposure and encryption artefacts | CVE-2024-10441 | T1190, T1486, T1490 | [Alert](https://cyber-threat.net/synology-c3rb3r-ransomware-outdated-dsm/) | [`2026-11-03-synology-c3rb3r-dsm`](hunts/2026/2026-11-03-synology-c3rb3r-dsm/) |
| 2026-11-02 | VOLTA-AUTODOXER OpenRouter triage and artefacts | — | T1555.003, T1539, T1555, T1552.001, T1113, T1589, T1071.001, T1041, T1070.004 | [Article](https://cyber-threat.net/volta-autodoxer-ai-victim-ranking-openrouter/) | [`2026-11-02-volta-autodoxer`](hunts/2026/2026-11-02-volta-autodoxer/) |
| 2026-11-02 | LXD trust store and HTTPS API exposure (CVE-2026-112816) | CVE-2026-112816 | T1190, T1098, T1556 | [Alert](https://cyber-threat.net/lxd-cve-2026-112816-auth-bypass/) | [`2026-11-02-lxd-trust-store-cve-2026-112816`](hunts/2026/2026-11-02-lxd-trust-store-cve-2026-112816/) |
| 2026-11-02 | Agent-driven intrusion: machine-speed discovery and bulk collection | — | T1595.002, T1190, T1059.006, T1082, T1033, T1016, T1083, T1087.004, T1213, T1119, T1078 | [Article](https://cyber-threat.net/hunt-chainalysis-agentic-intrusion-logs/) | [`2026-11-02-agentic-intrusion-machine-speed`](hunts/2026/2026-11-02-agentic-intrusion-machine-speed/) |
| 2026-10-31 | LiteLLM 1.107.0 cook.pth / sitecustomize credential theft | — | T1195.001, T1195.002, T1059.006, T1546.018, T1552.001 | [Write-up](https://cyber-threat.net/litellm-1-107-0-poisoned-rotate-secrets/) | [`2026-10-31-litellm-11070-startup-hooks`](hunts/2026/2026-10-31-litellm-11070-startup-hooks/) |
| 2026-10-31 | GhostAction and Gheist: malicious GitHub Actions stealing secrets | — | T1195.002, T1552.001, T1078, T1070 | — | [`2026-10-31-ghostaction-gheist`](hunts/2026/2026-10-31-ghostaction-gheist/) |
| 2026-10-30 | Cursor Marketplace SSH persistence (Anthropic.claude-code 2.1.313) | — | T1195.002, T1098.004, T1543.001, T1053.003, T1053.005, T1572, T1071.001, T1071.002 | [Alert](https://cyber-threat.net/cursor-marketplace-trojanised-extension-ssh-backdoor/) | [`2026-10-30-cursor-marketplace-ssh-persistence`](hunts/2026/2026-10-30-cursor-marketplace-ssh-persistence/) |
| 2026-10-30 | GitLab CI regex unauthenticated RCE (CVE-2026-97229) | CVE-2026-97229 | T1190, T1059 | [Article](https://cyber-threat.net/gitlab-cve-2026-97229-ci-regex-rce-kev/) | [`2026-10-30-gitlab-ci-regex-rce`](hunts/2026/2026-10-30-gitlab-ci-regex-rce/) |
| 2026-10-29 | Cisco SD-WAN KeyDrift / UAT-11473 (CVE-2026-20127) | CVE-2026-20127 | T1190, T1055, T1552, T1543 | [Article](https://cyber-threat.net/cisco-sdwan-keydrift-cve-2026-20127-uat-11473/) | [`2026-10-29-cisco-sdwan-keydrift`](hunts/2026/2026-10-29-cisco-sdwan-keydrift/) |
| 2026-10-29 | ESXi audit-log gaps and unpatched inventory (CVE-2026-41709) | CVE-2026-41709 | T1562.003, T1070, T1078 | [Article](https://cyber-threat.net/esxi-cve-2026-41709-kev-logging-gap-zero-day/) | [`2026-10-29-esxi-audit-log-gaps`](hunts/2026/2026-10-29-esxi-audit-log-gaps/) |
| 2026-10-28 | PHP2Shell chained with Fragnesia (CVE-2026-109618 / 109619 / 46300) | CVE-2026-109618, CVE-2026-109619, CVE-2026-46300 | T1190, T1059.004, T1068, T1556.003, T1505.003 | [Article](https://cyber-threat.net/php2shell-fragnesia-dream-25-rooted-servers/) | [`2026-10-28-php2shell-fragnesia-chain`](hunts/2026/2026-10-28-php2shell-fragnesia-chain/) |
| 2026-10-28 | PeopleSoft PSIGW→PSEMHUB (CVE-2026-35273) | CVE-2026-35273 | T1190, T1210, T1505.003 | [Article](https://cyber-threat.net/peoplesoft-cve-2026-35273-ssrf-rce-mass-exploited/) | [`2026-10-28-peoplesoft-psigw-psemhub`](hunts/2026/2026-10-28-peoplesoft-psigw-psemhub/) |
| 2026-10-28 | Ivanti Connect Secure X-DSCGI-PATH (CVE-2026-104935) | CVE-2026-104935 | T1190 | [Article](https://cyber-threat.net/hunt-ivanti-connect-secure-x-dscgi-path/) | [`2026-10-28-ivanti-ics-xdscgi`](hunts/2026/2026-10-28-ivanti-ics-xdscgi/) |
| 2026-10-28 | BeyondTrust SAWFLY / BARECLAW (CVE-2026-102764) | CVE-2026-102764 | T1190, T1505.003, T1003, T1548.001, T1090, T1070.004 | [Article](https://cyber-threat.net/hunt-beyondtrust-armory-castle-sawfly-bareclaw/) | [`2026-10-28-beyondtrust-sawfly-bareclaw`](hunts/2026/2026-10-28-beyondtrust-sawfly-bareclaw/) |
| 2026-10-27 | testmetest npm worm: `.github/init.js` loaders started by IDE and A… | — | T1195.002, T1059.007, T1543.002, T1543.001, T1027, T1485 | [Article](https://cyber-threat.net/testmetest-npm-worm-github-init-js-hooks/) | [`2026-10-27-testmetest-ide-hook-loader`](hunts/2026/2026-10-27-testmetest-ide-hook-loader/) |
| 2026-10-27 | Magento / Adobe Commerce PolyShell webshells (CVE-2026-48356) | CVE-2026-48356 | T1190, T1505.003 | [Article](https://cyber-threat.net/adobe-commerce-magento-cve-2026-48356-polyshell-exploited/) | [`2026-10-27-magento-polyshell-webshell`](hunts/2026/2026-10-27-magento-polyshell-webshell/) |
| 2026-10-27 | Magento PolyShell CMS loader domains (CVE-2026-48356) | CVE-2026-48356 | T1071.001, T1505.003 | [Article](https://cyber-threat.net/hunt-magento-polyshell-cms-loader-domains/) | [`2026-10-27-magento-cms-loader-domains`](hunts/2026/2026-10-27-magento-cms-loader-domains/) |
| 2026-10-26 | Shell spawned by a Node.js process (Node2Shell, CVE-2026-111497) | CVE-2026-111497 | T1190, T1059, T1499.004 | [Article](https://cyber-threat.net/node2shell-brotli-cve-2026-111497/) | [`2026-10-26-node2shell-brotli`](hunts/2026/2026-10-26-node2shell-brotli/) |
| 2026-10-24 | Arista EOS CVE-2026-7473 | CVE-2026-7473 | T1599, T1572 | [Article](https://cyber-threat.net/arista-eos-cve-2026-7473-no-fix-coming/) | [`2026-10-24-arista-cve-2026-7473`](hunts/2026/2026-10-24-arista-cve-2026-7473/) |

**[★ Star this repo](https://github.com/CyberThreatNet/hunt-lab)** · [Follow the site](https://cyber-threat.net/) · [RSS](https://cyber-threat.net/feed/) · [Hunt Lab category](https://cyber-threat.net/category/hunt-lab/) · [Hunt Lab RSS](https://cyber-threat.net/category/hunt-lab/feed/)

## Repository layout

```text
hunt-lab/
├── hunts/
│   └── <YYYY>/
│       └── <YYYY-MM-DD>-<slug>/
│           ├── README.md    # hypothesis, context, data sources, ATT&CK, tuning, validation (MIT)
│           ├── cve-context.yaml  # KEV and EPSS for the hunt's CVEs (generated; CVE hunts only)
│           ├── query.kql    # Defender XDR advanced hunting / Microsoft Sentinel (MIT)
│           ├── query.spl    # Splunk (MIT)
│           ├── rule.yml     # Sigma rule (DRL 1.1)
│           └── queries/     # generated KQL, SPL, ES|QL and EQL for each rule (MIT; do not edit)
├── templates/
│   └── hunt-template/       # copy this to start a new hunt
├── pipelines/
│   └── ecs-process-creation.yml   # pySigma ECS field mapping for Elastic (process_creation and file_event)
├── scripts/
│   ├── refresh_kev_epss.py  # refreshes and checks KEV and EPSS context
│   ├── convert_queries.py   # writes queries/ and CONVERSIONS.md from the Sigma rules (CI checks it)
│   ├── attack_coverage.py   # writes attack/coverage.json and attack/README.md from Sigma tags (CI checks it)
│   └── tests/               # offline safety tests for the script (run by CI)
├── .github/                 # issue forms, PR template, validation workflow
├── LICENSE                  # MIT (queries, docs, tooling)
├── LICENSE-DRL              # Detection Rule License 1.1 (Sigma rules)
├── CONVERSIONS.md           # generated: SIEM query coverage and skipped conversions
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
├── SECURITY.md
└── CHANGELOG.md
```

## Hunts

| Date | Hunt | ATT&CK | Status |
|---|---|---|---|
| 2026-12-29 | [HaloPSA Halo2Shell (exploited): IIS requests, process tree and temporary API applications](hunts/2026/2026-12-29-halopsa-halo2shell-exploitation/) | T1190, T1059.001, T1505, T1134.001 | Experimental, draft, untested |
| 2026-12-28 | [Forgejo Actions CVE-2026-159194 (exploited): pull request creation and workflow runs with secrets](hunts/2026/2026-12-28-forgejo-actions-cve-2026-159194-secret-theft/) | T1190, T1078, T1552, T1059 | Experimental, draft, untested |
| 2026-12-11 | [Microsoft IIS CVE-2026-105519 (exploited, out-of-band fix): path equivalence requests, anonymous access to protected paths and exposure check](hunts/2026/2026-12-11-iis-cve-2026-105519-path-equivalence-forms-auth/) | T1190 | Experimental, draft, untested |
| 2026-12-10 | [Microsoft IIS and ASP.NET NemesIIS CVE-2026-142748: IIS worker process abuse, web log traces and machineKey theft](hunts/2026/2026-12-10-nemesiis-iis-aspnet-cve-2026-142748/) | T1190, T1059.003, T1505.003, T1082, T1552.001, T1552.004, T1134, T1134.001, T1068, T1564.012 | Experimental, draft, untested |
| 2026-12-03 | [INC Ransom and WhiteArmor: intrusions at service providers and manufacturers](hunts/2026/2026-12-03-inc-whitearmor-service-provider-manufacturer-hunt/) | T1190, T1133, T1078, T1136, T1569.002, T1036.005, T1685, T1003.003, T1074, T1560.001, T1567.002, T1537, T1530, T1213 | Experimental, draft, untested |
| 2026-12-01 | [React2Keys: theft of env and .env secrets after React2Shell](hunts/2026/2026-12-01-react2keys-nodejs-env-secret-theft/) | T1190, T1552.001, T1098.004 | Experimental, draft, untested |
| 2026-12-01 | [Cacti 4HTTP2SHELL: settings_user audit (GHSA-5x85-g4vc-gq53)](hunts/2026/2026-12-01-cacti-4http2shell-settings-audit/) | T1190, T1078 | Experimental, draft, untested |
| 2026-11-22 | [MONAI Label CVE-2026-133968: exposure checklist and Amazon indicators](hunts/2026/2026-11-22-monai-label-cve-2026-133968-exposure/) | T1190 | Experimental, draft, untested |
| 2026-11-21 | [SAP NetWeaver Enterprise Portal CVE-2025-42884: inventory and exposure checklist](hunts/2026/2026-11-21-sap-netweaver-portal-cve-2025-42884-inventory/) | T1190 | Experimental, draft, untested |
| 2026-11-20 | [Cisco Expressway CVE-2026-76466: erlang.log nodeup and unexpected cluster or admin protocol traffic](hunts/2026/2026-11-20-cisco-expressway-cve-2026-76466-erlang-nodeup/) | T1190, T1059.006, T1046, T1021.002, T1021.006, T1213.003 | Experimental, draft, untested |
| 2026-11-20 | [VMware vCenter CVE-2026-123890 and ARMORY CASTLE (BONESAW)](hunts/2026/2026-11-20-vmware-vcenter-cve-2026-123890-armory-castle/) | T1190, T1210, T1136, T1552.004, T1606.002, T1021.004, T1548.001, T1505.003 | Experimental, draft, untested |
| 2026-11-19 | [NGINX HTTP/2 CVE-2026-123007 and CVE-2026-123633: worker crashes and shell spawns](hunts/2026/2026-11-19-nginx-http2-cve-2026-123007-123633/) | T1190, T1499, T1059.004 | Experimental, draft, untested |
| 2026-11-19 | [LiteLLM CVE-2026-40217: guardrail sandbox escape](hunts/2026/2026-11-19-litellm-cve-2026-40217-guardrail-sandbox/) | T1190, T1078, T1059.004 | Experimental, draft, untested |
| 2026-11-18 | [Java4Shell CVE-2026-114938: AVX-512 Base64 decoder overflow](hunts/2026/2026-11-18-java4shell-cve-2026-114938-avx512-base64/) | T1190, T1059.004, T1499 | Experimental, draft, untested |
| 2026-11-18 | [Dokploy 0.31.1 security release and CVE-2026-129433 (member to root)](hunts/2026/2026-11-18-dokploy-0-31-1-member-to-root/) | T1078, T1059.004, T1053.003, T1611 | Experimental, draft, untested |
| 2026-11-18 | [Puppet Server CVE-2026-115731: report deserialization (KEV)](hunts/2026/2026-11-18-puppet-server-cve-2026-115731-report-rce/) | T1190, T1059.004, T1552.004, T1588.004 | Experimental, draft, untested |
| 2026-11-17 | [Optimizely Web script injection: card skimmer, wallet swapper and iOS exploit loader](hunts/2026/2026-11-17-optimizely-web-script-injection/) | T1195.002, T1189, T1059.007, T1027, T1056, T1539, T1113, T1565.003, T1041, T1203 | Experimental, draft, untested |
| 2026-11-17 | [NoisyTCP CVE-2026-99288: Linux TCP remote crash exposure and panic check](hunts/2026/2026-11-17-noisytcp-cve-2026-99288/) | T1499.004, T1190 | Experimental, draft, untested |
| 2026-11-16 | [BO Team Log4Shell on vCenter and a supply-chain near miss](hunts/2026/2026-11-16-bo-team-log4shell-vcenter/) | T1190, T1021.004, T1053.003, T1105, T1003.001, T1003.003, T1036, T1195 | Experimental, draft, untested |
| 2026-11-16 | [ARTEX agent-speed intrusions: FBI FLASH-20261113-001 infrastructure and behaviour](hunts/2026/2026-11-16-artex-fbi-flash-agent-speed/) | T1190, T1078, T1528, T1110, T1195 | Experimental, draft, untested |
| 2026-11-14 | [SilentAir and LIMINAL PANDA: signalling interception and GTPDoor on the IPX](hunts/2026/2026-11-14-silentair-liminal-panda-signalling/) | T1111 | Experimental, draft, untested |
| 2026-11-14 | [SCKit worm: rogue ScreenConnect clients pushed through cloud Run Command](hunts/2026/2026-11-14-sckit-screenconnect-partner-access/) | T1199, T1072, T1219, T1105, T1053.005, T1547.001, T1543.003, T1562.001, T1539, T1550.004 | Experimental, draft, untested |
| 2026-11-14 | [Citrix NetScaler Console CVE-2026-120869: exposure check](hunts/2026/2026-11-14-citrix-netscaler-console-cve-2026-120869/) | T1190, T1133 | Experimental, draft, untested |
| 2026-11-13 | [PHP2Shell on Check Point gateways: portal webshells, TSGA and an ESXi wiper](hunts/2026/2026-11-13-checkpoint-php2shell-tsga-wiper/) | T1190, T1595.002, T1068, T1505.003, T1140, T1036.005, T1055, T1090, T1070, T1046, T1021.004, T1078, T1485 | Experimental, draft, untested |
| 2026-11-13 | [Apache httpd CVE-2026-119618: find HTTP/2 servers on affected builds](hunts/2026/2026-11-13-apache-httpd-mod-http2-cve-2026-119618/) | T1190 | Experimental, draft, untested |
| 2026-11-12 | [SCKit worm: rogue ScreenConnect clients via cloud Run Command](hunts/2026/2026-11-12-sckit-screenconnect-rogue-client/) | T1199, T1072, T1219, T1105, T1053.005, T1547.001, T1543.003, T1562.001, T1539, T1550.004 | Experimental, draft, untested |
| 2026-11-12 | [wfx (WFX Phantom) GitHub Actions secret stealer: run gaps and cloud persistence](hunts/2026/2026-11-12-wfx-phantom-github-actions-stealer/) | T1078, T1195.002, T1552.001, T1003.007, T1098.001, T1070, T1041, T1567 | Experimental, draft, untested |
| 2026-11-10 | [Qubole vendor-account AssumeRole and stale third-party trust](hunts/2026/2026-11-10-qubole-sts-assumerole-vendor-trust/) | T1199, T1078.004, T1550.001, T1526, T1552, T1530 | Experimental, draft, untested |
| 2026-11-07 | [SonicWall SSL-VPN logins that skipped SAML/MFA (CVE-2026-19868)](hunts/2026/2026-11-07-sonicwall-sslvpn-saml-bypass/) | T1133, T1078, T1556 | Experimental, draft, untested |
| 2026-11-07 | [WorkOS breach: ARTEX agent user agents and bulk CRM pulls](hunts/2026/2026-11-07-workos-artex-crm-pull/) | T1190, T1078.001, T1110, T1213, T1119 | Experimental, draft, untested |
| 2026-11-06 | [OpenSSH *sshole musl / Alpine password bypass (CVE-2026-123158)](hunts/2026/2026-11-06-openssh-sshole-musl/) | T1078, T1110, T1548 | Experimental, draft, untested |
| 2026-11-06 | [CWPdoor: trojanised Control Web Panel cwpsrv](hunts/2026/2026-11-06-cwpdoor-cwpsrv/) | T1554, T1071, T1036, T1070 | Experimental, draft, untested |
| 2026-11-05 | [CRAFTY FALCON (CERT-In CIAD-2026-0058): BFSI API abuse and AI pentest artefacts](hunts/2026/2026-11-05-crafty-falcon-bfsi/) | T1588.007, T1190, T1078, T1552, T1059, T1505.003, T1651, T1105, T1059.004 | Experimental, draft, untested |
| 2026-11-03 | [Synology C3RB3R / outdated DSM exposure and encryption artefacts](hunts/2026/2026-11-03-synology-c3rb3r-dsm/) | T1190, T1486, T1490 | Experimental, draft, untested |
| 2026-11-02 | [VOLTA-AUTODOXER OpenRouter triage and artefacts](hunts/2026/2026-11-02-volta-autodoxer/) | T1555.003, T1539, T1555, T1552.001, T1113, T1589, T1071.001, T1041, T1070.004 | Experimental, draft, untested |
| 2026-11-02 | [LXD trust store and HTTPS API exposure (CVE-2026-112816)](hunts/2026/2026-11-02-lxd-trust-store-cve-2026-112816/) | T1190, T1098, T1556 | Experimental, draft, untested |
| 2026-11-02 | [Agent-driven intrusion: machine-speed discovery and bulk collection](hunts/2026/2026-11-02-agentic-intrusion-machine-speed/) | T1595.002, T1190, T1059.006, T1082, T1033, T1016, T1083, T1087.004, T1213, T1119, T1078 | Experimental, draft, untested |
| 2026-10-30 | [GitLab CI regex unauthenticated RCE (CVE-2026-97229)](hunts/2026/2026-10-30-gitlab-ci-regex-rce/) | T1190, T1059 | Experimental, draft, untested |
| 2026-10-22 | [Shell or download tool spawned by a PHP worker or web server (Linux)](hunts/2026/2026-10-22-php-web-server-spawning-shell/) (CVE-2026-109618, CVE-2026-109619) | T1190, T1059.004, T1105, T1505.003 | Draft, untested |
| 2026-10-24 | [Arista EOS CVE-2026-7473](hunts/2026/2026-10-24-arista-cve-2026-7473/) | T1599, T1572 | Draft, untested |
| 2026-10-25 | [DCSync: directory replication rights used by a non-machine account](hunts/2026/2026-10-25-dcsync-replication-by-non-dc-account/) | T1003.006 | Test (public datasets) |
| 2026-10-25 | [LSASS dumping with built-in Windows tools: comsvcs MiniDump and RdrLeakDiag](hunts/2026/2026-10-25-lsass-dump-via-lolbins/) | T1003.001, T1218.011 | Test (public datasets) |
| 2026-10-26 | [Shell spawned by a Node.js process (Node2Shell, CVE-2026-111497)](hunts/2026/2026-10-26-node2shell-brotli/) | T1190, T1059, T1499.004 | Test (public datasets) |
| 2026-10-27 | [testmetest npm worm: `.github/init.js` loaders started by IDE and AI-assistant hooks, native-addon drops and persistence](hunts/2026/2026-10-27-testmetest-ide-hook-loader/) | T1195.002, T1059.007, T1543.002, T1543.001, T1027, T1485 | Test (synthetic data; script tested on Linux) |
| 2026-10-27 | [Magento / Adobe Commerce PolyShell webshells (CVE-2026-48356)](hunts/2026/2026-10-27-magento-polyshell-webshell/) | T1190, T1505.003 | Draft, untested |
| 2026-10-27 | [Magento PolyShell CMS loader domains (CVE-2026-48356)](hunts/2026/2026-10-27-magento-cms-loader-domains/) | T1071.001, T1505.003 | Draft, untested |
| 2026-10-28 | [BeyondTrust SAWFLY / BARECLAW (CVE-2026-102764)](hunts/2026/2026-10-28-beyondtrust-sawfly-bareclaw/) | T1190, T1505.003, T1003, T1548.001, T1090, T1070.004 | Draft, untested |
| 2026-10-28 | [eMudhra trust-store follow-up](hunts/2026/2026-10-28-emudhra-trust-store/) | T1553.004 | Draft, untested |
| 2026-10-28 | [Ivanti Connect Secure X-DSCGI-PATH (CVE-2026-104935)](hunts/2026/2026-10-28-ivanti-ics-xdscgi/) | T1190 | Draft, untested |
| 2026-10-28 | [PeopleSoft PSIGW→PSEMHUB (CVE-2026-35273)](hunts/2026/2026-10-28-peoplesoft-psigw-psemhub/) | T1190, T1210, T1505.003 | Draft, untested |
| 2026-10-28 | [MLflow scorer invoke (CVE-2026-116692)](hunts/2026/2026-10-28-mlflow-scorer-invoke/) | T1190 | Draft, untested |
| 2026-10-28 | [PHP2Shell chained with Fragnesia (CVE-2026-109618 / 109619 / 46300)](hunts/2026/2026-10-28-php2shell-fragnesia-chain/) | T1190, T1059.004, T1068, T1556.003, T1505.003 | Draft, untested |
| 2026-10-29 | [ESXi audit-log gaps and unpatched inventory (CVE-2026-41709)](hunts/2026/2026-10-29-esxi-audit-log-gaps/) | T1562.003, T1070, T1078 | Experimental, draft, untested |
| 2026-10-29 | [Cisco SD-WAN KeyDrift / UAT-11473 (CVE-2026-20127)](hunts/2026/2026-10-29-cisco-sdwan-keydrift/) | T1190, T1055, T1552, T1543 | Experimental, draft, untested |

## Exploitation context: CISA KEV and FIRST EPSS

Every hunt that covers a CVE has a `cve-context.yaml` file giving two public, dated signals for each CVE. Hunts with no CVE (for example the DCSync and LSASS hunts) have no file and show as "n/a" below.

- **CISA KEV** (Known Exploited Vulnerabilities catalogue) is a **yes or no list**, not a score. A CVE is listed when CISA has reliable evidence that it is being exploited in the wild. For listed CVEs we record the date it was added, the remediation due date CISA sets for US federal agencies, and CISA's `knownRansomwareCampaignUse` value (`Known` or `Unknown`). "Not in KEV" does not mean "not exploited": it means CISA has not listed it.
- **FIRST EPSS** (Exploit Prediction Scoring System) is a **probability from 0 to 1** that the CVE will see exploitation activity in the next 30 days, with a percentile against every scored CVE. It is recalculated daily, so always read it with its date. Newly published CVEs may not be scored yet; the file then records `null` with a note rather than a guess.
- **EPSS is not a severity score.** Severity (how bad it would be if exploited) is what CVSS measures. EPSS only estimates how likely exploitation activity is.

**Why KEV and EPSS can disagree.** KEV is evidence: CISA has seen exploitation. EPSS is a model: a prediction from signals about the CVE. The two often line up, but not always, and the table below has both kinds of difference:

- Arista CVE-2026-7473 is **in KEV** but has a **low EPSS** score. Exploitation has been confirmed, even though the model rates further activity as unlikely.
- The PHP CVEs (CVE-2026-109618 and CVE-2026-109619) and Node2Shell CVE-2026-111497 show the gap can close. Both had **high EPSS** scores before CISA listed them: the PHP CVEs on [26 October 2026](https://www.cisa.gov/news-events/alerts/2026/10/26/cisa-adds-two-known-exploited-vulnerabilities-catalog), and Node2Shell on [27 October 2026](https://www.cisa.gov/news-events/alerts/2026/10/27/cisa-adds-two-known-exploited-vulnerabilities-catalog). A high EPSS score can arrive days before KEV evidence does.

Neither replaces your own exposure and asset context. Use them to help prioritise.

| Field | Meaning |
|---|---|
| `cve` | CVE ID |
| `kev_listed` | `true` if the CVE is in the CISA KEV catalogue, otherwise `false` |
| `kev_date_added`, `kev_due_date` | KEV `dateAdded` and `dueDate` (`YYYY-MM-DD`), `null` if not listed |
| `kev_ransomware` | KEV `knownRansomwareCampaignUse`: `Known` or `Unknown`, `null` if not listed |
| `kev_catalog_version` | KEV `catalogVersion` that was read |
| `kev_checked`, `epss_checked` | Date the feed was read (Europe/London) |
| `epss`, `epss_percentile` | EPSS score and percentile, both from 0 to 1 as FIRST publishes them; `null` if not yet scored. The table below shows the percentile from 0 to 100 (0.98463 in the file is 98.46 in the table) |
| `epss_date` | Date of the EPSS model run that produced the score |
| `epss_note` | Why `epss` is `null`; otherwise `null` |

The files and the table below are generated by [`scripts/refresh_kev_epss.py`](scripts/refresh_kev_epss.py) (Python standard library only). It reads the [CISA KEV JSON feed](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) (see also the [KEV catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)) and the [FIRST EPSS API](https://api.first.org/epss/) ([about EPSS](https://www.first.org/epss/)). Values are refreshed by hand, and the Checked column gives the date of each one. CI runs the script with `--check`. That works offline and fails if a file is malformed, if a CVE named in a hunt's `rule.yml` tags or README "CVEs" row has no entry, or if this table is out of date.

```bash
python3 scripts/refresh_kev_epss.py          # refresh from the live feeds
python3 scripts/refresh_kev_epss.py --check  # validate only (what CI runs)
```

If FIRST returns no EPSS row for a CVE that already has a score, the script keeps the previous score and its dates and prints a warning, rather than replacing it with `null`. If FIRST returns no row for every CVE, the script treats that as an outage of the EPSS API rather than a gap, and writes nothing.

| Exit code | Meaning |
|---|---|
| 0 | Success: the refresh was written, or `--check` passed |
| 1 | `--check` found a problem, or a refresh failed (network, feed format, local file); nothing was written |
| 2 | Bad command-line arguments |
| 3 | EPSS outage: FIRST returned no score for any CVE; nothing was written. Try again later |

<!-- kev-epss:start (generated by scripts/refresh_kev_epss.py; do not edit by hand) -->

| Hunt | CVE | In KEV | KEV added | KEV due | Ransomware use (KEV) | EPSS (0-1) | EPSS percentile (0-100) | Checked |
|---|---|---|---|---|---|---|---|---|
| [2026-10-22-php-web-server-spawning-shell](hunts/2026/2026-10-22-php-web-server-spawning-shell/) | CVE-2026-109618 | Yes | 2026-10-26 | 2026-10-29 | Unknown | 0.99999 | 100.00 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-10-22-php-web-server-spawning-shell](hunts/2026/2026-10-22-php-web-server-spawning-shell/) | CVE-2026-109619 | Yes | 2026-10-26 | 2026-10-29 | Unknown | 0.99999 | 100.00 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-10-24-arista-cve-2026-7473](hunts/2026/2026-10-24-arista-cve-2026-7473/) | CVE-2026-7473 | Yes | 2026-06-09 | 2026-06-23 | Unknown | 0.00800 | 58.51 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-10-25-dcsync-replication-by-non-dc-account](hunts/2026/2026-10-25-dcsync-replication-by-non-dc-account/) | n/a (no CVE) | n/a | | | | | | |
| [2026-10-25-lsass-dump-via-lolbins](hunts/2026/2026-10-25-lsass-dump-via-lolbins/) | n/a (no CVE) | n/a | | | | | | |
| [2026-10-26-node2shell-brotli](hunts/2026/2026-10-26-node2shell-brotli/) | CVE-2026-111497 | Yes | 2026-10-27 | 2026-11-10 | Unknown | 0.99999 | 99.99 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-10-27-magento-cms-loader-domains](hunts/2026/2026-10-27-magento-cms-loader-domains/) | CVE-2026-48356 | Yes | 2026-10-27 | 2026-11-10 | Unknown | 0.75900 | 99.54 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-10-27-magento-polyshell-webshell](hunts/2026/2026-10-27-magento-polyshell-webshell/) | CVE-2026-48356 | Yes | 2026-10-27 | 2026-11-10 | Unknown | 0.75900 | 99.54 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-10-27-testmetest-ide-hook-loader](hunts/2026/2026-10-27-testmetest-ide-hook-loader/) | n/a (no CVE) | n/a | | | | | | |
| [2026-10-28-beyondtrust-sawfly-bareclaw](hunts/2026/2026-10-28-beyondtrust-sawfly-bareclaw/) | CVE-2026-102764 | Yes | 2026-10-16 | 2026-10-19 | Unknown | 0.60662 | 99.19 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-10-28-emudhra-trust-store](hunts/2026/2026-10-28-emudhra-trust-store/) | CVE-2026-108014 | No | – | – | – | 0.00136 | 2.99 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-10-28-emudhra-trust-store](hunts/2026/2026-10-28-emudhra-trust-store/) | CVE-2026-108015 | No | – | – | – | 0.00136 | 2.99 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-10-28-ivanti-ics-xdscgi](hunts/2026/2026-10-28-ivanti-ics-xdscgi/) | CVE-2026-104935 | Yes | 2026-10-13 | 2026-10-16 | Unknown | 0.93096 | 99.84 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-10-28-ivanti-ics-xdscgi](hunts/2026/2026-10-28-ivanti-ics-xdscgi/) | CVE-2026-111357 | Yes | 2026-10-30 | 2026-11-02 | Unknown | 0.00997 | 64.64 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-10-28-ivanti-ics-xdscgi](hunts/2026/2026-10-28-ivanti-ics-xdscgi/) | CVE-2026-118527 | Yes | 2026-10-30 | 2026-11-13 | Unknown | 0.07772 | 94.95 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-10-28-mlflow-scorer-invoke](hunts/2026/2026-10-28-mlflow-scorer-invoke/) | CVE-2026-116692 | No | – | – | – | 0.03241 | 89.03 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-10-28-peoplesoft-psigw-psemhub](hunts/2026/2026-10-28-peoplesoft-psigw-psemhub/) | CVE-2026-35273 | Yes | 2026-06-12 | 2026-06-15 | Known | 0.98441 | 99.92 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-10-28-php2shell-fragnesia-chain](hunts/2026/2026-10-28-php2shell-fragnesia-chain/) | CVE-2026-46300 | Yes | 2026-10-28 | 2026-10-31 | Unknown | 0.23941 | 97.95 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-10-28-php2shell-fragnesia-chain](hunts/2026/2026-10-28-php2shell-fragnesia-chain/) | CVE-2026-109618 | Yes | 2026-10-26 | 2026-10-29 | Unknown | 0.99999 | 100.00 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-10-28-php2shell-fragnesia-chain](hunts/2026/2026-10-28-php2shell-fragnesia-chain/) | CVE-2026-109619 | Yes | 2026-10-26 | 2026-10-29 | Unknown | 0.99999 | 100.00 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-10-29-cisco-sdwan-keydrift](hunts/2026/2026-10-29-cisco-sdwan-keydrift/) | CVE-2026-20127 | Yes | 2026-02-25 | 2026-02-27 | Unknown | 0.91947 | 99.82 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-10-29-esxi-audit-log-gaps](hunts/2026/2026-10-29-esxi-audit-log-gaps/) | CVE-2026-41709 | Yes | 2026-10-28 | 2026-11-11 | Unknown | 0.00901 | 61.64 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-10-30-cursor-marketplace-ssh-persistence](hunts/2026/2026-10-30-cursor-marketplace-ssh-persistence/) | n/a (no CVE) | n/a | | | | | | |
| [2026-10-30-gitlab-ci-regex-rce](hunts/2026/2026-10-30-gitlab-ci-regex-rce/) | CVE-2026-97229 | Yes | 2026-10-29 | 2026-11-01 | Unknown | 0.76447 | 99.56 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-10-31-ghostaction-gheist](hunts/2026/2026-10-31-ghostaction-gheist/) | n/a (no CVE) | n/a | | | | | | |
| [2026-10-31-litellm-11070-startup-hooks](hunts/2026/2026-10-31-litellm-11070-startup-hooks/) | n/a (no CVE) | n/a | | | | | | |
| [2026-11-02-agentic-intrusion-machine-speed](hunts/2026/2026-11-02-agentic-intrusion-machine-speed/) | n/a (no CVE) | n/a | | | | | | |
| [2026-11-02-lxd-trust-store-cve-2026-112816](hunts/2026/2026-11-02-lxd-trust-store-cve-2026-112816/) | CVE-2026-112816 | No | – | – | – | 0.00726 | 55.97 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-02-volta-autodoxer](hunts/2026/2026-11-02-volta-autodoxer/) | n/a (no CVE) | n/a | | | | | | |
| [2026-11-03-synology-c3rb3r-dsm](hunts/2026/2026-11-03-synology-c3rb3r-dsm/) | CVE-2024-10441 | Yes | 2026-11-18 | 2026-11-21 | Known | 0.03069 | 88.41 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-05-crafty-falcon-bfsi](hunts/2026/2026-11-05-crafty-falcon-bfsi/) | n/a (no CVE) | n/a | | | | | | |
| [2026-11-06-cwpdoor-cwpsrv](hunts/2026/2026-11-06-cwpdoor-cwpsrv/) | n/a (no CVE) | n/a | | | | | | |
| [2026-11-06-openssh-sshole-musl](hunts/2026/2026-11-06-openssh-sshole-musl/) | CVE-2026-123158 | Yes | 2026-11-09 | 2026-11-12 | Unknown | 0.89631 | 99.80 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-07-sonicwall-sslvpn-saml-bypass](hunts/2026/2026-11-07-sonicwall-sslvpn-saml-bypass/) | CVE-2026-19868 | Yes | 2026-11-06 | 2026-11-20 | Unknown | 0.08040 | 95.08 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-07-workos-artex-crm-pull](hunts/2026/2026-11-07-workos-artex-crm-pull/) | n/a (no CVE) | n/a | | | | | | |
| [2026-11-10-qubole-sts-assumerole-vendor-trust](hunts/2026/2026-11-10-qubole-sts-assumerole-vendor-trust/) | n/a (no CVE) | n/a | | | | | | |
| [2026-11-11-barracuda-esg-cve-2026-116606-config-import](hunts/2026/2026-11-11-barracuda-esg-cve-2026-116606-config-import/) | CVE-2026-111560 | Yes | 2026-11-10 | 2026-11-13 | Unknown | 0.66465 | 99.32 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-11-barracuda-esg-cve-2026-116606-config-import](hunts/2026/2026-11-11-barracuda-esg-cve-2026-116606-config-import/) | CVE-2026-116606 | Yes | 2026-11-10 | 2026-11-13 | Unknown | 0.77091 | 99.57 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-11-cisco-broadworks-cve-2026-20320-ocip-xxe](hunts/2026/2026-11-11-cisco-broadworks-cve-2026-20320-ocip-xxe/) | CVE-2026-20320 | Yes | 2026-11-10 | 2026-11-24 | Unknown | 0.02678 | 86.70 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-11-openwave-webtop-cve-2026-111793-transcoder](hunts/2026/2026-11-11-openwave-webtop-cve-2026-111793-transcoder/) | CVE-2026-111793 | Yes | 2026-11-10 | 2026-11-24 | Unknown | 0.01316 | 72.47 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-11-outlook-cve-2026-124194-ntlm](hunts/2026/2026-11-11-outlook-cve-2026-124194-ntlm/) | CVE-2026-124194 | Yes | 2026-11-10 | 2026-11-24 | Unknown | 0.24894 | 98.02 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-12-sckit-screenconnect-rogue-client](hunts/2026/2026-11-12-sckit-screenconnect-rogue-client/) | CVE-2026-127063 | No | – | – | – | 0.00376 | 33.37 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-12-wfx-phantom-github-actions-stealer](hunts/2026/2026-11-12-wfx-phantom-github-actions-stealer/) | n/a (no CVE) | n/a | | | | | | |
| [2026-11-13-apache-httpd-mod-http2-cve-2026-119618](hunts/2026/2026-11-13-apache-httpd-mod-http2-cve-2026-119618/) | CVE-2026-119618 | No | – | – | – | 0.28224 | 98.21 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-13-checkpoint-php2shell-tsga-wiper](hunts/2026/2026-11-13-checkpoint-php2shell-tsga-wiper/) | CVE-2026-109618 | Yes | 2026-10-26 | 2026-10-29 | Unknown | 0.99999 | 100.00 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-13-checkpoint-php2shell-tsga-wiper](hunts/2026/2026-11-13-checkpoint-php2shell-tsga-wiper/) | CVE-2026-109619 | Yes | 2026-10-26 | 2026-10-29 | Unknown | 0.99999 | 100.00 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-13-checkpoint-php2shell-tsga-wiper](hunts/2026/2026-11-13-checkpoint-php2shell-tsga-wiper/) | CVE-2026-123039 | Yes | 2026-11-13 | 2026-11-16 | Unknown | 0.03269 | 89.12 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-14-citrix-netscaler-console-cve-2026-120869](hunts/2026/2026-11-14-citrix-netscaler-console-cve-2026-120869/) | CVE-2026-120869 | No | – | – | – | 0.00636 | 52.16 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-14-sckit-screenconnect-partner-access](hunts/2026/2026-11-14-sckit-screenconnect-partner-access/) | CVE-2026-127063 | No | – | – | – | 0.00376 | 33.37 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-14-silentair-liminal-panda-signalling](hunts/2026/2026-11-14-silentair-liminal-panda-signalling/) | n/a (no CVE) | n/a | | | | | | |
| [2026-11-16-artex-fbi-flash-agent-speed](hunts/2026/2026-11-16-artex-fbi-flash-agent-speed/) | n/a (no CVE) | n/a | | | | | | |
| [2026-11-16-bo-team-log4shell-vcenter](hunts/2026/2026-11-16-bo-team-log4shell-vcenter/) | CVE-2021-44228 | Yes | 2021-12-10 | 2021-12-24 | Known | 0.99999 | 100.00 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-17-noisytcp-cve-2026-99288](hunts/2026/2026-11-17-noisytcp-cve-2026-99288/) | CVE-2026-99288 | No | – | – | – | 0.00716 | 55.61 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-17-optimizely-web-script-injection](hunts/2026/2026-11-17-optimizely-web-script-injection/) | n/a (no CVE) | n/a | | | | | | |
| [2026-11-18-dokploy-0-31-1-member-to-root](hunts/2026/2026-11-18-dokploy-0-31-1-member-to-root/) | CVE-2026-129315 | No | – | – | – | 0.00179 | 7.36 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-18-dokploy-0-31-1-member-to-root](hunts/2026/2026-11-18-dokploy-0-31-1-member-to-root/) | CVE-2026-129316 | No | – | – | – | 0.00503 | 44.56 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-18-dokploy-0-31-1-member-to-root](hunts/2026/2026-11-18-dokploy-0-31-1-member-to-root/) | CVE-2026-129433 | No | – | – | – | 0.02399 | 85.01 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-18-java4shell-cve-2026-114938-avx512-base64](hunts/2026/2026-11-18-java4shell-cve-2026-114938-avx512-base64/) | CVE-2026-114938 | No | – | – | – | 0.72739 | 99.47 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-18-puppet-server-cve-2026-115731-report-rce](hunts/2026/2026-11-18-puppet-server-cve-2026-115731-report-rce/) | CVE-2026-115731 | Yes | 2026-11-17 | 2026-12-01 | Unknown | 0.12274 | 96.41 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-19-litellm-cve-2026-40217-guardrail-sandbox](hunts/2026/2026-11-19-litellm-cve-2026-40217-guardrail-sandbox/) | CVE-2026-40217 | Yes | 2026-11-18 | 2026-12-02 | Unknown | 0.84032 | 99.70 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-19-nginx-http2-cve-2026-123007-123633](hunts/2026/2026-11-19-nginx-http2-cve-2026-123007-123633/) | CVE-2026-123007 | No | – | – | – | 0.90650 | 99.81 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-19-nginx-http2-cve-2026-123007-123633](hunts/2026/2026-11-19-nginx-http2-cve-2026-123007-123633/) | CVE-2026-123633 | No | – | – | – | 0.24259 | 97.98 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-20-cisco-expressway-cve-2026-76466-erlang-nodeup](hunts/2026/2026-11-20-cisco-expressway-cve-2026-76466-erlang-nodeup/) | CVE-2026-76466 | Yes | 2026-11-20 | 2026-11-23 | Unknown | 0.02697 | 86.80 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-20-vmware-vcenter-cve-2026-123890-armory-castle](hunts/2026/2026-11-20-vmware-vcenter-cve-2026-123890-armory-castle/) | CVE-2026-123890 | Yes | 2026-11-20 | 2026-11-23 | Unknown | 0.13788 | 96.72 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-21-sap-netweaver-portal-cve-2025-42884-inventory](hunts/2026/2026-11-21-sap-netweaver-portal-cve-2025-42884-inventory/) | CVE-2025-42884 | Yes | 2026-11-20 | 2026-11-23 | Unknown | 0.01379 | 73.76 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-11-22-monai-label-cve-2026-133968-exposure](hunts/2026/2026-11-22-monai-label-cve-2026-133968-exposure/) | CVE-2026-133968 | Yes | 2026-11-23 | 2026-11-26 | Unknown | 0.78206 | 99.59 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-01-cacti-4http2shell-settings-audit](hunts/2026/2026-12-01-cacti-4http2shell-settings-audit/) | n/a (no CVE) | n/a | | | | | | |
| [2026-12-01-react2keys-nodejs-env-secret-theft](hunts/2026/2026-12-01-react2keys-nodejs-env-secret-theft/) | CVE-2025-55182 | Yes | 2025-12-05 | 2025-12-12 | Known | 0.99731 | 99.95 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-03-inc-whitearmor-service-provider-manufacturer-hunt](hunts/2026/2026-12-03-inc-whitearmor-service-provider-manufacturer-hunt/) | CVE-2026-15409 | Yes | 2026-07-14 | 2026-07-17 | Known | 0.91476 | 99.82 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-03-inc-whitearmor-service-provider-manufacturer-hunt](hunts/2026/2026-12-03-inc-whitearmor-service-provider-manufacturer-hunt/) | CVE-2026-15410 | Yes | 2026-07-14 | 2026-07-17 | Known | 0.87024 | 99.76 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-10-nemesiis-iis-aspnet-cve-2026-142748](hunts/2026/2026-12-10-nemesiis-iis-aspnet-cve-2026-142748/) | CVE-2026-142748 | Yes | 2026-12-09 | 2026-12-12 | Known | 0.99840 | 99.96 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-11-iis-cve-2026-105519-path-equivalence-forms-auth](hunts/2026/2026-12-11-iis-cve-2026-105519-path-equivalence-forms-auth/) | CVE-2026-105519 | Yes | 2026-12-10 | 2026-12-13 | Unknown | 0.99180 | 99.94 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-acronis-backup-cve-2026-87887](hunts/2026/2026-12-16-acronis-backup-cve-2026-87887/) | CVE-2026-87887 | Yes | 2026-12-03 | 2026-12-17 | Unknown | 0.04853 | 92.50 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-agent-framework-pth-stealer](hunts/2026/2026-12-16-agent-framework-pth-stealer/) | n/a (no CVE) | n/a | | | | | | |
| [2026-12-16-apt-cve-2026-109518-package-swap](hunts/2026/2026-12-16-apt-cve-2026-109518-package-swap/) | CVE-2026-109518 | No | – | – | – | 0.01173 | 69.33 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-asa-ftd-vpn-dos-cve-2026-76418](hunts/2026/2026-12-16-asa-ftd-vpn-dos-cve-2026-76418/) | CVE-2026-76418 | Yes | 2026-10-29 | 2026-11-01 | Unknown | 0.08981 | 95.53 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-aspera-faspex-cve-2026-123218](hunts/2026/2026-12-16-aspera-faspex-cve-2026-123218/) | CVE-2026-123218 | Yes | 2026-11-09 | 2026-11-12 | Unknown | 0.01014 | 65.15 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-axis1-soap-fault-reflection-cve-2026-90436](hunts/2026/2026-12-16-axis1-soap-fault-reflection-cve-2026-90436/) | CVE-2026-90436 | Yes | 2026-11-18 | 2026-11-21 | Unknown | 0.71864 | 99.45 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-bpf-reuseport-cve-2026-52910](hunts/2026/2026-12-16-bpf-reuseport-cve-2026-52910/) | CVE-2026-52910 | Yes | 2026-12-09 | 2026-12-12 | Unknown | 0.00668 | 53.65 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-btcpay-server-hot-wallet-drain](hunts/2026/2026-12-16-btcpay-server-hot-wallet-drain/) | n/a (no CVE) | n/a | | | | | | |
| [2026-12-16-chrome-cve-2026-125350-xml-use-after-free](hunts/2026/2026-12-16-chrome-cve-2026-125350-xml-use-after-free/) | CVE-2026-125350 | Yes | 2026-11-10 | 2026-11-24 | Unknown | 0.06511 | 94.13 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-cisco-secure-email-gateway-cve-2026-131530-triage](hunts/2026/2026-12-16-cisco-secure-email-gateway-cve-2026-131530-triage/) | CVE-2026-131530 | Yes | 2026-12-09 | 2026-12-12 | Unknown | 0.10178 | 95.92 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-clickfix-opencode-pdf-viewer-implant](hunts/2026/2026-12-16-clickfix-opencode-pdf-viewer-implant/) | n/a (no CVE) | n/a | | | | | | |
| [2026-12-16-cold-relic-cloud-identity-chain](hunts/2026/2026-12-16-cold-relic-cloud-identity-chain/) | n/a (no CVE) | n/a | | | | | | |
| [2026-12-16-collabora-code-cve-2026-110447](hunts/2026/2026-12-16-collabora-code-cve-2026-110447/) | CVE-2026-110447 | Yes | 2026-10-23 | 2026-10-26 | Unknown | 0.76827 | 99.56 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-cryptopayment-gateway-cve-2026-81648](hunts/2026/2026-12-16-cryptopayment-gateway-cve-2026-81648/) | CVE-2026-81648 | No | – | – | – | 0.02631 | 86.42 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-danfoss-ak-sm-800a-cve-2023-25914-cve-2023-25915-cve-2025-41450](hunts/2026/2026-12-16-danfoss-ak-sm-800a-cve-2023-25914-cve-2023-25915-cve-2025-41450/) | CVE-2023-25914 | Yes | 2026-11-25 | 2026-11-28 | Unknown | 0.22055 | 97.80 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-danfoss-ak-sm-800a-cve-2023-25914-cve-2023-25915-cve-2025-41450](hunts/2026/2026-12-16-danfoss-ak-sm-800a-cve-2023-25914-cve-2023-25915-cve-2025-41450/) | CVE-2023-25915 | Yes | 2026-11-25 | 2026-11-28 | Unknown | 0.28316 | 98.22 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-danfoss-ak-sm-800a-cve-2023-25914-cve-2023-25915-cve-2025-41450](hunts/2026/2026-12-16-danfoss-ak-sm-800a-cve-2023-25914-cve-2023-25915-cve-2025-41450/) | CVE-2025-41450 | Yes | 2026-11-25 | 2026-12-09 | Unknown | 0.05092 | 92.81 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-digit-core-sqli-cve-2026-136706](hunts/2026/2026-12-16-digit-core-sqli-cve-2026-136706/) | CVE-2026-136706 | No | – | – | – | 0.02010 | 82.04 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-django4shell-cve-2026-124827](hunts/2026/2026-12-16-django4shell-cve-2026-124827/) | CVE-2026-124827 | No | – | – | – | 0.03348 | 89.38 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-drupal-cve-2026-132165-install-php-takeover](hunts/2026/2026-12-16-drupal-cve-2026-132165-install-php-takeover/) | CVE-2026-132165 | Yes | 2026-11-24 | 2026-11-27 | Unknown | 0.77298 | 99.57 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-drupal-cve-2026-132165-install-php-takeover](hunts/2026/2026-12-16-drupal-cve-2026-132165-install-php-takeover/) | CVE-2026-136716 | Yes | 2026-11-27 | 2026-11-30 | Unknown | 0.55343 | 99.08 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-ebs-cve-2026-101767-sqli-rce](hunts/2026/2026-12-16-ebs-cve-2026-101767-sqli-rce/) | CVE-2026-101767 | No | – | – | – | 0.07464 | 94.78 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-edk2-pxe-rce-cve-2026-97631](hunts/2026/2026-12-16-edk2-pxe-rce-cve-2026-97631/) | CVE-2026-97631 | No | – | – | – | 0.01699 | 78.58 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-emperador-systemkiller-byovd](hunts/2026/2026-12-16-emperador-systemkiller-byovd/) | n/a (no CVE) | n/a | | | | | | |
| [2026-12-16-entra-rogue-device-registration-device-code](hunts/2026/2026-12-16-entra-rogue-device-registration-device-code/) | n/a (no CVE) | n/a | | | | | | |
| [2026-12-16-exchange-owa-cve-2026-145693-mailbox-takeover](hunts/2026/2026-12-16-exchange-owa-cve-2026-145693-mailbox-takeover/) | CVE-2026-145693 | Yes | 2026-12-07 | 2026-12-10 | Unknown | 0.30282 | 98.32 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-f5-ai-guardrails-ssrf-cve-2026-144435](hunts/2026/2026-12-16-f5-ai-guardrails-ssrf-cve-2026-144435/) | CVE-2026-144435 | Yes | 2026-12-09 | 2026-12-23 | Unknown | 0.05105 | 92.83 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-f5-big-ip-apm-cve-2026-145717-triage](hunts/2026/2026-12-16-f5-big-ip-apm-cve-2026-145717-triage/) | CVE-2026-145717 | Yes | 2026-12-09 | 2026-12-12 | Unknown | 0.13865 | 96.73 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-f5-big-ip-tmm-critical-hotfix](hunts/2026/2026-12-16-f5-big-ip-tmm-critical-hotfix/) | CVE-2026-116953 | No | – | – | – | 0.00765 | 57.35 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-f5-big-ip-tmm-critical-hotfix](hunts/2026/2026-12-16-f5-big-ip-tmm-critical-hotfix/) | CVE-2026-120285 | No | – | – | – | 0.00765 | 57.35 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-f5-big-ip-tmm-critical-hotfix](hunts/2026/2026-12-16-f5-big-ip-tmm-critical-hotfix/) | CVE-2026-120292 | No | – | – | – | 0.00765 | 57.35 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-f5-big-ip-tmm-critical-hotfix](hunts/2026/2026-12-16-f5-big-ip-tmm-critical-hotfix/) | CVE-2026-120722 | No | – | – | – | 0.00765 | 57.35 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-f5-big-ip-tmm-critical-hotfix](hunts/2026/2026-12-16-f5-big-ip-tmm-critical-hotfix/) | CVE-2026-121805 | No | – | – | – | 0.00765 | 57.35 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-f5-big-ip-tmm-critical-hotfix](hunts/2026/2026-12-16-f5-big-ip-tmm-critical-hotfix/) | CVE-2026-123637 | No | – | – | – | 0.00848 | 60.06 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-fake-security-tools-github-campaign](hunts/2026/2026-12-16-fake-security-tools-github-campaign/) | n/a (no CVE) | n/a | | | | | | |
| [2026-12-16-fortimanager-fgfm-cve-2026-126261](hunts/2026/2026-12-16-fortimanager-fgfm-cve-2026-126261/) | CVE-2026-126261 | No | – | – | – | 0.00784 | 57.99 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-fortinet-fortianalyzer-fortimanager-cve-2026-147577-auth-bypass-rce](hunts/2026/2026-12-16-fortinet-fortianalyzer-fortimanager-cve-2026-147577-auth-bypass-rce/) | CVE-2026-147577 | Yes | 2026-12-10 | 2026-12-13 | Unknown | 0.10608 | 96.04 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-freeswitch-cve-2026-116779](hunts/2026/2026-12-16-freeswitch-cve-2026-116779/) | CVE-2026-116779 | Yes | 2026-11-09 | 2026-11-12 | Unknown | 0.43693 | 98.81 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-geoserver-wfs-injection-cve-2026-120705](hunts/2026/2026-12-16-geoserver-wfs-injection-cve-2026-120705/) | CVE-2026-120704 | No | – | – | – | 0.01514 | 76.03 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-geoserver-wfs-injection-cve-2026-120705](hunts/2026/2026-12-16-geoserver-wfs-injection-cve-2026-120705/) | CVE-2026-120705 | Yes | 2026-11-27 | 2026-11-30 | Unknown | 0.71814 | 99.45 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-geoserver-wfs-injection-cve-2026-120705](hunts/2026/2026-12-16-geoserver-wfs-injection-cve-2026-120705/) | CVE-2026-129242 | No | – | – | – | 0.03511 | 89.87 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-geoserver-wfs-injection-cve-2026-120705](hunts/2026/2026-12-16-geoserver-wfs-injection-cve-2026-120705/) | CVE-2026-129243 | Yes | 2026-11-27 | 2026-11-30 | Unknown | 0.39579 | 98.69 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-geoserver-wfs-injection-cve-2026-120705](hunts/2026/2026-12-16-geoserver-wfs-injection-cve-2026-120705/) | CVE-2026-129244 | No | – | – | – | 0.05621 | 93.36 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-geoserver-wfs-injection-cve-2026-120705](hunts/2026/2026-12-16-geoserver-wfs-injection-cve-2026-120705/) | CVE-2026-129245 | No | – | – | – | 0.24242 | 97.97 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-ghostscript-upload2shell-cve-2026-125396](hunts/2026/2026-12-16-ghostscript-upload2shell-cve-2026-125396/) | CVE-2026-125396 | No | – | – | – | 0.00475 | 42.57 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-glibc-output-charset-cve-2026-136270](hunts/2026/2026-12-16-glibc-output-charset-cve-2026-136270/) | CVE-2026-136270 | No | – | – | – | 0.00238 | 15.36 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-glinet-goodcloud-malware](hunts/2026/2026-12-16-glinet-goodcloud-malware/) | CVE-2022-42054 | No | – | – | – | 0.00568 | 48.59 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-glinet-goodcloud-malware](hunts/2026/2026-12-16-glinet-goodcloud-malware/) | CVE-2022-44211 | No | – | – | – | 0.00770 | 57.55 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-glinet-goodcloud-malware](hunts/2026/2026-12-16-glinet-goodcloud-malware/) | CVE-2022-44212 | No | – | – | – | 0.00764 | 57.34 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-glinet-goodcloud-malware](hunts/2026/2026-12-16-glinet-goodcloud-malware/) | CVE-2022-44215 | No | – | – | – | 0.00884 | 61.18 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-gpustack-loopback-admin-cve-2026-102895](hunts/2026/2026-12-16-gpustack-loopback-admin-cve-2026-102895/) | CVE-2026-102894 | No | – | – | – | 0.00317 | 26.15 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-gpustack-loopback-admin-cve-2026-102895](hunts/2026/2026-12-16-gpustack-loopback-admin-cve-2026-102895/) | CVE-2026-102895 | Yes | 2026-11-09 | 2026-11-12 | Unknown | 0.20140 | 97.60 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-hashicorp-ci-compromise-hcsec-2026-64](hunts/2026/2026-12-16-hashicorp-ci-compromise-hcsec-2026-64/) | n/a (no CVE) | n/a | | | | | | |
| [2026-12-16-hf-datasets-pickle-cve-2026-57845](hunts/2026/2026-12-16-hf-datasets-pickle-cve-2026-57845/) | CVE-2026-57845 | No | – | – | – | 0.00604 | 50.50 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-hfs-cve-2026-61500](hunts/2026/2026-12-16-hfs-cve-2026-61500/) | CVE-2026-61500 | Yes | 2026-11-30 | 2026-12-03 | Unknown | 0.55588 | 99.09 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-hpe-cop-hardcoded-creds](hunts/2026/2026-12-16-hpe-cop-hardcoded-creds/) | CVE-2026-137285 | No | – | – | – | 0.00773 | 57.64 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-hpe-cop-hardcoded-creds](hunts/2026/2026-12-16-hpe-cop-hardcoded-creds/) | CVE-2026-137286 | No | – | – | – | 0.00631 | 51.94 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-hpe-cop-hardcoded-creds](hunts/2026/2026-12-16-hpe-cop-hardcoded-creds/) | CVE-2026-137294 | No | – | – | – | 0.00718 | 55.69 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-idunno-anticsrf-cve-2026-131914](hunts/2026/2026-12-16-idunno-anticsrf-cve-2026-131914/) | CVE-2026-131914 | Yes | 2026-11-24 | 2026-11-27 | Unknown | 0.04238 | 91.57 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-iis2bleed-httpsys-cve-2026-145705](hunts/2026/2026-12-16-iis2bleed-httpsys-cve-2026-145705/) | CVE-2026-145705 | Yes | 2026-12-16 | 2026-12-19 | Unknown | 0.80786 | 99.64 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-iot2050-node-red-cve-2026-58115](hunts/2026/2026-12-16-iot2050-node-red-cve-2026-58115/) | CVE-2026-58115 | No | – | – | – | 0.09673 | 95.76 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-itsm-deserialization-cve-2026-126124](hunts/2026/2026-12-16-itsm-deserialization-cve-2026-126124/) | CVE-2026-126124 | No | – | – | – | 0.03860 | 90.78 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-langflow-mcp-auth-bypass](hunts/2026/2026-12-16-langflow-mcp-auth-bypass/) | CVE-2026-93680 | No | – | – | – | 0.11213 | 96.20 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-langflow-mcp-auth-bypass](hunts/2026/2026-12-16-langflow-mcp-auth-bypass/) | CVE-2026-110186 | No | – | – | – | 0.01227 | 70.61 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-langflow-mcp-auth-bypass](hunts/2026/2026-12-16-langflow-mcp-auth-bypass/) | CVE-2026-110192 | No | – | – | – | 0.00437 | 39.50 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-langflow-mcp-auth-bypass](hunts/2026/2026-12-16-langflow-mcp-auth-bypass/) | CVE-2026-110193 | No | – | – | – | 0.01006 | 64.91 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-lunex-stealer-jscript-powershell-chain](hunts/2026/2026-12-16-lunex-stealer-jscript-powershell-chain/) | n/a (no CVE) | n/a | | | | | | |
| [2026-12-16-metabase-cve-2026-72898-sqli](hunts/2026/2026-12-16-metabase-cve-2026-72898-sqli/) | CVE-2026-72898 | Yes | 2026-08-11 | 2026-08-14 | Known | 0.99269 | 99.94 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-mitel-micollab-awv-webshell-ldap-pivot](hunts/2026/2026-12-16-mitel-micollab-awv-webshell-ldap-pivot/) | CVE-2026-133275 | Yes | 2026-11-25 | 2026-11-28 | Unknown | 0.00903 | 61.70 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-mitel-micollab-awv-webshell-ldap-pivot](hunts/2026/2026-12-16-mitel-micollab-awv-webshell-ldap-pivot/) | CVE-2026-133303 | Yes | 2026-11-25 | 2026-11-28 | Unknown | 0.01551 | 76.60 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-mitel-micollab-awv-webshell-ldap-pivot](hunts/2026/2026-12-16-mitel-micollab-awv-webshell-ldap-pivot/) | CVE-2026-133311 | Yes | 2026-11-25 | 2026-12-09 | Unknown | 0.01128 | 68.21 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-mitel-micollab-awv-webshell-ldap-pivot](hunts/2026/2026-12-16-mitel-micollab-awv-webshell-ldap-pivot/) | CVE-2026-133323 | Yes | 2026-11-25 | 2026-11-28 | Unknown | 0.12422 | 96.44 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-mitel-micollab-awv-webshell-ldap-pivot](hunts/2026/2026-12-16-mitel-micollab-awv-webshell-ldap-pivot/) | CVE-2026-133324 | Yes | 2026-11-25 | 2026-11-28 | Unknown | 0.00973 | 63.98 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-ncentral-4everable2shell](hunts/2026/2026-12-16-ncentral-4everable2shell/) | CVE-2026-90436 | Yes | 2026-11-18 | 2026-11-21 | Unknown | 0.71864 | 99.45 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-ncentral-4everable2shell](hunts/2026/2026-12-16-ncentral-4everable2shell/) | CVE-2026-91000 | No | – | – | – | 0.00222 | 13.08 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-ncentral-4everable2shell](hunts/2026/2026-12-16-ncentral-4everable2shell/) | CVE-2026-125878 | No | – | – | – | 0.00478 | 42.80 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-ncentral-4everable2shell](hunts/2026/2026-12-16-ncentral-4everable2shell/) | CVE-2026-125879 | No | – | – | – | 0.00718 | 55.67 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-ncentral-4everable2shell](hunts/2026/2026-12-16-ncentral-4everable2shell/) | CVE-2026-125880 | No | – | – | – | 0.00533 | 46.56 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-ncentral-4everable2shell](hunts/2026/2026-12-16-ncentral-4everable2shell/) | CVE-2026-125881 | No | – | – | – | 0.00537 | 46.79 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-ncentral-4everable2shell](hunts/2026/2026-12-16-ncentral-4everable2shell/) | CVE-2026-125882 | No | – | – | – | 0.00698 | 54.92 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-ncentral-4everable2shell](hunts/2026/2026-12-16-ncentral-4everable2shell/) | CVE-2026-125883 | No | – | – | – | 0.01478 | 75.44 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-ncentral-4everable2shell](hunts/2026/2026-12-16-ncentral-4everable2shell/) | CVE-2026-129271 | No | – | – | – | 0.00167 | 5.82 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-ncentral-4everable2shell](hunts/2026/2026-12-16-ncentral-4everable2shell/) | CVE-2026-129287 | No | – | – | – | 0.00335 | 28.37 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-netskope-client-cve-2026-15707](hunts/2026/2026-12-16-netskope-client-cve-2026-15707/) | CVE-2026-15707 | No | – | – | – | 0.00162 | 5.31 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-okta-sso-vishing-inception-account-takeover](hunts/2026/2026-12-16-okta-sso-vishing-inception-account-takeover/) | n/a (no CVE) | n/a | | | | | | |
| [2026-12-16-onlyoffice-workspace-cve-2026-142119-viewstate-tampering-rce](hunts/2026/2026-12-16-onlyoffice-workspace-cve-2026-142119-viewstate-tampering-rce/) | CVE-2026-142119 | Yes | 2026-12-15 | 2026-12-18 | Unknown | 0.34091 | 98.49 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-pan-os-cve-2026-0342-saml-auth](hunts/2026/2026-12-16-pan-os-cve-2026-0342-saml-auth/) | CVE-2026-0342 | Yes | 2026-12-10 | 2026-12-24 | Unknown | 0.04342 | 91.74 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-plex2shell-cve-2026-96652-96654-96655-96656](hunts/2026/2026-12-16-plex2shell-cve-2026-96652-96654-96655-96656/) | CVE-2026-96652 | Yes | 2026-10-20 | 2026-11-03 | Unknown | 0.20633 | 97.66 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-plex2shell-cve-2026-96652-96654-96655-96656](hunts/2026/2026-12-16-plex2shell-cve-2026-96652-96654-96655-96656/) | CVE-2026-96654 | Yes | 2026-10-20 | 2026-10-23 | Unknown | 0.21748 | 97.77 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-plex2shell-cve-2026-96652-96654-96655-96656](hunts/2026/2026-12-16-plex2shell-cve-2026-96652-96654-96655-96656/) | CVE-2026-96655 | Yes | 2026-10-20 | 2026-11-03 | Unknown | 0.17936 | 97.35 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-plex2shell-cve-2026-96652-96654-96655-96656](hunts/2026/2026-12-16-plex2shell-cve-2026-96652-96654-96655-96656/) | CVE-2026-96656 | Yes | 2026-10-20 | 2026-10-23 | Unknown | 0.35508 | 98.54 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-redcap-cve-2026-90817-public-survey-rce](hunts/2026/2026-12-16-redcap-cve-2026-90817-public-survey-rce/) | CVE-2026-90817 | Yes | 2026-11-18 | 2026-11-21 | Unknown | 0.37584 | 98.62 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-roller-cve-2026-129448](hunts/2026/2026-12-16-roller-cve-2026-129448/) | CVE-2026-82384 | No | – | – | – | 0.03554 | 89.98 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-roller-cve-2026-129448](hunts/2026/2026-12-16-roller-cve-2026-129448/) | CVE-2026-129448 | Yes | 2026-11-20 | 2026-11-23 | Unknown | 0.51769 | 99.01 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-rubygems-hexpm-registry-incidents](hunts/2026/2026-12-16-rubygems-hexpm-registry-incidents/) | CVE-2026-124283 | No | – | – | – | 0.04937 | 92.61 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-rubygems-hexpm-registry-incidents](hunts/2026/2026-12-16-rubygems-hexpm-registry-incidents/) | CVE-2026-129514 | No | – | – | – | 0.03206 | 88.90 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-rubygems-hexpm-registry-incidents](hunts/2026/2026-12-16-rubygems-hexpm-registry-incidents/) | CVE-2026-130411 | No | – | – | – | 0.01230 | 70.67 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-rubygems-hexpm-registry-incidents](hunts/2026/2026-12-16-rubygems-hexpm-registry-incidents/) | CVE-2026-133555 | No | – | – | – | 0.00474 | 42.50 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-session-smart-conductor-cve-2026-103406](hunts/2026/2026-12-16-session-smart-conductor-cve-2026-103406/) | CVE-2026-103406 | Yes | 2026-11-25 | 2026-11-28 | Unknown | 0.01822 | 80.08 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-siteguard-cve-2026-106931](hunts/2026/2026-12-16-siteguard-cve-2026-106931/) | CVE-2026-106931 | Yes | 2026-10-20 | 2026-10-23 | Unknown | 0.02528 | 85.82 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-splunk-svd-2026-1103-empty-shared-secret](hunts/2026/2026-12-16-splunk-svd-2026-1103-empty-shared-secret/) | CVE-2026-76535 | No | – | – | – | 0.00395 | 35.54 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-splunk-svd-2026-1103-empty-shared-secret](hunts/2026/2026-12-16-splunk-svd-2026-1103-empty-shared-secret/) | CVE-2026-76536 | No | – | – | – | 0.00389 | 34.90 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-synology-dsm-cve-2026-120382](hunts/2026/2026-12-16-synology-dsm-cve-2026-120382/) | CVE-2026-120382 | No | – | – | – | 0.01582 | 77.03 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-teamcity-cve-2026-136858-agent-impersonation](hunts/2026/2026-12-16-teamcity-cve-2026-136858-agent-impersonation/) | CVE-2026-136858 | Yes | 2026-12-10 | 2026-12-13 | Unknown | 0.69528 | 99.39 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-typo3-cve-2026-125160](hunts/2026/2026-12-16-typo3-cve-2026-125160/) | CVE-2026-125160 | Yes | 2026-11-30 | 2026-12-14 | Unknown | 0.00920 | 62.22 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-unrealircd-cve-2026-114713](hunts/2026/2026-12-16-unrealircd-cve-2026-114713/) | CVE-2026-114713 | Yes | 2026-11-13 | 2026-11-16 | Unknown | 0.10202 | 95.92 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-vantacore-rmm-fake-svchost-ransomware-staging](hunts/2026/2026-12-16-vantacore-rmm-fake-svchost-ransomware-staging/) | CVE-2021-26855 | Yes | 2021-11-03 | 2022-05-03 | Known | 0.99998 | 99.99 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-vantacore-rmm-fake-svchost-ransomware-staging](hunts/2026/2026-12-16-vantacore-rmm-fake-svchost-ransomware-staging/) | CVE-2026-16232 | Yes | 2026-07-22 | 2026-07-25 | Unknown | 0.79685 | 99.62 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-veeam-spc-cve-2026-58072-58073-agent-impersonation](hunts/2026/2026-12-16-veeam-spc-cve-2026-58072-58073-agent-impersonation/) | CVE-2026-58072 | Yes | 2026-12-16 | 2026-12-19 | Unknown | 0.01444 | 74.85 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-veeam-spc-cve-2026-58072-58073-agent-impersonation](hunts/2026/2026-12-16-veeam-spc-cve-2026-58072-58073-agent-impersonation/) | CVE-2026-58073 | Yes | 2026-12-16 | 2026-12-19 | Unknown | 0.01630 | 77.68 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-vite-cve-2026-140097-dev-server-module-id-rce](hunts/2026/2026-12-16-vite-cve-2026-140097-dev-server-module-id-rce/) | CVE-2026-140097 | Yes | 2026-12-11 | 2026-12-14 | Unknown | 0.59478 | 99.17 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-vmware-vcenter-cve-2026-123903-vmdir-auth-bypass](hunts/2026/2026-12-16-vmware-vcenter-cve-2026-123903-vmdir-auth-bypass/) | CVE-2026-123903 | Yes | 2026-12-15 | 2026-12-18 | Unknown | 0.83586 | 99.69 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-whatsapp-cve-2026-23871-android-ad-reply-ip-disclosure](hunts/2026/2026-12-16-whatsapp-cve-2026-23871-android-ad-reply-ip-disclosure/) | CVE-2026-23871 | Yes | 2026-12-09 | 2026-12-23 | Unknown | 0.02656 | 86.59 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-wordpress-upgrade-window-rce](hunts/2026/2026-12-16-wordpress-upgrade-window-rce/) | CVE-2026-119977 | Yes | 2026-11-03 | 2026-11-06 | Unknown | 0.57072 | 99.12 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-wp-rocket-cve-2026-125812](hunts/2026/2026-12-16-wp-rocket-cve-2026-125812/) | CVE-2026-125812 | No | – | – | – | 0.51606 | 99.00 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-wsftp-cve-2026-84295](hunts/2026/2026-12-16-wsftp-cve-2026-84295/) | CVE-2026-84295 | No | – | – | – | 0.00698 | 54.92 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-wsftp-cve-2026-84295](hunts/2026/2026-12-16-wsftp-cve-2026-84295/) | CVE-2026-90868 | No | – | – | – | 0.02607 | 86.30 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-xen-orchestra-vsa-2026-062-cve-2026-133469](hunts/2026/2026-12-16-xen-orchestra-vsa-2026-062-cve-2026-133469/) | CVE-2026-133469 | Yes | 2026-11-25 | 2026-11-28 | Unknown | 0.33324 | 98.46 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-zyxel-gs1900-cve-2026-107441](hunts/2026/2026-12-16-zyxel-gs1900-cve-2026-107441/) | CVE-2026-7273 | Yes | 2026-09-21 | 2026-09-24 | Unknown | 0.01480 | 75.48 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-16-zyxel-gs1900-cve-2026-107441](hunts/2026/2026-12-16-zyxel-gs1900-cve-2026-107441/) | CVE-2026-107441 | No | – | – | – | 0.00978 | 64.11 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-17-fortiweb-cve-2026-142383-fwbcgi-auth-bypass](hunts/2026/2026-12-17-fortiweb-cve-2026-142383-fwbcgi-auth-bypass/) | CVE-2025-64446 | Yes | 2025-11-14 | 2025-11-21 | Unknown | 0.92410 | 99.83 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-17-fortiweb-cve-2026-142383-fwbcgi-auth-bypass](hunts/2026/2026-12-17-fortiweb-cve-2026-142383-fwbcgi-auth-bypass/) | CVE-2026-142383 | Yes | 2026-12-16 | 2026-12-19 | Unknown | 0.71915 | 99.45 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-18-barracuda-esg-cve-2026-151754-mail-log-rce](hunts/2026/2026-12-18-barracuda-esg-cve-2026-151754-mail-log-rce/) | CVE-2026-151754 | Yes | 2026-12-17 | 2026-12-20 | Unknown | 0.07256 | 94.66 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-21-mitel-micollab-misa-2026-0015-rce-chain](hunts/2026/2026-12-21-mitel-micollab-misa-2026-0015-rce-chain/) | CVE-2026-146857 | Yes | 2026-12-18 | 2026-12-21 | Unknown | 0.01488 | 75.60 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-21-mitel-micollab-misa-2026-0015-rce-chain](hunts/2026/2026-12-21-mitel-micollab-misa-2026-0015-rce-chain/) | CVE-2026-146859 | Yes | 2026-12-18 | 2026-12-21 | Unknown | 0.03163 | 88.75 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-21-mitel-micollab-misa-2026-0015-rce-chain](hunts/2026/2026-12-21-mitel-micollab-misa-2026-0015-rce-chain/) | CVE-2026-146868 | Yes | 2026-12-18 | 2026-12-21 | Unknown | 0.02451 | 85.34 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-21-mitel-micollab-misa-2026-0015-rce-chain](hunts/2026/2026-12-21-mitel-micollab-misa-2026-0015-rce-chain/) | CVE-2026-146879 | Yes | 2026-12-18 | 2026-12-21 | Unknown | 0.01376 | 73.70 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-21-mitel-micollab-misa-2026-0015-rce-chain](hunts/2026/2026-12-21-mitel-micollab-misa-2026-0015-rce-chain/) | CVE-2026-146888 | Yes | 2026-12-18 | 2026-12-21 | Unknown | 0.03843 | 90.74 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-21-mitel-micollab-misa-2026-0015-rce-chain](hunts/2026/2026-12-21-mitel-micollab-misa-2026-0015-rce-chain/) | CVE-2026-155111 | Yes | 2026-12-18 | 2026-12-21 | Unknown | 0.01739 | 79.09 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-21-mitel-micollab-misa-2026-0015-rce-chain](hunts/2026/2026-12-21-mitel-micollab-misa-2026-0015-rce-chain/) | CVE-2026-155112 | Yes | 2026-12-18 | 2026-12-21 | Unknown | 0.03128 | 88.62 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-21-mitel-micollab-misa-2026-0015-rce-chain](hunts/2026/2026-12-21-mitel-micollab-misa-2026-0015-rce-chain/) | CVE-2026-155117 | Yes | 2026-12-18 | 2026-12-21 | Unknown | 0.00570 | 48.67 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-22-acronis-cpanel-cve-2026-152070-152079-lpe](hunts/2026/2026-12-22-acronis-cpanel-cve-2026-152070-152079-lpe/) | CVE-2026-152070 | Yes | 2026-12-18 | 2027-01-01 | Unknown | 0.01000 | 64.73 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-22-acronis-cpanel-cve-2026-152070-152079-lpe](hunts/2026/2026-12-22-acronis-cpanel-cve-2026-152070-152079-lpe/) | CVE-2026-152079 | Yes | 2026-12-18 | 2027-01-01 | Unknown | 0.03462 | 89.73 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-23-servicenow-cve-2026-138442-unsafe-reflection-rce](hunts/2026/2026-12-23-servicenow-cve-2026-138442-unsafe-reflection-rce/) | CVE-2026-138442 | Yes | 2026-12-22 | 2026-12-25 | Unknown | 0.03128 | 88.63 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-24-movable-type-cve-2026-125615-mt-wizard-cgi-command-injection](hunts/2026/2026-12-24-movable-type-cve-2026-125615-mt-wizard-cgi-command-injection/) | CVE-2026-125615 | Yes | 2026-12-23 | 2026-12-26 | Unknown | 0.82460 | 99.68 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-25-quantum-catdv-cve-2026-156441-156442-auth-bypass-sqli](hunts/2026/2026-12-25-quantum-catdv-cve-2026-156441-156442-auth-bypass-sqli/) | CVE-2026-156441 | Yes | 2026-12-23 | 2026-12-26 | Unknown | 0.01404 | 74.18 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-25-quantum-catdv-cve-2026-156441-156442-auth-bypass-sqli](hunts/2026/2026-12-25-quantum-catdv-cve-2026-156441-156442-auth-bypass-sqli/) | CVE-2026-156442 | Yes | 2026-12-23 | 2026-12-26 | Unknown | 0.00868 | 60.73 | 2026-12-25 (KEV catalogue 2026.12.23) |
| [2026-12-28-forgejo-actions-cve-2026-159194-secret-theft](hunts/2026/2026-12-28-forgejo-actions-cve-2026-159194-secret-theft/) | CVE-2026-159194 | No | – | – | – | 0.00917 | 62.05 | 2026-12-28 (KEV catalogue 2026.12.23) |
| [2026-12-29-halopsa-halo2shell-exploitation](hunts/2026/2026-12-29-halopsa-halo2shell-exploitation/) | CVE-2026-160777 | No | – | – | – | 0.01446 | 74.93 | 2026-12-31 (KEV catalogue 2026.12.30) |
| [2026-12-29-halopsa-halo2shell-exploitation](hunts/2026/2026-12-29-halopsa-halo2shell-exploitation/) | CVE-2026-160778 | No | – | – | – | 0.01049 | 66.14 | 2026-12-31 (KEV catalogue 2026.12.30) |
| [2026-12-30-glpi-genericobject-cve-2026-52728-locale-rce](hunts/2026/2026-12-30-glpi-genericobject-cve-2026-52728-locale-rce/) | CVE-2020-15175 | Yes | 2026-12-29 | 2027-01-01 | Unknown | 0.69859 | 99.40 | 2026-12-30 (KEV catalogue 2026.12.29) |
| [2026-12-30-glpi-genericobject-cve-2026-52728-locale-rce](hunts/2026/2026-12-30-glpi-genericobject-cve-2026-52728-locale-rce/) | CVE-2026-52728 | Yes | 2026-12-29 | 2027-01-01 | Unknown | 0.00685 | 54.23 | 2026-12-30 (KEV catalogue 2026.12.29) |
| [2027-01-01-vmware-vcenter-cve-2026-149566-sendmail-injection](hunts/2027/2027-01-01-vmware-vcenter-cve-2026-149566-sendmail-injection/) | CVE-2026-149566 | Yes | 2026-12-30 | 2027-01-02 | Unknown | 0.02206 | 83.69 | 2027-01-01 (KEV catalogue 2026.12.31) |

<!-- kev-epss:end -->

## Using the queries

Read the hunt's `README.md` first. It lists the tables and telemetry the query needs, and the known false positives.

### Microsoft Defender XDR advanced hunting and Microsoft Sentinel (KQL)

1. Open the Defender portal and go to **Hunting > Advanced hunting**. Paste `query.kql` and run it.
2. In **Microsoft Sentinel**, open **Logs** (or advanced hunting in the Defender portal) and run the same query.
   - Defender tables such as `DeviceProcessEvents` must be streamed by the Microsoft Defender XDR connector.
   - Sentinel tables also carry `TimeGenerated`, if you prefer it to `Timestamp`.
3. Adjust the `let` lists and the `lookback` window at the top of each query.

### Splunk (SPL)

`query.spl` targets the CIM **Endpoint** data model (`Endpoint.Processes`).
- Your process telemetry must be CIM-mapped.
- Set `summariesonly=true` if you only want accelerated data.
- If you do not use the CIM, adapt the field names to your sourcetype, or convert the Sigma rule (see below).

### Sigma (any SIEM) with pySigma / sigma-cli

`rule.yml` is the portable source of truth. Install [sigma-cli](https://github.com/SigmaHQ/sigma-cli) and the back ends you need. These are the versions CI uses:

```bash
python -m pip install sigma-cli==3.1.0 pysigma==1.5.1 \
  pysigma-backend-kusto==1.0.1 pysigma-backend-splunk==2.1.0 pysigma-backend-elasticsearch==2.1.1

# Validate
sigma check -x filename_length -x duplicate_filename hunts/

# Microsoft Defender XDR (KQL)
sigma convert -t kusto -p microsoft_xdr hunts/2026/2026-10-22-php-web-server-spawning-shell/rule.yml
# Microsoft Sentinel ASIM (KQL)
sigma convert -t kusto -p sentinel_asim <rule.yml>
# Splunk (CIM field names)
sigma convert -t splunk -p splunk_cim <rule.yml>
```

### Elastic Security (ES|QL, EQL, Lucene)

Sigma's `process_creation` and `file_event` fields need mapping to the Elastic Common Schema (ECS). Use the pipeline in this repository (it maps only those two categories):

```bash
sigma convert -t esql   -p pipelines/ecs-process-creation.yml <rule.yml>
sigma convert -t eql    -p pipelines/ecs-process-creation.yml <rule.yml>
sigma convert -t lucene -p pipelines/ecs-process-creation.yml <rule.yml>
```

The pipeline also limits `file_event` rules to file creation and change events (`event.category` file, `event.type` creation or change). It maps `User` to `user.name`, which holds the account name without the domain, so write `User` values without `DOMAIN\`.

Always review the converted output. Regular-expression semantics differ between back ends, and each hunt README notes any known differences.

## Ready-to-paste SIEM queries (generated)

Every Sigma rule in `hunts/` is also converted into the main SIEM query languages, so you can paste a query without installing sigma-cli. The files sit in a `queries/` folder inside each hunt:

```text
hunts/<YYYY>/<YYYY-MM-DD>-<slug>/queries/<rule file name>.<platform>.<extension>
```

| Platform | File | Back end and pipeline | Field names and log sources assumed |
| --- | --- | --- | --- |
| Microsoft Defender XDR advanced hunting | `*.defender.kql` | `kusto -p microsoft_xdr` | Defender XDR tables such as `DeviceProcessEvents`, `DeviceFileEvents` and `DeviceNetworkEvents`, chosen from the rule's log source category. |
| Microsoft Sentinel | `*.sentinel.kql` | `kusto -p sentinel_asim` | ASIM parsers such as `imProcessCreate`, `imFileEvent`, `imNetworkSession` and `imWebSession`. The ASIM parsers must be deployed in your workspace. |
| Splunk | `*.splunk.spl` | `splunk -p splunk_windows` for Windows rules, `splunk --without-pipeline` for the rest | Windows rules add the Windows event log `source` condition where the rule names a service. All other rules keep the Sigma field names (for example `CommandLine`, `cs-uri-stem`, `dst_ip`), so rename fields or add a `FIELDALIAS` to match your sourcetypes, and add your own `index=` and `sourcetype=` in front. |
| Elastic Security | `*.elastic.esql` | `esql -p pipelines/ecs-process-creation.yml` | ECS fields as written by Elastic Defend, Elastic Agent and Auditbeat. Only `process_creation` and `file_event` rules whose every field this pipeline maps. |
| Elastic Security (Windows event logs) | `*.elastic.eql` | `eql -p ecs_windows` | ECS fields as written by Winlogbeat 7 or later, with unmapped Windows event fields under `winlog.event_data`. Used only for Windows rules that the repository pipeline does not cover. |

Each file starts with a comment naming the Sigma rule, its ID and the exact conversion used. The lines are comments in each language (`//` in KQL, ES|QL and EQL, triple backticks in SPL), so you can paste the whole file.

Things to know before you use them:

- **They are generated, not tuned.** The hand written `query.kql` and `query.spl` in a hunt carry the tuning, `let` lists and look back windows described in its README. Start with those where they exist, and use the generated files for the platforms they do not cover.
- **Time range is up to you.** None of the generated queries sets a time filter. Choose the range in the portal or add one yourself.
- **Field mappings are the back end's.** pySigma maps Sigma field names to each platform. For generated Microsoft Sentinel `imFileEvent` queries, the generator corrects Sigma `Image` to [`ActingProcessName`](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-file-event#acting-process-fields) and Sigma `TargetFilename` to `TargetFilePath`; running the stock `sigma convert -t kusto -p sentinel_asim` command still maps `Image` to `TargetFilePath` and `TargetFilename` to `TargetFileName`. Check a rule's fields against your own data before you rely on a result, especially for Splunk without a pipeline and for products your SIEM parses with custom names.
- **Parent process fields in Sentinel file-event queries.** ASIM File Event has no parent process field, so the generated queries for `hunts/2026/2026-12-16-hfs-cve-2026-61500/queries/rule-hfs-ssh-key-appended-by-hfs.sentinel.kql` (Sigma `ParentProcessName`) and `hunts/2026/2026-12-16-redcap-cve-2026-90817-public-survey-rce/queries/rule-redcap-temp-cache-file-written-by-php.sentinel.kql` (Sigma `ParentImage`) map the parent process to `ActingProcessName`. In those queries `ActingProcessName` really holds the acting process, not its parent. Check the field against your own data before you rely on a result.
- **Regular expressions differ.** Sigma `|re` matches anywhere in a value, Elastic matches the whole value. Rules whose regular expressions Elastic cannot run are not converted for Elastic (checked by `scripts/check_elastic_regex.py`).
- **Not every rule converts everywhere.** When a back end refuses a rule, or the result could not work on that platform, no query is written and nothing is written by hand instead. [CONVERSIONS.md](CONVERSIONS.md) lists coverage per platform and every rule and platform that was skipped, with the reason.
- **Do not edit the generated files.** Change the Sigma rule, then run `python scripts/convert_queries.py` with the pinned versions above and commit the result. CI runs `python scripts/convert_queries.py --check` and fails if any generated query or `CONVERSIONS.md` is missing or out of date.

## Query template

Every hunt uses the template in [`templates/hunt-template/`](templates/hunt-template/). The README covers:

- **Hypothesis:** one sentence on what an attacker would do and how it would show in telemetry.
- **Threat or CVE context:** linked to the primary source (vendor advisory, NCSC, CISA KEV, CERT-EU).
- **Data sources and tables:** including the sensor or licence needed.
- **Queries:** KQL and Sigma as standard, with SPL, ES|QL, EQL, YARA or osquery where they add value.
- **Tuning and false positives:** known benign causes, suggested exclusions and coverage gaps.
- **ATT&CK mapping.**
- **Validation notes:** what was tested, where, when, and with which benign simulation.

Each query file starts with a header giving the hunt ID, table, ATT&CK IDs, source link and licence.

### ATT&CK mapping convention

- **README:** a table of technique IDs with names, e.g. `T1190 | Exploit Public-Facing Application`, using the current [MITRE ATT&CK Enterprise](https://attack.mitre.org/) matrix.
- **Sigma:** tags in Sigma's v2 format:
  - tactics in lower case with hyphens (`attack.initial-access`);
  - technique IDs in lower case (`attack.t1190`, `attack.t1059.004`);
  - CVEs as `cve.YYYY-NNNNN`.
- **KQL and SPL:** an `ATT&CK:` line in the header comment.
- **Sub-techniques:** map to a sub-technique when the behaviour is specific to it. Otherwise map to the parent technique. Only map techniques the query can actually observe.

## Disclaimer

These queries and rules are provided **as-is, without warranty of any kind**.
- Hunts marked "Draft, untested" have not been run against live data.
- Always test and tune in a non-production environment and on your own telemetry before using any query for alerting or response.
- Run validation and simulations only on systems you own or are authorised to test.
- Nothing here is legal advice or a guarantee of detection.

## Contributing

Contributions are welcome. You can:
- propose a hunt;
- report a false positive;
- improve a query.

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [issue forms](https://github.com/CyberThreatNet/hunt-lab/issues/new/choose). Everyone taking part must follow the [Code of Conduct](CODE_OF_CONDUCT.md). To report a security issue, see [SECURITY.md](SECURITY.md).

## Licence

This repository uses two licences:

| Content | Licence | File |
|---|---|---|
| Sigma rules (`rule.yml` in `hunts/` and `templates/`) | Detection Rule License (DRL) 1.1 | [LICENSE-DRL](LICENSE-DRL) |
| Everything else: KQL, SPL and other queries, documentation, pipelines and CI | MIT | [LICENSE](LICENSE) |

**Why the split?**
- **Sigma rules use DRL 1.1,** the licence SigmaHQ uses. Our rules can then flow to and from the SigmaHQ community on the same terms. DRL 1.1 allows use and adaptation, as long as you keep author attribution and a link to the rule and the licence. Any rule adapted from SigmaHQ keeps its original author credit.
- **The other queries and docs use MIT,** a short, permissive licence that is easy to adopt.

Copyright © 2026 Cyber-Threat.net.
