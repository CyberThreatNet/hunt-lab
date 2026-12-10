# Sources for 2026-12-03-inc-whitearmor-service-provider-manufacturer-hunt

All sources checked on 3 December 2026 (Europe/London).

| Claim | Source |
|---|---|
| Accenture statement: one client, single service delivery environment; INC claims over 35 GB, screenshots, S3 credential threat | [SecurityWeek, 3 December 2026](https://www.securityweek.com/accenture-responds-to-inc-ransomware-groups-data-theft-claims/) |
| Accenture "no evidence of widespread impact"; Foxconn 12 GB claim; Foxconn no encryption detected | [The Record, 2 December 2026](https://therecord.media/accenture-foxconn-ransomware-cyber) |
| Hon Hai statement: cyberattack on certain group systems, 55 GB claim, servers secured, vulnerabilities patched | [London Stock Exchange RNS 6418F, 2 December 2026](https://www.londonstockexchange.com/en/news/article/HHPD/statement-on-cyberattack-on-certain-group-systems/0fd2-46-22-0b-29-4516a5) (primary) |
| Foxconn confirmed compromised servers to the press; 30,120 files, $15 million, 19 December | [BleepingComputer, 2 December 2026](https://www.bleepingcomputer.com/news/security/foxconn-confirms-security-breach-after-hackers-demand-15-million/) |
| Claim grew from 12 GB to 55 GB | [BreachNews, 2 December 2026](https://breachnews.com/ransomware/foxconn-hon-hai-cyberattack-whitearmor/) |
| WhiteArmor profile, claimed methods, no documented encryptor | [Proven Data, 30 November 2026](https://www.provendata.com/blog/whitearmor-extortion-group) (vendor analysis; method claims are the group's own) |
| Maersk statement of 11 November 2026 | [Maersk](https://www.maersk.com/news/articles/2026/11/11/it-security-incident) (primary) |
| INC Ransom TTPs, ATT&CK appendix, mitigations | [ACSC, CERT Tonga, NCSC New Zealand, 6 March 2026](https://www.cyber.gov.au/advisory/inc-ransom-affiliate-model-enabling-targeting-of-critical-networks) (primary) |
| INC Ransom group and software techniques (winupd, SystemSettingsAdminFlows.exe, esentutl, MegaSync, rclone, AnyDesk) | [MITRE G1032](https://attack.mitre.org/groups/G1032/), [MITRE S1139](https://attack.mitre.org/software/S1139/) |
| Week long intrusion, 7-Zip staging with exclusions, MEGASync, winupd service 7045 | [Huntress, 11 August 2023](https://www.huntress.com/blog/investigating-new-inc-ransom-group-activity) |
| SystemSettingsAdminFlows.exe Defender tampering (event 5007), rclone with include file, MEGAsync | [Huntress, 1 May 2024](https://www.huntress.com/blog/lolbin-to-inc-ransomware) |
| Existing Huntress Sigma rule for the Defender behaviour | [Huntress threat-intel repository](https://github.com/huntresslabs/threat-intel/blob/main/2024/2024-11/safepay/sigma/proc_creation_win_disable_defender_threat_protection_settings.yml) |
| INC and SonicWall SMA 1000 exploitation, exposure from 22 June 2026 | [Resecurity, 1 August 2026](https://www.resecurity.com/blog/article/from-wsproxy-to-root-inc-ransomware-and-sonicwall-sma-exploit-chain) |
| SMA 1000 fixed versions 12.4.3-03453 and 12.5.0-02835 | [Tenable, 15 July 2026](https://www.tenable.com/blog/cve-2026-15409-cve-2026-15410-sonicwall-sma-1000-zero-day-vulnerabilities-exploited-in-the) |
| CVE-2026-15409 and CVE-2026-15410 in CISA KEV, added 14 July 2026, due 17 July 2026, ransomware use known | [CISA KEV catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (catalogue version 2026.11.30 checked) |
| FortiBleed: reused credentials, brute force, no new flaw, account names to check | [Fortinet, 19 June 2026](https://www.fortinet.com/blog/psirt-blogs/analysis-of-reported-credential-compromise-of-fortigate-devices) (primary) |
| SOCRadar link between FortiBleed victims, INC and Lynx; Foxconn and Accenture named in early coverage | [The Register, 2 July 2026](https://www.theregister.com/security/2026/07/02/ctrlaltoops-fortibleed-criminals-logins-stitch-two-gangs-together/5265912) (secondary) |
| Industrial ransomware context, INC 58 industrial claims in Q3 2026 | [Dragos, 16 November 2026](https://www.dragos.com/blog/dragos-industrial-ransomware-analysis-q3-2026) |

## Not verified / not used

- How INC or WhiteArmor got into Accenture or Foxconn. No source says.
- No link between this week's incidents and FortiBleed or the SonicWall flaws is claimed.
- No IOCs. WhiteArmor's own contact channels are published by a vendor but are not needed for detection, so they are left out.
