# Hunt: Mitel MiCollab MISA-2026-0015 exploited RCE chain

> **Status:** Experimental. Not tested against a live environment. Sigma rules checked. KQL and SPL not run against live data.

| Field | Value |
|---|---|
| **CVEs** | CVE-2026-146868, CVE-2026-146888, CVE-2026-155112, CVE-2026-155111, CVE-2026-155117, CVE-2026-146857, CVE-2026-146859, CVE-2026-146879 |
| Hunt ID | 2026-12-21-mitel-micollab-misa-2026-0015-rce-chain |
| Date | 21 December 2026 |
| Known Exploited | Yes |
| CISA KEV Added | 18 December 2026 |
| CISA KEV Due | 21 December 2026 |
| Forensic Triage | Yes, 8 of 8 CVEs |
| Affected Products | Mitel MiCollab 10.3 (10.3.0.18) and earlier; Mitel MiVoice Business Solution Virtual Instance (MiVB SVI) R2.1.0.9-5 and earlier |
| Fixed Versions | MiCollab 10.3 HF1 (10.3.0.105) or later; MiVB SVI R2.1.0.9-6 (listed as R2.1.0.9-06) or later |
| MITRE ATT&CK Techniques | T1190, T1078.001, T1505.003, T1059.004, T1574, T1068 |

## Summary

Mitel advisory MISA-2026-0015 lists fifteen Common Vulnerabilities and Exposures, or CVEs, in MiCollab and MiVB SVI. Eight of these flaws are exploited in the wild. The Cybersecurity and Infrastructure Security Agency, or CISA, added all eight to its Known Exploited Vulnerabilities, or KEV, catalogue on 18 December 2026. The bugs affect the MiCollab Client Service, Audio, Web and Video Conferencing, known as AWV, and NuPoint Unified Messaging, known as NPM.

Mitel warns that attackers can chain these flaws together for remote code execution, or RCE. An attacker can start with hard-coded credentials in CVE-2026-146879 to reach AWV. Next, they can run code on the web server using CVE-2026-146888, CVE-2026-155111, or file upload flaw CVE-2026-146868. Local privilege escalation in NPM through CVE-2026-155117 then gives deeper host control.

Under CISA Binding Operational Directive, or BOD, 26-04, US Federal Civilian Executive Branch, or FCEB, agencies must patch by today, 21 December 2026. All eight entries also carry a CISA forensic triage flag. UK and global firms running exposed MiCollab servers face the same active threat and should patch and check hosts today.

## Exploited vulnerabilities

Scores below use Common Vulnerability Scoring System, or CVSS, version 3.1 and Common Weakness Enumeration, or CWE, identifiers from MISA-2026-0015 and CISA KEV.

| CVE | Component | CVSS 3.1 | CWE | Forensic Triage | Summary |
|---|---|---|---|---|---|
| CVE-2026-146868 | MiCollab Client Service | 9.9 Critical | CWE-434 | Yes | Authenticated file upload leads to code execution on the web server |
| CVE-2026-146888 | AWV | 9.0 Critical | CWE-78 | Yes | Unauthenticated OS command injection using a known conference call identifier |
| CVE-2026-155112 | AWV | 8.8 High | CWE-78 | Yes | Authenticated OS command injection via poor parameter sanitisation |
| CVE-2026-155111 | AWV | 8.1 High | CWE-1188 | Yes | Unauthenticated execution of pre-staged content due to insecure web config |
| CVE-2026-155117 | NPM | 7.8 High | CWE-426 | Yes | Local privilege escalation via untrusted configuration files |
| CVE-2026-146857 | AWV | 7.2 High | CWE-89 | Yes | Authenticated admin SQL injection leads to arbitrary OS command execution |
| CVE-2026-146859 | AWV | 7.2 High | CWE-78 | Yes | Authenticated admin OS command injection with system privileges |
| CVE-2026-146879 | AWV | 6.5 Medium | CWE-798 | Yes | Unauthenticated access to conferencing via embedded service account credentials |

## Hunt hypotheses

**Hypothesis A: MiCollab Client Service file upload and web shell creation.**
This covers CVE-2026-146868. A logged-in attacker uploads a crafted file through the MiCollab Client Service. The file lands in a web path and runs as a web shell. Hunt for new script files such as .php, .jsp, .jspx, .war, or .aspx in web roots. Match file creation times against login logs in your Security Information and Event Management, or SIEM, tool.

**Hypothesis B: AWV hard-coded service account abuse.**
This covers CVE-2026-146879. An attacker uses embedded service credentials to reach AWV without a valid user account. They can create conferences and read active conference metadata. Hunt for AWV logins using built-in service accounts from outside normal subnets. Check for sudden conference creation or listing from unknown source addresses.

**Hypothesis C: AWV web server spawning shells or running staged files.**
This covers CVE-2026-146888, CVE-2026-155112, CVE-2026-155111, CVE-2026-146857, and CVE-2026-146859. An attacker injects Operating System, or OS, commands or Structured Query Language, or SQL, payloads through AWV. Hunt for the web server process spawning bash, sh, cmd.exe, or powershell.exe. Check Endpoint Detection and Response, or EDR, logs and web access logs for shell payloads.

**Hypothesis D: NPM untrusted config file privilege escalation.**
This covers CVE-2026-155117. A local attacker drops a crafted config file into an NPM search path. NPM loads that file and runs commands with higher rights. Hunt for new or changed config files in NPM paths. Watch for NPM loading files from user-writable folders.

## Forensic triage and remediation

CISA BOD 26-04 sets a three-day patch window for these eight KEV entries, ending today, 21 December 2026. Organisations outside the US federal sector should treat exposed MiCollab servers with the same urgency.

1. List all MiCollab and MiVB SVI hosts and record their exact versions.
2. Check whether any host is reachable from the internet or an untrusted network.
3. Treat any exposed host as potentially breached and start forensic triage right away.
4. Search web access logs for odd requests to MiCollab Client Service, AWV, and NPM paths.
5. Check web folders for unexpected script files written by the web server user.
6. Search EDR and SIEM logs for web server processes spawning shells or scripts.
7. Check NPM config folders for new or modified files outside change windows.
8. Upgrade MiCollab to version 10.3 HF1, build 10.3.0.105, or later.
9. Upgrade MiVB SVI to version R2.1.0.9-6, also written R2.1.0.9-06 in Mitel's solution notes, or later.
10. Review the hardening steps in Mitel Security Knowledge Base article KB000129466. These steps block selected interfaces from untrusted networks and affect normal service. Test the change in a lab or maintenance window first.

This pack covers MISA-2026-0015 from 17 December 2026. It is separate from the earlier MISA-2026-0012 MiCollab AWV hunt pack.

## Detection files

- `rule-mitel-micollab-client-service-webshell-upload.yml`: detects web shell upload via MiCollab Client Service.
- `rule-mitel-micollab-awv-command-injection-child-process.yml`: detects the AWV web server spawning shells or child processes.
- `rule-mitel-micollab-npm-untrusted-config-privesc.yml`: detects NPM loading untrusted config files.
- `query.kql`: Kusto Query Language, or KQL, hunts for Microsoft Sentinel and Defender.
- `query.spl`: Search Processing Language, or SPL, hunts for Splunk.

**Sources**

- [Mitel Product Security Advisory MISA-2026-0015](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015).
- [CISA Alert: 10 Known Exploited Vulnerabilities Added on 18 December 2026](https://www.cisa.gov/news-events/alerts/2026/12/18/cisa-adds-10-known-exploited-vulnerabilities-catalog).
- [CISA Known Exploited Vulnerabilities Catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
- [CISA BOD 26-04: Prioritizing Security Updates Based on Risk](https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk).
- [CISA BOD 26-04 Implementation Guidance and Forensics Triage Requirements](https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk).
- [NVD Record: CVE-2026-146868](https://nvd.nist.gov/vuln/detail/CVE-2026-146868).
- [NVD Record: CVE-2026-146888](https://nvd.nist.gov/vuln/detail/CVE-2026-146888).
