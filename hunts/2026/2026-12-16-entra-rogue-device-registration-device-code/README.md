# Hunt: Rogue Entra ID device registrations after device code phishing (ROADtools defaults, "MH-" names)

> **Status:** Experimental: untested against a live environment. Sigma checked; KQL and SPL not run against live data.

| | |
|---|---|
| **Hunt ID** | 2026-12-16-entra-rogue-device-registration-device-code |
| **Date** | 16 December 2026 |
| **Status** | Experimental |
| **Platforms** | Microsoft Entra ID audit and sign-in logs; Microsoft Sentinel; Splunk (Entra logs ingested) |
| **ATT&CK** | T1566 Phishing; T1528 Steal Application Access Token; T1098.005 Account Manipulation: Device Registration; T1078.004 Valid Accounts: Cloud Accounts; T1550.001 Use Alternate Authentication Material: Application Access Token; T1090.002 Proxy: External Proxy |
| **CVEs** | n/a |
| **Files** | rule-entra-rogue-device-name-and-default-build.yml, rule-entra-python-requests-signin-user-agent.yml, query.kql, query.spl, sources.md, README.md |

## Hypothesis

An attacker completes a device code phishing flow, then registers a rogue device in the victim's Entra ID tenant using the ROADtools toolkit defaults. The rogue device receives a Primary Refresh Token that survives a password reset and can satisfy Conditional Access policies that require a registered device. In telemetry, look for device registration audit logs where the device name matches "MH-" followed by 16 uppercase hex characters or "DESKTOP-" followed by 8 characters, the reported build is 10.0.19041.928, and sign-ins with user agent python-requests/2.32.5 from known datacentre IPs.

## Threat context

- In November 2026, Huntress tracked 468 rogue device registrations across 326 identities in 305 organisations [S1].
- Device names usually start with "MH-" followed by 16 uppercase hexadecimal characters (example form MH-51FB898341CEA47A); every registration found was Entra joined and reported Windows build 10.0.19041.928, the default hard-coded in the public ROADtools toolkit [S1].
- 46 "MH-" names were registered in more than one organisation [S1].
- The actor captures Microsoft Authentication Broker tokens, redeems them with python-requests/2.32.5 against the Device Registration Service, and the registered device obtains a PRT that keeps working after a password reset [S1].
- Most compromised accounts had a successful sign-in from a residential proxy IP flagged for callback proxy activity [S1].
- Scripted sign-ins came from datacentre IPs identifying as python-requests/2.32.5, rotated every few days [S1].
- Defender raised an incident on 25 of 326 compromised identities; only 36 of the organisations had Defender connected to Huntress [S1].
- Any public client that supports the OAuth device flow can be abused the same way for phishing; the attacker chooses the client [S3].

The device naming pattern, the build number, and the five published IPs are REPORTED by Huntress [S1] as observed in November 2026. Huntress states the actor can change the naming pattern and build at any time, so these indicators will age out. The detection logic for device code flow sign-ins from unusual users is a GENERIC hunting pattern applicable to any tenant, not tied to a single campaign.

**IOCs:** The five datacentre IPs (181.214.147.42, 92.62.251.249, 37.252.11.196, 146.103.38.149, 193.109.193.166) and the user agent python-requests/2.32.5 come from [S1]. The naming patterns (MH- plus 16 hex, DESKTOP- plus 8 characters) and build 10.0.19041.928 come from [S1]. These are point-in-time indicators; the actor rotates IPs and can change naming conventions.

## How to use this pack

1. Confirm that Entra ID audit logs and sign-in logs are ingested into your SIEM (Sentinel or Splunk). Check that the AuditLogs, SigninLogs, and AADNonInteractiveUserSignInLogs tables or equivalent indexes are available and populated.
2. Run rule-entra-rogue-device-name-and-default-build.yml (Sigma) or Query 1 in query.kql / query.spl over the last 30 days of audit logs. Look for device registrations where the name matches MH- plus 16 hex characters or DESKTOP- plus 8 characters, or the build is 10.0.19041.928.
3. For each hit, identify the owner (UserPrincipalName) and the registration time. Note whether the device was registered in more than one tenant.
4. Run rule-entra-python-requests-signin-user-agent.yml (Sigma) or Query 2 in query.kql / query.spl. Hunt for sign-ins with user agent python-requests/2.32.5 or from the five published IPs. Remember that the IPs rotate every few days, so this will not catch future activity.
5. Run Query 3 in query.kql / query.spl to find device code flow sign-ins (AuthenticationProtocol == "deviceCode") from users who do not normally use device code authentication. Look for users with no history of device code sign-ins.
6. For confirmed rogue devices: revoke sessions for the affected user, delete the rogue device from Entra ID, then reset the user's credentials. A password reset alone does not remove access; the device must be deleted.
7. Consider blocking device code flow with Conditional Access where it is not needed for business operations.

## Data sources and tables

| File | Data source | Requirement |
|---|---|---|
| rule-entra-rogue-device-name-and-default-build.yml | Entra ID audit logs (AuditLogs) | Audit log ingestion enabled; TargetResources field available |
| rule-entra-python-requests-signin-user-agent.yml | Entra ID sign-in logs (SigninLogs) | Sign-in log ingestion enabled; UserAgent and IPAddress fields available |
| query.kql | Microsoft Sentinel (AuditLogs, SigninLogs, AADNonInteractiveUserSignInLogs) | Entra ID logs ingested into Sentinel workspace; column names should be checked against your workspace schema |
| query.spl | Splunk (Entra audit and sign-in indexes) | Entra ID logs ingested into Splunk; sourcetype names vary (for example ms:aad:audit and ms:aad:signin) |

## ATT&CK mapping

| ID | Technique | Where it shows in this pack |
|---|---|---|
| T1566 | Phishing | Context only; the initial lure is an Adobe-themed NDA document [S1] |
| T1528 | Steal Application Access Token | Query 3 (device code flow sign-ins); rule-entra-python-requests-signin-user-agent.yml |
| T1098.005 | Account Manipulation: Device Registration | Query 1 (AuditLogs); rule-entra-rogue-device-name-and-default-build.yml |
| T1078.004 | Valid Accounts: Cloud Accounts | Query 2 (sign-ins with python-requests user agent or known IPs) |
| T1550.001 | Use Alternate Authentication Material: Application Access Token | Context only; the PRT obtained after device registration survives password reset [S1] |
| T1090.002 | Proxy: External Proxy | Context only; sign-ins from residential proxy IPs flagged for callback proxy activity [S1] |

## Tuning and false positives

- Lab machines imaged with an old Windows 10 2004 build (10.0.19041.928) will trigger rule-entra-rogue-device-name-and-default-build.yml. This is very rare in production.
- Legitimate scripts using the python-requests library version 2.32.5 against Microsoft Graph or Entra will trigger rule-entra-python-requests-signin-user-agent.yml. Check whether the account is a known automation or developer account.
- Device code authentication is legitimate for some CLI tools and smart TVs. Query 3 will produce hits for users who regularly use these tools. Look for users with no history of device code sign-ins.
- The five published IPs are shared hosting and rotate every few days. Do not block them permanently; use them only for historical hunting.
- Coverage gap: if the actor changes the naming pattern or build number, rule-entra-rogue-device-name-and-default-build.yml will not fire. Huntress states this is possible [S1].
- Coverage gap: Defender raises an incident only for connected tenants. Only 36 of 305 organisations in the Huntress study had Defender connected [S1].

## Triage steps

1. For a hit on rule-entra-rogue-device-name-and-default-build.yml or Query 1: identify the device name, the owner, and the registration time. Check whether the device name matches the MH- or DESKTOP- pattern and whether the build is 10.0.19041.928.
2. Preserve the audit log entry and all sign-in logs for the owner around the registration time. Export the data before deleting the device.
3. For a hit on rule-entra-python-requests-signin-user-agent.yml or Query 2: check whether the user account is a known automation account. If not, treat as suspicious.
4. For a hit on Query 3: check whether the user has a history of device code sign-ins. If not, treat as suspicious.
5. If confirmed: revoke sessions for the affected user, delete the rogue device from Entra ID, then reset the user's credentials. Do not reset credentials before deleting the device; the PRT survives a password reset [S1].
6. Escalate if the device name appears in more than one tenant or if multiple users in the same organisation are affected.

## Validation notes

Sigma rules checked with sigma-cli 3.1.0 using `sigma check --fail-on-error --fail-on-issues` (0 errors, 0 issues) and converted without errors with: `sigma convert -t splunk --without-pipeline`. The query files were generated into the queries folder by `scripts/convert_queries.py`. The KQL and SPL files are hand written starting points. None of this was run against live data, a test tenant or a lab, so expect to tune it. Entra audit and sign-in field names (TargetResources, UserAgent, AuthenticationProtocol) differ between connectors and export methods. Confirm them against your own tables before relying on the rules.

## Credits and licence

- Rules: Detection Rule License (DRL) 1.1. Queries and this README: MIT.
- Author: Cyber-Threat.net Hunt Lab.
