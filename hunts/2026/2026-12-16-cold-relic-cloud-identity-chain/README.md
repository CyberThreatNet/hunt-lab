# Hunt: COLD RELIC chained cloud identity compromise: MFA fatigue, OAuth abuse, Customer Takeout, bulk cloud download, and passkey persistence across resets

> **Status:** Experimental: untested against a live environment. Sigma checked; KQL and SPL not run against live data.

| | |
|---|---|
| **Hunt ID** | 2026-12-16-cold-relic-cloud-identity-chain |
| **Date** | 16 December 2026 |
| **Status** | Experimental |
| **Platforms** | Google Workspace (Admin audit logs, Drive logs, OAuth logs); Microsoft Entra ID (SigninLogs, AuditLogs); Microsoft 365 (CloudAppEvents, OfficeActivity); Microsoft Sentinel; Splunk |
| **ATT&CK** | T1621 Multi-Factor Authentication Request Generation; T1098.005 Account Manipulation: Device Registration; T1114.002 Email Collection: Remote Email Collection; T1528 Steal Application Access Token; T1119 Automated Collection; T1530 Data from Cloud Storage; T1087.004 Account Discovery: Cloud Account; T1562.008 Impair Defenses: Disable or Modify Cloud Logs/Alerts; T1083 File and Directory Discovery; T1552.001 Unsecured Credentials: Credentials In Files |
| **CVEs** | n/a |
| **Files** | rule-mfa-fatigue-then-success.yml, rule-device-passkey-enrolment-after-phish.yml, rule-customer-takeout-initiated.yml, rule-oauth-broad-mail-scope-unapproved-client.yml, query.kql, query.spl, sources.md, README.md |

## Hypothesis

An attacker who has obtained stolen credentials will use MFA push-notification fatigue to gain access, then register a new device or passkey to persist even after password resets. Once inside, the attacker will initiate a Customer Takeout to export domain-wide data, authorise broad-scope OAuth grants to sync email to external clients, and perform bulk downloads from cloud storage. In telemetry this appears as a burst of failed MFA challenges followed by a success from the same IP, then new device or passkey enrolment events, Customer Takeout creation, unexpected OAuth authorisations with broad mail scopes, and spikes in Drive download events, all potentially originating from residential proxy IPs geolocated near the victim.

## Threat context

- Google tracks COLD RELIC (formerly COLDRIVER/UNC4057, also known as Star Blizzard, Callisto, Gossamer Bear) as a Russian state-sponsored threat group operating within Russia's Federal Security Service (FSB) [S1].
- COLD RELIC has been active since at least 2015 and remains active as of November 2026 [S1].
- In Case 1 (late 2025), COLD RELIC used residential proxy networks geolocated near the victim to evade impossible-travel heuristics, then used MFA push-notification fatigue to gain access with stolen Super Admin credentials [S2].
- COLD RELIC registered a new device model, used passkeys, MFA backup codes, and rogue MFA devices to retain access. Unrevoked passkeys persisted across password and session resets [S2].
- With Super Admin access in Case 1, COLD RELIC downloaded the entire organisation's cloud storage, exported full employee lists, initiated a domain-wide Customer Takeout (logged as CUSTOMER_TAKEOUT_CREATED), and deleted Alert Center notifications to remove forensic evidence [S3].
- In Case 2 (2026), COLD RELIC impersonated an employee from the first victim organisation over an encrypted messaging app to phish the second organisation's Entra ID credentials [S4].
- COLD RELIC used a compromised website as the first link in phishing chains, which redirected to the real phishing domain to hide it and fingerprint visitors before deciding whether to redirect [S4].
- After authentication in Case 2, COLD RELIC registered a new MFA device in the SSO solution and performed a bulk download of files accessible in the compromised user's cloud drive [S5].
- The messaging-app account used to start the Case 2 conversation had its profile name changed to a different persona, which GTIG suspects was used to target other organisations in the same professional network [S5].

The specific victim organisation names, victim counts, data volumes, confirmed infrastructure indicators (IPs, domains, hashes), exact phishing URLs, redirector URLs, and any CVEs were not reported in the GTIG blog [S1][S2][S3][S4][S5]. The GTIG detection opportunities described in this pack are behavioural patterns derived from reported COLD RELIC activity, not confirmed indicators from these two cases. Attackers can and do change tactics.

**IOCs:** No confirmed infrastructure indicators (IPs, domains, hashes) were published by GTIG for these two cases. The detection opportunities in this pack are generic behavioural patterns based on reported COLD RELIC techniques.

## How to use this pack

1. Review all recently enrolled MFA devices and passkeys across Google Workspace and Microsoft Entra ID, especially on administrative accounts. Remove any unauthorised passkeys, backup codes, or MFA devices [S6].
2. Audit all third-party OAuth grants in Google Workspace and Microsoft Entra ID. Revoke unexpected OAuth authorisations, especially those granting broad mail scopes to unapproved clients [S6][S7].
3. Run rule-mfa-fatigue-then-success.yml and rule-device-passkey-enrolment-after-phish.yml across your identity provider logs. Look for a burst of failed MFA challenges followed by a success, then a new device or passkey registration from the same IP [S7].
4. Run rule-customer-takeout-initiated.yml and rule-oauth-broad-mail-scope-unapproved-client.yml on Google Workspace Admin and OAuth logs [S7].
5. Review Drive download activity for spikes by a single user, especially from non-corporate ASNs or known residential proxies [S7]. If a suspicious bulk download is found, treat all credentials, sessions, and OAuth tokens for the affected user as compromised. Revoke all active sessions, refresh tokens, and third-party OAuth permissions across both Google Workspace and Microsoft Entra ID. Password resets alone are not sufficient [S6].
6. Enrich authentication logs with residential proxy and VPN IP reputation. Alert on sudden residential ASN shifts for privileged accounts. Apply conditional access to block or detect logons from known proxy networks [S6].
7. Check whether any of your contacts or partners were recently compromised, especially if they share professional networks with you. COLD RELIC chains compromises across organisations in the same network [S1][S5].

## Data sources and tables

| File | Data source | Requirement |
|---|---|---|
| rule-mfa-fatigue-then-success.yml | Windows Security Event Log | EventIDs 4624, 4625, 46525 |
| rule-device-passkey-enrolment-after-phish.yml | Microsoft Entra ID AuditLogs and SigninLogs | AuditLogs with OperationName RegisterDevice or RegisterPasskey; SigninLogs with UserPrincipalName, IPAddress |
| rule-customer-takeout-initiated.yml | Google Workspace Admin audit logs | eventName CUSTOMER_TAKEOUT_CREATED |
| rule-oauth-broad-mail-scope-unapproved-client.yml | Google Workspace OAuth logs | eventName Authorize with scope containing https://mail.google.com/ |
| (no dedicated rule file) | Google Workspace Drive logs | Use query.kql query 5 or query.spl query 5 for Drive download spike detection |
| query.kql | Microsoft Sentinel tables: SigninLogs, AuditLogs, GoogleWorkspaceAdminLogs, CloudAppEvents | Tables ingested and available in Sentinel workspace |
| query.spl | Splunk index=* with sourcetypes ms:azure:activity, google:workspace:admin, o365:management | Replace index=* with your actual index names; queries 2 and 4 have no direct SPL equivalent in standard schema, use KQL versions or build custom Splunk searches based on your Entra ID and Google Workspace log sources |

## ATT&CK mapping

| ID | Technique | Where it shows in this pack |
|---|---|---|
| T1621 | Multi-Factor Authentication Request Generation | rule-mfa-fatigue-then-success.yml, query.kql query 1, query.spl query 1 |
| T1098.005 | Account Manipulation: Device Registration | rule-device-passkey-enrolment-after-phish.yml, query.kql query 2 |
| T1114.002 | Email Collection: Remote Email Collection | rule-oauth-broad-mail-scope-unapproved-client.yml, query.kql query 4 |
| T1528 | Steal Application Access Token | rule-oauth-broad-mail-scope-unapproved-client.yml |
| T1119 | Automated Collection | rule-customer-takeout-initiated.yml, query.kql query 3, query.spl query 3 |
| T1530 | Data from Cloud Storage | query.kql query 5, query.spl query 5 |
| T1087.004 | Account Discovery: Cloud Account | Not directly detected in this pack; GTIG reports User List Download in Admin logs [S7] |
| T1562.008 | Impair Defenses: Disable or Modify Cloud Logs/Alerts | Not directly detected in this pack; GTIG reports COLD RELIC viewed, modified, and deleted Alert Center notifications [S3] |
| T1083 | File and Directory Discovery | Not directly detected in this pack; GTIG reports Drive Item search for terms such as .pst, .bak, password, cred [S7] |
| T1552.001 | Unsecured Credentials: Credentials In Files | Not directly detected in this pack; GTIG reports targeted cloud-drive access to documents about credentials [S3] |

## Tuning and false positives

- Correlation: rule-mfa-fatigue-then-success and rule-device-passkey-enrolment-after-phish list the relevant sign-in and enrolment events. Sigma cannot tie them to the same user, so correlate by user and IP in your SIEM. Query 1 in query.kql does the MFA fatigue correlation.
- Tuning: rule-oauth-broad-mail-scope-unapproved-client matches every new OAuth authorisation with broad mail scope. Exclude your approved OAuth client IDs with a client_id filter.

- Legitimate users who mistype MFA prompts will trigger the MFA fatigue rule. Baseline your normal MFA failure rates and tune the 5-minute correlation window to your environment.
- Users travelling or using new devices will trigger the device/passkey enrolment rule. Correlate with known travel patterns and VPN usage before escalating.
- Administrators legitimately using Customer Takeout for backup or migration will trigger that rule. Baseline normal usage and alert on unexpected initiations, especially from non-corporate IPs.
- Users installing approved email clients will trigger the OAuth broad mail scope rule. Maintain an allowlist of approved OAuth clients for your organisation.
- Bulk download thresholds need tuning to your baseline. The default threshold of 50 downloads per hour may be too low or too high depending on your user population.
- COLD RELIC uses residential proxies geolocated near the victim to evade impossible-travel heuristics [S2]. Standard geo-velocity detections will not catch this. You must enrich authentication logs with residential proxy and VPN IP reputation data.
- The MFA fatigue then device enrolment sequence cannot be expressed in a single Sigma rule across different log sources. Use the KQL or SPL correlation searches to chain events across SigninLogs and AuditLogs.
- Coverage gaps: this pack does not detect COLD RELIC phishing emails directly, does not detect messaging-app persona changes, and does not detect Alert Center notification tampering. These require separate detections.

## Triage steps

1. When you get a hit, preserve the user's active sessions, OAuth tokens, and device enrolment history immediately. Do not reset the password first, because password resets do not revoke passkeys or OAuth tokens [S6].
2. Check whether the affected user's account has recently been used to contact other users or external partners, especially if those contacts share professional networks with the victim [S1][S5].
3. Review all MFA devices and passkeys enrolled for the affected account. Remove any unauthorised passkeys, backup codes, or MFA devices [S6].
4. Audit all third-party OAuth grants for the affected account. Revoke unexpected OAuth authorisations, especially those granting broad mail scopes to unapproved clients [S6][S7].
5. If a Customer Takeout was initiated, identify what data was exported and whether it included credentials, email archives, or personnel information [S3].
6. Escalate to your incident response team if you find evidence of credential theft, unauthorised data export, or chaining to other organisations in the same professional network.

## Validation notes

Sigma rules checked with sigma-cli 3.1.0 using `sigma check --fail-on-error --fail-on-issues` (0 errors, 0 issues) and converted without errors with: `sigma convert -t splunk --without-pipeline`. The query files were generated into the queries folder by `scripts/convert_queries.py`. The KQL and SPL files are hand written starting points. None of this was run against live data, a test tenant or a lab, so expect to tune it. Check every statement against the sources listed before publishing.

## Credits and licence

- Rules: Detection Rule License (DRL) 1.1. Queries and this README: MIT.
- Author: Cyber-Threat.net Hunt Lab.
