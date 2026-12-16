# Hunt: SSO vishing and account takeover (O-UNC-053, INCEPTION): Okta password reset, factor change and look-alike "legal" domains

> **Status:** Experimental: untested against a live environment. Sigma checked; KQL and SPL not run against live data.

| | |
|---|---|
| **Hunt ID** | 2026-12-16-okta-sso-vishing-inception-account-takeover |
| **Date** | 16 December 2026 |
| **Status** | Experimental |
| **Platforms** | Okta System Log (Splunk or Sentinel), proxy and DNS logs, Microsoft Defender XDR network events |
| **ATT&CK** | T1566 Phishing (voice phishing: T1566.004 Spearphishing Voice); T1078 Valid Accounts; T1556.006 Modify Authentication Process: Multi-Factor Authentication; T1665 Hide Infrastructure |
| **CVEs** | n/a |
| **Files** | rule-okta-mfa-factor-activated.yml, rule-okta-mfa-factor-reset-all.yml, rule-legal-themed-lookalike-domain-proxy.yml, query.kql, query.spl, sources.md, README.md |

## Hypothesis

An attacker uses voice phishing to trick a user into resetting their password and then social-engineering them into activating or resetting MFA factors, giving the attacker valid SSO credentials. In telemetry this appears as a password reset event followed by a factor activation or factor reset event for the same user within a short window, often alongside DNS or proxy hits to look-alike domains using a "legal" theme.

## Threat context

- Okta tracks cluster O-UNC-053, active since March 2026, running multi-stage social engineering and credential harvesting campaigns across many sectors [S1].
- Callers impersonate support staff via vishing to push users into urgent password resets [S1].
- The phishing kit harvests username and password, then prompts for MFA factors to steal SSO credentials while the operator talks the user into sharing one-time passcodes and approving push notifications [S1].
- The kit cannot bypass phishing-resistant authentication such as Okta FastPass and FIDO2/WebAuthn passkeys [S1].
- On success, operators reach SaaS apps and steal data for extortion [S1].
- In November 2026 victims began appearing on a new leak site branded INCEPTION [S1].
- Phishing domain patterns as of November 2026: legal-<target>.com, legaldept-<target>.com, <target>.legal, <target>-legal.com [S1].
- The "legal" theme began in late October 2026; the theme changes about every 4 to 6 weeks [S1].
- Infrastructure uses Cloudflare name servers and Cloudflare fronting (AS13335); for account takeovers the actor used ASNs 19318, 210558 and 399486 [S1].
- Infrastructure was registered 6 to 19 days before targets appeared on the INCEPTION site [S1].

The vishing tactics, domain patterns and ASN pivots are reported by Okta Threat Intelligence [S1]. The Okta System Log event types used in the SPL queries (user.account.reset_password, user.mfa.factor.activate, user.mfa.factor.reset_all, user.session.start) are generic event types and must be confirmed against the Okta event types reference [S3]. The help desk advice to pause phone-initiated password and MFA resets is a GENERIC pattern, not a specific recommendation from any source.

**IOCs:** No specific domain names or IP addresses were published in the public part of Okta's report. The published indicators are the four domain name patterns and three ASNs (19318, 210558, 399486) [S1]. Detailed indicators are available to Okta customers through the Okta Trust Center.

## How to use this pack

1. Identify users who are not yet enrolled in phishing-resistant authentication (FastPass, passkeys, smart cards). This is the primary control; the kit cannot bypass these methods [S1].
2. Run the SPL correlation search in query.spl (Search 1) against your Okta System Log to find users who had a password reset followed by a factor activation or reset within a 30-minute window. Note: the field for the affected user may be target rather than actor for admin-initiated resets, so test on your data.
3. Run the ASN pivot search in query.spl (Search 2) to identify sign-ins originating from ASNs 19318, 210558 or 399486.
4. Review alerts from rule-okta-mfa-factor-activated.yml and rule-okta-mfa-factor-reset-all.yml. These are single-event rules with low and medium severity respectively; use them only alongside the SPL correlation to reduce noise.
5. Hunt DNS and proxy logs for look-alike domains matching the four published patterns using rule-legal-themed-lookalike-domain-proxy.yml and query.kql. Expect many false positives for the .legal pattern; match only with the Okta timeline.
6. If a hit correlates with a vishing report or suspicious Okta events: revoke sessions, reset factors, and review SaaS download and export activity in the window after takeover.
7. As a generic control: advise the help desk to pause password and MFA resets that arrive by phone until the caller is verified out of band.

## Data sources and tables

| File | Data source | Requirement |
|---|---|---|
| rule-okta-mfa-factor-activated.yml | Okta System Log | Okta add-on or equivalent; eventType field available |
| rule-okta-mfa-factor-reset-all.yml | Okta System Log | Okta add-on or equivalent; eventType field available |
| rule-legal-themed-lookalike-domain-proxy.yml | Proxy logs | Proxy logs with cs-host field |
| query.kql | Microsoft Defender XDR | DeviceNetworkEvents table; RemoteUrl field |
| query.spl | Okta System Log (Splunk) | Okta add-on; sourcetype OktaIM2:log; adjust field names to your environment |

## ATT&CK mapping

| ID | Technique | Where it shows in this pack |
|---|---|---|
| T1566 | Phishing | rule-legal-themed-lookalike-domain-proxy.yml; query.kql Query 1 |
| T1566.004 | Spearphishing Voice | Context only; vishing is the initial vector [S1] |
| T1078 | Valid Accounts | rule-okta-mfa-factor-activated.yml; rule-okta-mfa-factor-reset-all.yml |
| T1556.006 | Modify Authentication Process: Multi-Factor Authentication | rule-okta-mfa-factor-activated.yml; rule-okta-mfa-factor-reset-all.yml |
| T1665 | Hide Infrastructure | rule-legal-themed-lookalike-domain-proxy.yml; ASN pivot in query.spl Search 2 |

## Tuning and false positives

- rule-okta-mfa-factor-activated.yml fires on every normal user enrolment. Use only next to a password reset for the same user within a short window.
- rule-okta-mfa-factor-reset-all.yml fires on helpdesk resets for lost phones. Verify with the user by a known channel before escalating.
- rule-legal-themed-lookalike-domain-proxy.yml will match many genuine law firms, legal departments and legal technology vendors, especially the .legal pattern. Treat as a lead only and match to a vishing report or Okta event.
- query.kql Query 1: reduce noise by excluding domains your organisation or its law firms use.
- The Okta event types used in the SPL queries are generic. Confirm them in the Okta event types reference [S3] before relying on them.
- Coverage gap: the kit does not defeat passkeys or FastPass, so enrolment coverage is the key control. Users not enrolled remain at risk.

## Triage steps

1. Check whether the affected user is enrolled in phishing-resistant authentication (FastPass, passkeys, smart cards). If not enrolled, treat as high priority.
2. Preserve Okta System Log events for the user: password reset, factor activation, factor reset, session start. Note timestamps and source IPs.
3. Review DNS and proxy logs for the user around the same time window for look-alike domain hits.
4. Check whether the source IP or ASN matches the published indicators (ASNs 19318, 210558, 399486).
5. If correlated with a vishing report or suspicious pattern: revoke all sessions for the user, reset MFA factors, and review SaaS download and export activity in the window after takeover.
6. Escalate to incident response if data exfiltration is suspected or if multiple users are affected.

## Validation notes

Sigma rules checked with sigma-cli 3.1.0 using `sigma check --fail-on-error --fail-on-issues` (0 errors, 0 issues) and converted without errors with: `sigma convert -t splunk --without-pipeline`. The query files were generated into the queries folder by `scripts/convert_queries.py`. The KQL and SPL files are hand written starting points. None of this was run against live data, a test tenant or a lab, so expect to tune it. Okta System Log event type names used here are the generic ones. Confirm them in the Okta event types reference (developer.okta.com/docs/reference/api/event-types/) and the field names in your Okta add-on.

## Credits and licence

- Rules: Detection Rule License (DRL) 1.1. Queries and this README: MIT.
- Author: Cyber-Threat.net Hunt Lab.
