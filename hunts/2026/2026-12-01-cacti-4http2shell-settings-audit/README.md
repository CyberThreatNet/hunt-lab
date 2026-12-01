# Hunt: Cacti 4HTTP2SHELL settings audit (GHSA-5x85-g4vc-gq53)

Companion Alert is in review on Cyber-Threat.net, proposed slug `cacti-4http2shell-ghsa-5x85`. The link will be added when the article is published.

> **Status:** Experimental; defensive SQL audit only; untested against a live Cacti database.

| | |
|---|---|
| **Hunt ID** | 2026-12-01-cacti-4http2shell-settings-audit |
| **Date** | 1 December 2026 |
| **Status** | Experimental |
| **Platforms** | Cacti 1.2.31 and earlier; MySQL or MariaDB `settings_user` table |
| **ATT&CK** | T1190 Exploit Public-Facing Application, T1078 Valid Accounts |
| **CVEs** | None assigned. Vendor advisory GHSA-5x85-g4vc-gq53 |
| **Files** | audit-settings-user.sql, sources.md, README.md |

## Hypothesis

If someone has tried the 4HTTP2SHELL or 4HTTP2ROOT chain, or the authenticated path in GHSA-5x85-g4vc-gq53, numeric display preferences in `settings_user` may hold values that are not plain integers.

## Threat context

Cacti published GHSA-5x85-g4vc-gq53 on 29 November 2026: an authenticated SQL injection that lets a default Normal User become administrator and, through intended admin features, run commands on the Cacti server. CVSS 3.1 score 8.8. Affected: 1.2.31 and earlier. The named fix is 1.2.32, which was not released as of 1 December 2026. Apply the 1.2.31 maintenance patch from the advisory. A public chain can work without logging in if Guest access is on. Previdian observed 1,841 exploitation attempts from 111 source addresses against honeypots between 27 and 30 November 2026, but has not confirmed successful command execution on production systems. Not in CISA KEV (catalogue 2026.11.30, checked 1 December 2026).

## How to use this pack

1. Back up the application and database, then apply the 1.2.31 maintenance patch from the advisory. Do not wait for 1.2.32.
2. Set Guest User to No User under Console, Configuration, Settings, Authentication.
3. Restrict the Cacti web interface to a trusted network or VPN, and limit Update Profile rights on untrusted accounts until patched.
4. Run `audit-settings-user.sql` as a read-only query. The preference names come from the vendor advisory. A hit is a lead, not proof of successful command execution.
5. Review polling configuration and unusual process activity, as Previdian recommends. This pack does not invent poller table queries.

## What this pack does not include

No Sigma rule and no proof of concept. There is no CVE, and we are not publishing request paths or injection strings.

## Credits and licence

Audit field names from the Cacti advisory. Files are licensed under MIT.

## Sources

See [sources.md](sources.md).
