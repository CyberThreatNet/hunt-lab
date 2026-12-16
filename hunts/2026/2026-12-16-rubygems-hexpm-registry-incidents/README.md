# Hunt: RubyGems.org and Hex.pm registry incidents: gem-push YAML tag injection, Erlang term deserialisation and supply chain follow-on checks

> **Status:** Experimental: untested against a live environment. Sigma checked; KQL and SPL not run against live data.

| | |
|---|---|
| **Hunt ID** | 2026-12-16-rubygems-hexpm-registry-incidents |
| **Date** | 16 December 2026 |
| **Status** | Experimental |
| **Platforms** | Self-hosted RubyGems.org deployments; Elixir/Hex infrastructure; Elixir application servers using Ash, db_connection or flop; Ruby runtimes on any platform; SIEM or log aggregation with web server logs, process events and package registry audit logs |
| **ATT&CK** | T1195.002 Supply Chain Compromise: Compromise Software Supply Chain; T1190 Exploit Public-Facing Application; T1059.007 Windows Command Shell (or T1059.004 Unix Shell depending on host OS) |
| **CVEs** | CVE-2026-129514, CVE-2026-124283, CVE-2026-133555, CVE-2026-130411 |
| **Files** | rule-hexpm-erlang-struct-deserialisation.yml, rule-rubygems-regexp-tag-rejection.yml, rule-elixir-mix-local-hex-update.yml, rule-ash-db-connection-flop-version-check.yml, query.kql, query.spl, sources.md, README.md |

## Hypothesis

An attacker targets a package registry or an Elixir application by sending crafted requests that exploit deserialisation or YAML tag injection flaws, or by pushing a malicious gem through a vulnerable validator. In telemetry this appears as HTTP 400 or 422 responses on registry API endpoints where the request body contains suspicious content such as `__struct__` or `!ruby/regexp`, followed by process events showing package manager update commands and inventory records showing vulnerable library versions still in use.

## Threat context

- On 26 November 2026, GitHub Advisory GHSA-7h7w-m82c-x2xg was published. The RubyGems.org gem-push validator ignored the `!ruby/regexp` YAML tag during schema checks. Severity Critical, CVSS v4 9.0, CWE-502. No CVE assigned [S1].
- On Ruby 4.0.9, chaining with a memory corruption bug in the Ruby regexp compiler gave remote code execution with the privileges of the gem-upload worker, in local testing only, not against the live service [S1].
- The validation fix entered the public repository on 4 November 2026 (UTC). Review of production telemetry and 29,100 gems published between 5 October and 4 November 2026 found no direct evidence of exploitation. Log retention and unlogged upload payloads do not rule out earlier attempts [S2].
- On 18 November 2026, Ruby-lang.org reported seven vulnerabilities in the regexp engine and string case conversion. Fixed in Ruby 4.0.10, 3.4.13 and 3.3.14. Ruby 3.2 and earlier are end of life and receive no fix. CVE IDs requested, not yet assigned [S3].
- On 23 November 2026, an unauthorised third party exploited a hex.pm flaw to run commands on Hex web servers. Blocked and fixed within 20 minutes. CVE-2026-129514, CVSS v4 10.0, CWE-502, actively exploited [S4][S5].
- No evidence of package changes, database changes or lasting access was found. Database reads are not logged, so access to email addresses, password hashes, API key hashes, 2FA secrets, sessions and audit logs cannot be ruled out [S4].
- Ash, db_connection and flop had the same deserialisation class as CVE-2026-129514. Fixed in ash 3.38.0, db_connection 2.10.3, and flop 0.26.7/0.27.3/0.28.1/0.29.2 [S5].
- A separate race condition in OIDC API key roles (GHSA-cw52-7rxr-gqh7, Moderate, CVSS v4 5.9) allows a single-use OIDC token to be replayed to mint several API keys. Needs code execution in a maintainer CI. Raced keys last at most a day [S7].

The RubyGems.org flaw is reported as Critical but code execution was demonstrated only in local testing, not against the live service. No exploitation was found in production telemetry. The Hex.pm incident is reported as actively exploited and blocked within 20 minutes, with no package changes or lasting access found. The Sigma rules in this pack are log patterns derived from the named sources. Attackers can change request shape, so these patterns may not cover all variations. A clean result does not prove a system was not probed.

**IOCs:** No indicators of compromise in a form safe to copy were published for either incident.

## How to use this pack

1. If you run a self-hosted RubyGems.org deployment, update to a commit containing the fix for GHSA-7h7w-m82c-x2xg [S1]. The hosted service is patched; only self-hosted instances need action.
2. Update Ruby to 4.0.10, 3.4.13 or 3.3.14 depending on your current version [S3]. Ruby 3.2 and earlier are end of life and receive no fix; plan migration.
3. If you use Elixir with Hex.pm, change your password, reset 2FA at hex.pm/dashboard/security, and update your Hex client with `mix local.hex --force` when the new signing release is available [S6]. Until then, use only repo.hex.pm, not third-party mirrors.
4. Update Ash to 3.38.0 or later, db_connection to 2.10.3 or later, and flop to 0.26.7, 0.27.3, 0.28.1 or 0.29.2 depending on your current version [S5]. These are the same deserialisation class as CVE-2026-129514.
5. Manually review your package registry audit logs for any gem or package published between 5 October and 4 November 2026 that may have used the `!ruby/regexp` YAML tag [S1][S2]. This step is out of scope for automated detection in this pack. The advisory does not say whether exploitation occurred before the fix.
6. Run `rule-rubygems-regexp-tag-rejection.yml` (or KQL/SPL query 1) to identify blocked gem push attempts using the regexp tag against self-hosted RubyGems.org instances.
7. Run `rule-hexpm-erlang-struct-deserialisation.yml` (or KQL/SPL query 2) to identify blocked Erlang term deserialisation attempts against Hex infrastructure.
8. Run `rule-elixir-mix-local-hex-update.yml` (or KQL/SPL query 3) and `rule-ash-db-connection-flop-version-check.yml` (or KQL/SPL query 4) to confirm remediation was applied and identify systems still running vulnerable library versions.

## Data sources and tables

| File | Data source | Requirement |
|---|---|---|
| rule-hexpm-erlang-struct-deserialisation.yml | Web server logs with POST body capture | Fields: cs-uri-stem, RequestBody, sc-status |
| rule-rubygems-regexp-tag-rejection.yml | Web server logs with POST body capture | Fields: cs-uri-stem, RequestBody, sc-status |
| rule-elixir-mix-local-hex-update.yml | Process creation events | Fields: Image, CommandLine |
| rule-ash-db-connection-flop-version-check.yml | Package manager logs or custom inventory | Fields: message or PackageName, Version |
| query.kql | W3CIISLog, DeviceProcessEvents, PackageManagementOperational | Microsoft Sentinel or equivalent KQL platform |
| query.spl | iis, auditd/syslog, package_log | Splunk with matching sourcetypes |

## ATT&CK mapping

| ID | Technique | Where it shows in this pack |
|---|---|---|
| T1190 | Exploit Public-Facing Application | rule-hexpm-erlang-struct-deserialisation.yml, rule-rubygems-regexp-tag-rejection.yml, KQL queries 1 and 2, SPL queries 1 and 2 |
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | rule-elixir-mix-local-hex-update.yml, rule-ash-db-connection-flop-version-check.yml, KQL queries 3 and 4, SPL queries 3 and 4 |
(T1203 removed: the Ruby regexp memory corruption chain was demonstrated in local testing only and has no detection artefact in this pack.)
| T1059.004 / T1059.007 | Unix Shell / Windows Command Shell | rule-elixir-mix-local-hex-update.yml detects the mix command on both platforms |

## Tuning and false positives

- Rule A (Erlang struct deserialisation): legitimate Hex API calls should not contain `__struct__` in the request body. If your infrastructure uses a different parser, adjust the field names. Requires a log source that captures POST body content.
- Rule B (RubyGems regexp tag rejection): none expected. Legitimate gems do not use the `!ruby/regexp` tag. Requires a log source that captures POST body content.
- Rule C (`mix local.hex --force`): expected on systems where the update was run. Use as a checklist confirmation, not an alert.
- Rule D (vulnerable library versions): version strings may appear in build logs, dependency files or error messages. Correlate with actual runtime usage before escalating. The version list is not exhaustive; invert the logic in your own platform to alert on any version below the fixed version.
- Coverage gap: the RubyGems.org advisory does not say whether exploitation occurred before the fix. Log retention and unlogged upload payloads do not rule out earlier attempts [S2].
- Coverage gap: database reads during the Hex.pm incident are not logged. Access to email addresses, password hashes, API key hashes, 2FA secrets, sessions and audit logs cannot be ruled out [S4].
- Expected volume: low. These are targeted registry attacks, not broad scanning.

## Triage steps

1. Confirm the affected system is in scope: self-hosted RubyGems.org, Hex infrastructure, or an Elixir application using Ash, db_connection or flop.
2. Preserve web server logs, process creation events and package inventory records for the time window of the hit before making any changes.
3. Check whether the system has been patched: RubyGems.org fix commit applied, Ruby updated to 4.0.10/3.4.13/3.3.14, Ash/db_connection/flop updated to fixed versions.
4. If the hit shows a blocked attempt (HTTP 400 or 422), verify the fix is in place and no subsequent unblocked requests from the same source occurred.
5. If the hit shows a vulnerable library version still in use, schedule immediate update and verify after patching.
6. Escalate to incident response if the hit shows an unblocked exploit attempt, unexpected package changes, or credentials that may have been exposed.

## Validation notes

Sigma rules checked with sigma-cli 3.1.0 using `sigma check --fail-on-error --fail-on-issues` (0 errors, 0 issues) and converted without errors with: `sigma convert -t splunk --without-pipeline`. The query files were generated into the queries folder by `scripts/convert_queries.py`. The KQL and SPL files are hand written starting points. None of this was run against live data, a test tenant or a lab, so expect to tune it. Check every statement against the sources listed before publishing.

## Credits and licence

- Rules: Detection Rule License (DRL) 1.1. Queries and this README: MIT.
- Author: Cyber-Threat.net Hunt Lab.
