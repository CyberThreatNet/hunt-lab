# Hunt: React2Keys, theft of env and .env secrets after React2Shell (CVE-2025-55182)

Companion Alert is in review on Cyber-Threat.net, proposed slug `react2keys-cve-2025-55182-credential-theft`. The link will be added when the article is published.

> **Status:** Experimental; Sigma checked; KQL, host-check and rotation steps untested against live data.

| | |
|---|---|
| **Hunt ID** | 2026-12-01-react2keys-nodejs-env-secret-theft |
| **Date** | 1 December 2026 |
| **Status** | Experimental |
| **Platforms** | Linux and Windows hosts running Node.js or Next.js; file events on authorized_keys; process creation |
| **ATT&CK** | T1190 Exploit Public-Facing Application, T1552.001 Credentials In Files, T1098.004 SSH Authorized Keys |
| **CVEs** | CVE-2025-55182 |
| **Files** | rule-react2keys-ssh-foothold.yml, rule-nodejs-env-file-collection.yml, query.kql, host-check.sh, triage.md, sources.md, README.md |

## Hypothesis

If a Next.js or React Server Components host was exploited with React2Shell, including during the React2Keys campaign, we may see a Node.js process collecting `.env` or `.env.*` files through a child shell or transfer tool, and we may find a planted SSH public key in `authorized_keys`.

## Threat context

CloudSEK reported on 30 November 2026 that a campaign named React2Keys stole more than 50,000 credentials from more than 19,000 victims, affecting infrastructure tied to more than 400 organisations. The operation exploited CVE-2025-55182 (React2Shell). CloudSEK says the payload harvested environment variables and secret files, including `.env` and non-standard `.env.*` files, and appended an SSH public key to `authorized_keys`. SecurityWeek, citing CloudSEK, dates the operation from 9 to 19 November 2026. The React team rates the flaw CVSS 10.0. CISA added CVE-2025-55182 to KEV on 5 December 2025 (due 12 December 2025; ransomware use Known). Catalogue 2026.11.30 was checked on 1 December 2026.

## How to use this pack

1. Patch React Server Components packages to 19.0.1, 19.1.2, 19.2.1 or later, and install the latest patched Next.js release in your line (see the React advisory).
2. Run `host-check.sh` on Linux hosts, or otherwise search every `authorized_keys` file for the published comment `bluelocale-foothold` and the published key material in `rule-react2keys-ssh-foothold.yml`.
3. Run the two Sigma rules, or the KQL in `query.kql`, for the window from 9 November 2026 (or earlier, if your estate may have been unpatched before the campaign).
4. Work through the rotation checklist below and `triage.md`.

## Key rotation checklist

Patching the app is not enough. Stolen credentials still work. CloudSEK's advice, written as a checklist:

1. Check CloudSEK's exposure tool at https://exposure.cloudsek.com/react2keys with a domain or work email.
2. Rotate every environment variable and secret file on the host: cloud keys, AI provider keys, database credentials, registrar, payment and messaging tokens, and any secrets-manager gateway credential.
3. Do not stop if you find no static keys. Review Kubernetes service-account use, Amazon Elastic Kubernetes Service (EKS) Pod Identity and IAM Roles for Service Accounts (IRSA) activity, and Azure managed-identity token use.
4. Audit every `authorized_keys` file, cron jobs and SSH logins. Remove unknown keys after you have taken a copy for evidence.
5. Check cloud audit logs and AI-platform usage for unusual calls, new identities and unexpected instances.
6. Run apps as a non-root user, keep secrets per app, and avoid sharing hosts across applications.

## Caveats

- Many file-event sources do not include file content, so the SSH rule may miss a planted key unless command lines or a host search are available.
- The `.env` rule will miss in-process reads that never start a child process, and it will fire on some deploy scripts.
- Indicators appear only as CloudSEK published them. They were not invented.
- This pack contains no exploit code and no proof of concept.

## Credits and licence

Indicators from CloudSEK. Sigma rules are licensed under DRL 1.1. All other files are licensed under MIT.

## Sources

See [sources.md](sources.md).
