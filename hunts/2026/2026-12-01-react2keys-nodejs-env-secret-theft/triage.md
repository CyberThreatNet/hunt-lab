# Triage

1. Confirm the host runs Node.js or Next.js, and record the React Server Components and Next.js versions against the React advisory.
2. If the SSH foothold rule or host-check.sh hits, treat the account as compromised. Remove the published key only after you have captured a copy for evidence, then rotate all secrets on the host. Patching the app does not remove this key.
3. If the .env collection rule hits, capture the full parent and child command lines. Check whether the child was a normal deploy script before you treat it as theft.
4. Work through the key rotation checklist in the README, including cloud, AI, database, registrar, payment and secrets-manager credentials, plus Kubernetes and managed-identity tokens.
5. Review authorized_keys, cron and SSH logs on every account on the host, not only the application user.
