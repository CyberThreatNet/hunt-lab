# Alert Tracker feed cron backstop

Cloudflare Worker that starts the Hunt Lab [Alert Tracker feed](../../.github/workflows/alert-tracker-feed.yml) workflow if GitHub's own `schedule` event does not.

The GitHub cron on main stays in place (05:13, 11:13, 17:13 and 23:13 UTC). This Worker runs five minutes later, at 05:18, 11:18, 17:18 and 23:18 UTC. If a `schedule`, `workflow_dispatch` or `repository_dispatch` run has already started in the last 20 minutes, the Worker does nothing. The feed job also skips publishing when the data has not changed.

## Secret

The Worker reads a single secret, `HUNT_LAB_ACTIONS_PAT`. That value is a fine-grained GitHub personal access token, limited to Actions (read and write) on `CyberThreatNet/hunt-lab` only. It is stored only as a Cloudflare Worker secret, never in this repository.

## Deploy

The live Worker name is `hunt-lab-alert-tracker-cron`. After changing `worker.js`, upload it to that script and keep the cron `18 5,11,17,23 * * *`. The Worker has no public trigger: its HTTP handler returns 404.
