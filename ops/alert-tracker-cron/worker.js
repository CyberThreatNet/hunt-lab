/**
 * Cloudflare Worker cron backstop for the Hunt Lab Alert Tracker feed.
 *
 * GitHub's schedule event has not been reliable for this repository. This
 * Worker runs at 05:18, 11:18, 17:18 and 23:18 UTC and starts the
 * "Alert Tracker feed" workflow on main via workflow_dispatch, unless a
 * schedule, workflow_dispatch or repository_dispatch run has already
 * started in the last 20 minutes. The feed publish step is itself
 * idempotent: it does not push a new alert-tracker-data commit when the
 * data is unchanged.
 *
 * The GitHub fine-grained PAT is the Worker secret HUNT_LAB_ACTIONS_PAT.
 * It is not in this file. HTTP requests to the Worker always return 404;
 * only the cron trigger starts a run.
 */
const OWNER = "CyberThreatNet";
const REPO = "hunt-lab";
const WORKFLOW = "alert-tracker-feed.yml";
const REF = "main";
const RECENT_MS = 20 * 60 * 1000;
const API = "https://api.github.com";

function apiHeaders(token) {
  return {
    Authorization: `Bearer ${token}`,
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "hunt-lab-alert-tracker-cron",
  };
}

async function recentRun(token) {
  const url = `${API}/repos/${OWNER}/${REPO}/actions/workflows/${WORKFLOW}/runs?per_page=15`;
  const res = await fetch(url, { headers: apiHeaders(token) });
  if (!res.ok) {
    throw new Error(`list runs failed: ${res.status}`);
  }
  const data = await res.json();
  const cutoff = Date.now() - RECENT_MS;
  const events = new Set(["schedule", "workflow_dispatch", "repository_dispatch"]);
  const usable = new Set(["success", "neutral", "in_progress", "queued", "waiting"]);
  for (const run of data.workflow_runs || []) {
    if (!events.has(run.event)) continue;
    const state = run.status === "completed" ? run.conclusion : run.status;
    if (!usable.has(state)) continue;
    const started = Date.parse(run.run_started_at || run.created_at);
    if (!Number.isNaN(started) && started >= cutoff) {
      return run;
    }
  }
  return null;
}

async function dispatch(token) {
  const url = `${API}/repos/${OWNER}/${REPO}/actions/workflows/${WORKFLOW}/dispatches`;
  const res = await fetch(url, {
    method: "POST",
    headers: { ...apiHeaders(token), "Content-Type": "application/json" },
    body: JSON.stringify({ ref: REF }),
  });
  if (res.status !== 204 && res.status !== 200) {
    const text = await res.text();
    throw new Error(`dispatch failed: ${res.status} ${text.slice(0, 300)}`);
  }
}

async function tick(env) {
  const token = env.HUNT_LAB_ACTIONS_PAT;
  if (!token) {
    console.log("HUNT_LAB_ACTIONS_PAT is not set; skipping dispatch");
    return;
  }
  const existing = await recentRun(token);
  if (existing) {
    console.log(
      `skip: recent ${existing.event} run ${existing.id} status=${existing.status}`,
    );
    return;
  }
  await dispatch(token);
  console.log("dispatched workflow_dispatch on main");
}

export default {
  async scheduled(_event, env) {
    await tick(env);
  },
  async fetch() {
    return new Response("Not found", { status: 404 });
  },
};
