#!/usr/bin/env node
/**
 * release-await-ci.mjs — Poll GitHub Actions check runs until required checks succeed.
 *
 * Usage:
 *   node release-await-ci.mjs --sha <sha> --repo <owner/name> \
 *     --checks '["verify","commitlint","security"]' --timeout-seconds 2400 --interval-seconds 30
 *
 * Exit codes:
 *   0 — all required checks passed
 *   1 — timeout or failure
 *   2 — invalid args
 */
import { execFileSync } from 'node:child_process';

function run(args) {
  try {
    return execFileSync('gh', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  } catch (e) {
    return '';
  }
}

function parseArgs() {
  const args = process.argv.slice(2);
  const result = { sha: '', repo: '', checks: [], timeout: 2400, interval: 30 };
  for (let i = 0; i < args.length; i++) {
    switch (args[i]) {
      case '--sha': result.sha = args[++i]; break;
      case '--repo': result.repo = args[++i]; break;
      case '--checks': result.checks = JSON.parse(args[++i]); break;
      case '--timeout-seconds': result.timeout = parseInt(args[++i], 10); break;
      case '--interval-seconds': result.interval = parseInt(args[++i], 10); break;
      default: console.error(`Unknown arg: ${args[i]}`); process.exit(2);
    }
  }
  if (!result.sha || !result.repo || result.checks.length === 0) {
    console.error('Missing required args: --sha --repo --checks');
    process.exit(2);
  }
  return result;
}

async function main() {
  const { sha, repo, checks, timeout, interval } = parseArgs();
  const start = Date.now();
  const required = new Set(checks);

  console.log(`Polling checks for ${sha} on ${repo} (timeout ${timeout}s, interval ${interval}s)`);

  while (Date.now() - start < timeout * 1000) {
    const json = run(['api', `repos/${repo}/commits/${sha}/check-runs`, '--jq', '.check_runs[] | {name: .name, conclusion: .conclusion, status: .status}']);
    if (!json) {
      console.log('  No check runs yet, waiting...');
      await new Promise(r => setTimeout(r, interval * 1000));
      continue;
    }

    const runs = json.split('\n').filter(Boolean).map(l => JSON.parse(l));
    const byName = new Map();
    for (const r of runs) {
      const current = byName.get(r.name);
      // A cancelled run (e.g. superseded by a workflow_dispatch run on the
      // same SHA) must not hide a later/earlier successful run. Treat any
      // success as authoritative; otherwise keep the newest completed run.
      if (!current || r.conclusion === 'success' ||
          (current.conclusion !== 'success' && r.status === 'completed')) {
        byName.set(r.name, r);
      }
    }

    let allPassed = true;
    let anyPending = false;
    for (const check of required) {
      const run = byName.get(check);
      if (!run) {
        console.log(`  ${check}: pending (not started)`);
        allPassed = false;
        anyPending = true;
      } else if (run.status !== 'completed') {
        console.log(`  ${check}: ${run.status}`);
        allPassed = false;
        anyPending = true;
      } else if (run.conclusion === 'success') {
        console.log(`  ${check}: success`);
      } else if (run.conclusion === 'skipped') {
        // A skipped check (e.g. a CI job gated off for dev→main PRs) is not a
        // failure: the dev SHA already has green checks from its own push CI.
        // Keep polling so the push's successful run can be found — a skipped
        // run must never count as a pass, or the gate opens before CI runs.
        console.log(`  ${check}: skipped (continuing to poll)`);
        allPassed = false;
        anyPending = true;
      } else {
        console.log(`  ${check}: ${run.conclusion}`);
        console.error(`Check ${check} failed with conclusion: ${run.conclusion}`);
        process.exit(1);
      }
    }

    if (allPassed) {
      console.log('All required checks passed.');
      process.exit(0);
    }

    if (!anyPending) {
      // All required checks have completed but some failed
      process.exit(1);
    }

    await new Promise(r => setTimeout(r, interval * 1000));
  }

  console.error(`Timeout after ${timeout}s waiting for checks`);
  process.exit(1);
}

main().catch(e => { console.error(e); process.exit(1); });