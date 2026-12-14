import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const WORKFLOW = readFileSync(join(HERE, '..', 'workflows', 'ci.yml'), 'utf8');

/** Extracts the block of one job from the workflow, from its header to the next job. */
function jobBlock(name) {
  const lines = WORKFLOW.split('\n');
  const start = lines.findIndex((line) => line === `  ${name}:`);
  if (start < 0) return null;
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i++) {
    if (/^ {2}[a-z-]+:\s*$/.test(lines[i])) {
      end = i;
      break;
    }
  }
  return lines.slice(start, end).join('\n');
}

/** Every job the workflow declares (the jobs live under `jobs:`). */
function jobNames() {
  const lines = WORKFLOW.split('\n');
  const start = lines.findIndex((line) => line === 'jobs:');
  assert.ok(start >= 0, 'workflow must declare a jobs block');
  const names = [];
  for (let i = start + 1; i < lines.length; i++) {
    const m = /^ {2}([a-z-]+):\s*$/.exec(lines[i]);
    if (m) names.push(m[1]);
  }
  return names;
}

/**
 * The dev->main promotion opens a pull request whose head is `dev`, the very
 * branch the push event already verified. That PR fires a `pull_request`
 * event, so one commit produces two CI runs.
 *
 * The self-hosted runners are shared across the whole workspace and there are
 * only four of them. The push run's jobs hold all four until it finishes, so
 * the duplicate pull_request run never gets a runner: it queues for the whole
 * promotion and is cancelled when the PR merges. GitHub reports a run
 * cancelled before dispatch as a failure with zero jobs, which puts a red X
 * on every promotion PR.
 *
 * Skipping a few jobs does not help — the run still needs a runner for the
 * ones that remain. The whole workflow has to stand down for a head branch
 * the push event already covered.
 */
const PUSH_ALREADY_VERIFIED = "github.event_name != 'pull_request' || (github.head_ref != 'dev' && github.head_ref != 'main')";

test('every job stands down for a pull request the push event already verified', () => {
  for (const job of jobNames()) {
    const block = jobBlock(job);
    assert.ok(block, `workflow must declare job "${job}"`);
    if (job === 'ci-gate') continue; // the gate must always report a result
    assert.match(
      block,
      new RegExp(`if: ${PUSH_ALREADY_VERIFIED.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`),
      `job "${job}" must not run for a dev/main head branch the push event already verified`,
    );
  }
});

/**
 * A pull request into `dev` and a push to `dev` both resolve `github.ref` to
 * `refs/heads/dev`. Grouping the concurrency key on the ref alone makes one
 * cancel the other, so the key has to tell the two events apart.
 */
test('the pull_request run has its own concurrency group', () => {
  assert.match(
    WORKFLOW,
    /group:\s*ci-\$\{\{\s*github\.workflow\s*\}\}-\$\{\{\s*github\.event_name\s*\}\}/,
    'concurrency group must include github.event_name so push and pull_request runs do not cancel each other',
  );
});

test('every ci-gate dependency resolves to a declared job', () => {
  const jobs = jobNames();
  const gate = /needs: \[([^\]]+)\]/.exec(WORKFLOW);
  assert.ok(gate, 'ci-gate must declare its dependencies');
  for (const dep of gate[1].split(',').map((s) => s.trim())) {
    assert.ok(jobs.includes(dep), `ci-gate depends on undeclared job "${dep}"`);
  }
});

/**
 * A skipped dependency skips everything downstream of it, so on a promotion PR
 * the verify jobs are all skipped. The gate must treat that as a pass, or the
 * promotion PR can never merge.
 */
test('ci-gate passes when the heavy jobs are skipped', () => {
  const gate = jobBlock('ci-gate');
  assert.match(gate, /needs\.\w+\.result/, 'ci-gate must inspect each dependency result');
  assert.match(
    gate,
    /if \[ "\$result" != "success" \] && \[ "\$result" != "skipped" \]/,
    'ci-gate must accept a skipped dependency',
  );
});
