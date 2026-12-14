import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const WORKFLOW = readFileSync(join(HERE, '..', 'workflows', 'ci.yml'), 'utf8');

/**
 * The dev->main promotion merges a pull request whose head is `dev`. That PR
 * produces two CI runs for the same commit: one from the `push` to `dev`, one
 * from the `pull_request` event. Both have `github.ref == refs/heads/dev`, so
 * a concurrency group keyed only on `github.ref` makes the second run cancel
 * the first. GitHub reports a run cancelled before any job was dispatched as a
 * failure with zero jobs, which leaves a red X on every promotion PR.
 */
test('the pull_request run has its own concurrency group', () => {
  assert.match(
    WORKFLOW,
    /group:\s*ci-\$\{\{\s*github\.workflow\s*\}\}-\$\{\{\s*github\.event_name\s*\}\}/,
    'concurrency group must include github.event_name so push and pull_request runs do not cancel each other',
  );
});
