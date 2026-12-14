#!/usr/bin/env node
/**
 * Test that promote.yml uses a PAT (not GITHUB_TOKEN) for PR creation.
 * GITHUB_TOKEN cannot trigger pull_request workflow runs; the promotion PR
 * created with it produces a CI run with 0 jobs that is later escalated to
 * failure when the PR merges.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const PROMOTE = readFileSync(join('.github', 'workflows', 'promote.yml'), 'utf8');

test('promote.yml uses a secret_ref for PR creation, not github.token', () => {
  // Find the env block of the PR creation step
  const lines = PROMOTE.split('\n');
  let inPrCreate = false;
  let envLines = [];
  for (const line of lines) {
    if (line.includes('Create or update the promotion pull request')) {
      inPrCreate = true;
      continue;
    }
    if (inPrCreate && line.match(/^ {6}- name:/)) break; // next step
    if (inPrCreate && line.match(/^ {8}env:/)) {
      inPrCreate = 'env';
      continue;
    }
    if (inPrCreate === 'env') {
      if (line.match(/^ {10}\w/)) {
        envLines.push(line.trim());
      } else if (line.trim() && !line.match(/^ {10}/)) {
        break; // end of env block
      }
    }
  }
  const envBlock = envLines.join('\n');
  assert.ok(envBlock.length > 0, 'must have "Create or update the promotion pull request" step with env block');

  // Must NOT use GITHUB_TOKEN directly
  assert.ok(!envBlock.includes('GH_TOKEN: ${{ github.token }}'),
    'PR creation must not use GITHUB_TOKEN (it suppresses pull_request CI dispatch)');
  // Must use a secret reference
  assert.ok(envBlock.includes('GH_TOKEN: ${{ secrets.') || envBlock.includes('GH_TOKEN: ${{ vars.AUTOMATION_APP'),
    'PR creation must use a secret_ref (secrets.GITHUB_ORG_TOKEN or AUTOMATION_APP_*)');
});

test('promote.yml wait step uses the same PAT for check polling', () => {
  const lines = PROMOTE.split('\n');
  let inWait = false;
  let envLines = [];
  for (const line of lines) {
    if (line.includes('Wait for CI checks on the exact SHA')) {
      inWait = true;
      continue;
    }
    if (inWait && line.match(/^ {6}- name:/)) break;
    if (inWait && line.match(/^ {8}env:/)) {
      inWait = 'env';
      continue;
    }
    if (inWait === 'env') {
      if (line.match(/^ {10}\w/)) {
        envLines.push(line.trim());
      } else if (line.trim() && !line.match(/^ {10}/)) {
        break;
      }
    }
  }
  const envBlock = envLines.join('\n');
  assert.ok(envBlock.length > 0, 'must have "Wait for CI checks on the exact SHA" step with env block');

  assert.ok(!envBlock.includes('GH_TOKEN: ${{ github.token }}'),
    'Wait step must not use GITHUB_TOKEN (same suppression issue)');
  assert.ok(envBlock.includes('GH_TOKEN: ${{ secrets.') || envBlock.includes('GH_TOKEN: ${{ vars.AUTOMATION_APP'),
    'Wait step must use a secret_ref');
});

test('release.yml uses a PAT to merge the release PR', () => {
  // The release-please PR is opened by release-please with the workflow
  // token. Merging it with GITHUB_TOKEN keeps its pull_request CI run at
  // zero jobs, so the release PR never shows a green check.
  // A repo whose release flow tags directly has no such step — skip it.
  const release = readFileSync(join('.github', 'workflows', 'release.yml'), 'utf8');
  const mergeStep = release.match(/Enable auto-merge on release-please PR[\s\S]*?run: \|[\s\S]*?gh pr merge/);
  if (!mergeStep) return; // direct tag release: no release PR to merge
  assert.ok(!mergeStep[0].includes('${{ secrets.GITHUB_TOKEN }}'),
    'release PR merge must not use GITHUB_TOKEN (it suppresses pull_request CI dispatch)');
  assert.ok(mergeStep[0].includes('${{ secrets.PAT_TOKEN }}'),
    'release PR merge must use secrets.PAT_TOKEN');
});

test('release.yml opens the release PR with a PAT', () => {
  // release-please defaults to GITHUB_TOKEN, which creates a PR whose
  // pull_request CI run never dispatches.
  const release = readFileSync(join('.github', 'workflows', 'release.yml'), 'utf8');
  const action = release.match(/googleapis\/release-please-action@[^\s]*[\s\S]*?(?=\n {6}- name:|\n {6}- uses:|$)/);
  assert.ok(action, 'must invoke release-please-action');
  assert.ok(!/token:\s*\$\{\{\s*github\.token\s*\}\}/.test(action[0]),
    'release-please must not open the PR with GITHUB_TOKEN');
  assert.ok(/token:\s*\$\{\{\s*secrets\.PAT_TOKEN\s*\}\}/.test(action[0]),
    'release-please must open the PR with secrets.PAT_TOKEN');
});

test('promote.yml declares no invalid permission keys', () => {
  // GitHub rejects the whole workflow when an unknown key sits under
  // `permissions:` — `secrets` is not one of them. The workflow then fails to
  // parse and every dispatch returns HTTP 422.
  const invalid = ['secrets', 'id-token', 'packages', 'pages'];
  const permBlocks = PROMOTE.match(/^\s*permissions:\n(?:\s{6,}\w[^\n]*\n)+/gm) ?? [];
  assert.ok(permBlocks.length > 0, 'must declare permissions');
  for (const block of permBlocks) {
    for (const key of invalid) {
      assert.ok(!new RegExp(`^\\s*${key}:`, 'm').test(block),
        `permissions must not declare "${key}" — GitHub rejects the workflow`);
    }
  }
});