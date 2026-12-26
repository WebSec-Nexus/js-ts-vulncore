// Role: CLI Execution Tests for Milestone 2.2 Commands (cluster-scan, pr-comment)
// Flow: CLI Process Spawn -> Argument Dispatch -> Stdout/Stderr Assertion -> Exit Code Verification
// Invariant: Zero external runtime dependencies; pure ESM; Node.js >= 18.0.0; Node test runner

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';

const CLI_PATH = path.resolve('bin/cli.mjs');

describe('Milestone 2.2 CLI Execution Tests', () => {
  test('executes cluster-scan command returning exit code 0 on vulnerable fixtures', () => {
    const res = spawnSync(process.execPath, [
      CLI_PATH,
      'cluster-scan',
      'tests/fixtures/vulnerable',
      '--shard-size=4'
    ], { encoding: 'utf8' });

    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Cluster Scan Complete'));
    assert.ok(res.stdout.includes('Total Findings:'));
    assert.ok(res.stdout.includes('JS-SEC-003'));
  });

  test('fails cluster-scan with exit code 1 when --fail-on-severity=HIGH threshold breached', () => {
    const res = spawnSync(process.execPath, [
      CLI_PATH,
      'cluster-scan',
      'tests/fixtures/vulnerable',
      '--fail-on-severity=HIGH'
    ], { encoding: 'utf8' });

    assert.equal(res.status, 1);
    assert.ok(res.stderr.includes('Security Gate Failure'));
  });

  test('executes pr-comment command detecting newly introduced vulnerabilities and blocking PR', () => {
    const res = spawnSync(process.execPath, [
      CLI_PATH,
      'pr-comment',
      '--baseline=tests/fixtures/safe',
      '--head=tests/fixtures/vulnerable',
      '--fail-on-severity=HIGH',
      '--dry-run'
    ], { encoding: 'utf8' });

    assert.equal(res.status, 1);
    assert.ok(res.stdout.includes('js-ts-vulncore Security Gate Report'));
    assert.ok(res.stdout.includes('SECURITY GATE FAILED: PULL REQUEST BLOCKED'));
    assert.ok(res.stdout.includes('Newly Introduced'));
    assert.ok(res.stderr.includes('Security Gate Failure'));
  });

  test('executes pr-comment command passing PR gate when vulnerabilities are remediated', () => {
    const res = spawnSync(process.execPath, [
      CLI_PATH,
      'pr-comment',
      '--baseline=tests/fixtures/vulnerable',
      '--head=tests/fixtures/safe',
      '--fail-on-severity=HIGH',
      '--dry-run'
    ], { encoding: 'utf8' });

    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('SECURITY GATE PASSED'));
    assert.ok(res.stdout.includes('Remediated in This Pull Request'));
  });
});
